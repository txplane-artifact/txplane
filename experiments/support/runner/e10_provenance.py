"""Recheck the existing multi-input PGO recipe from its retained native records."""
import hashlib
import json
from pathlib import Path

from e10_contract import require


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''): digest.update(chunk)
    return digest.hexdigest()


def read(path): return json.loads(Path(path).read_text())


def backend_pids(log, backend):
    observed = set()
    for line in Path(log).read_text().splitlines():
        if not line.startswith('TXPLANE_MEMORY_BACKEND '): continue
        fields = dict(word.split('=',1) for word in line.split()[1:] if '=' in word)
        require((fields.get('requested'),fields.get('actual'),fields.get('ready')) == (backend,backend,'1'),
                'native backend evidence differs or fell back')
        require(fields.get('pid','').isdigit(), 'native backend PID absent')
        observed.add(int(fields['pid']))
    require(observed, 'native backend evidence absent')
    return observed


def execution_backend_pids(log, backend, manifest):
    """Every VM executor needs native backend evidence; the scheduler may not execute."""
    parent, workers = manifest['coordinator_pid'], manifest['worker_pids']
    model = manifest['worker_model']
    require(model in ('threads', 'processes'), 'unknown native worker model')
    if model == 'processes':
        require(workers and len(workers) == len(set(workers)) and parent not in workers,
                'execution processes missing/aliased')
        expected = set(workers)
    else:
        require(not workers, 'thread run has unexpected execution processes')
        expected = {parent}
    observed = backend_pids(log, backend)
    require(expected <= observed <= {parent, *workers},
            'missing executor or unattributed native backend evidence')
    return observed


def verify_pgo(directory, source_files=None, *, minimal_reference=False):
    """Resolve sealed absolute references under a relocated package root only."""
    root = Path(directory).resolve(); protocol = read(root/'protocol.json')
    require(protocol['schema'] == 'txplane.parallel-multi-input-pgo.v2' and
            read(root/'status.json')['status'] == 'PASS', 'multi-input PGO build incomplete')
    original = Path(protocol['source_manifest']).parent
    def reference(value):
        relative = Path(value).relative_to(original)
        result = (root/relative).resolve()
        require(result.is_relative_to(root), 'PGO reference escapes its package')
        return result
    source = read(root/'source.json')
    require(sha(root/'source.json') == protocol['source_manifest_sha256'], 'PGO source manifest changed')
    if source_files is not None:
        require(all(source_files.get(name)==digest for name,digest in source['build_inputs'].items()),
                'PGO compiler inputs differ from the frozen experiment source')
    for name,digest in source['files'].items():
        require(sha(root/'source'/name)==digest, 'PGO frozen source changed: '+name)
    require(set(protocol['backends'])=={'software-mmu','host-mmu'} and
            protocol['worker_models']==['threads','processes'], 'PGO backend/model recipe differs')
    training = protocol['training_inputs']
    workloads = {'minimal'} if minimal_reference else {'minimal','object-update'}
    seed = 42 if minimal_reference else 1847
    if minimal_reference:
        require(protocol['training_rounds'] == 3 and len(set(protocol['training_cores'])) == 4
                and all(i['count'] == 2000 for i in training), 'historical minimal PGO training shape differs')
    require(len(training)==len(workloads) and {i['workload'] for i in training}==workloads and
            len({i['count'] for i in training})==1 and protocol['training_rounds']>0,
            'PGO training weights or workload mixture differ')
    inputs = {}
    for row in training:
        path = reference(row['frozen']); frozen = read(path); config=frozen['manifest']['config']
        require(sha(path)==row['sha256'] and config['workload']==row['workload'] and
                len(frozen['ordered_transactions'])==row['count']==config['count'] and
                config['seed']==seed and config['conflict_rate']==0 and not config['shared_gas'],
                'PGO training input protocol changed')
        require(all(v==0 for v in frozen['manifest']['conflicts']['rates'].values()), 'training conflicts are nonzero')
        inputs[row['workload']]=(row,frozen)
    result = {}
    for backend in protocol['backends']:
        folder=root/backend; manifest=read(folder/'manifest.json'); pgo=manifest['vm_pgo']
        require(manifest['schema']==protocol['schema'] and manifest['status']=='PASS' and
                manifest['memory_backend']==backend and pgo['enabled'] is True and
                manifest['source_inputs']==source['build_inputs'] and
                manifest['source_manifest_sha256']==sha(root/'source.json') and
                pgo['protocol_sha256']==sha(root/'protocol.json'), 'PGO artifact source/recipe mismatch')
        binary=folder/'bin/txplane-parallel-bench'
        require(sha(binary)==manifest['binaries']['txplane-parallel-bench']['sha256'] and
                sha(reference(pgo['profile']))==pgo['profile_sha256'] and
                sha(folder/'instrumented/txplane-parallel-bench')==pgo['instrumented_sha256'],
                'PGO executable/profile changed')
        from performance.quick_perf_driver import check_features
        check_features(manifest['resolved_features'],memory_backend=backend)
        expected={(w,m,r) for w in inputs for m in ('threads','processes')
                  for r in range(1,protocol['training_rounds']+1)}
        seen=set(); profiles=set()
        for row in pgo['training']:
            key=(row['workload'],row['model'],row['round'])
            require(key in expected and key not in seen,'missing/duplicate PGO training condition');seen.add(key)
            original_input,frozen=inputs[row['workload']]
            run=folder/'training'/f'{row["workload"]}-{row["model"]}-r{row["round"]:02}'
            raw=read(run/'result.json'); summary=raw['summary']; actual=raw['manifest']
            require(sha(run/'summary.json')==row['summary_sha256'] and
                    read(run/'summary.json')['result_sha256']==sha(run/'result.json') and
                    read(run/'exit.json')['returncode']==0,'training native attempt or raw changed')
            require(row['input_sha256']==original_input['sha256'] and row['transaction_count']==original_input['count'],
                    'training input identity/weight differs')
            require(raw['receipts']==frozen['expected_outcomes'] and raw['state']==frozen['expected_state'] and
                    summary['committed']==row['transaction_count'] and summary['rejected']==0 and
                    summary['status']=='PASS' and actual['worker_model']==row['model'] and
                    actual['worker_model_requested']==row['model'] and actual['memory_backend']==backend,
                    'training semantics/backend/model differ')
            require(actual['input_sha256']==frozen['manifest']['input_sha256'] and
                    actual['config']==frozen['manifest']['config'] and
                    actual['conflicts']==frozen['manifest']['conflicts'], 'training executed a different input')
            pids={actual['coordinator_pid']}
            if row['model']=='processes':
                require(len(actual['worker_pids'])==len(set(actual['worker_pids']))==len(protocol['training_cores']) and
                        actual['coordinator_pid'] not in actual['worker_pids'],'training process pool aliased')
                pids.update(actual['worker_pids'])
            else: require(not actual['worker_pids'],'thread training spawned execution processes')
            # The process coordinator schedules/merges but never instantiates a VM.
            # Every process still needs a profile; backend evidence belongs to
            # every process that actually executes transactions.
            require(set(row['profile_pids'])==pids,
                    'PGO lacks complete process/profile evidence')
            execution_backend_pids(run/'stderr.log',backend,actual)
            require(len(row['raw'])==len(pids),'profile count differs from actual process count')
            prefix=f'{row["workload"]}-{row["model"]}-r{row["round"]:02}-'
            require(all(name.startswith(prefix) for name in row['raw']) and
                    {int(name[len(prefix):].split('-',1)[0]) for name in row['raw']}==pids,
                    'raw profile names do not identify every actual process')
            for name,digest in row['raw'].items():
                require(name not in profiles and sha(folder/'profiles'/name)==digest,'raw profile changed/duplicated')
                profiles.add(name)
        require(seen==expected and profiles=={p.name for p in (folder/'profiles').glob('*.profraw')},
                'training population has missing/extra conditions or profiles')
        result[backend]=dict(binary=str(binary),sha256=sha(binary),manifest_sha256=sha(folder/'manifest.json'),
            profile_sha256=pgo['profile_sha256'],training_conditions=len(seen),raw_profiles=len(profiles))
    return dict(status='PASS',backends=result,training_inputs={w:dict(sha256=i['sha256'],
        kernel_sha256=f['manifest']['kernel_sha256'],bpa_sha256=f['manifest']['bpa_sha256'])
        for w,(i,f) in inputs.items()},source_manifest_sha256=sha(root/'source.json'))
