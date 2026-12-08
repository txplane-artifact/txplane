"""Offline PGO comparison and statistics for archived R09 raw evidence.

New E09 work uses APP-FIT and PGO-HOLDOUT; no new R09 admission is issued.
"""
from pathlib import Path
import json

from build_storage import verify_provenance
from e01_build import sha
from e01_oracle import check
from e08_adapter import artifacts_for
from e09_sampling import CASES, for_run
from e07_stats import paired


def verify_sample(run, config, manifest, sample):
    case = config['case']['id']
    if case == 'E09-COIN-SPLIT-MERGE':
        from e09_coin_oracle import verify_data
    elif case == 'E09-COUNTER':
        from e09_counter_oracle import verify_data
    else:
        from e09_oracle import verify_data
    spec = for_run(run, config)
    provenance = json.loads((sample/'provenance.json').read_text())
    raw = json.loads((sample/'result.json').read_text())
    from e09_sequence_timing import verify_native_pair
    verify_native_pair(sample, manifest, provenance, raw)
    check(provenance['returncode'] == 0 and provenance['result_sha256'] == sha(sample/'result.json'),
          'application native attempt or raw changed')
    check(provenance['artifact_manifest_sha256'] == config['e09']['artifact_manifest_sha256'],
          'application artifact identity changed')
    check(provenance['input_spec_sha256'] == sha(sample/'input-spec.json') and
          json.loads((sample/'input-spec.json').read_text()) == spec, 'application input expansion changed')
    prices = json.loads((run/'config/inputs/experiments/e01-functional/expected/w-smoke-v1.json').read_text())
    result = verify_data(raw,spec,prices,manifest)
    return raw, result, provenance


def compare_pgo(off, on, runner):
    """Independently verify both native quicks before comparing canonical results."""
    rows, source, guest, specs, semantics = [], None, {}, {}, {}
    for mode, directory in (('off', Path(off).resolve()), ('on', Path(on).resolve())):
        batch = json.loads((directory/'batch.json').read_bytes())
        check(batch['profile'] == 'quick' and set(batch['cases']) == set(CASES) and
              sha(directory/'batch.json') == json.loads((directory/'batch-lock.json').read_bytes())['sha256'],
              'PGO comparison needs complete immutable three-case quick batches')
        for case in CASES:
            run = directory.parent.parent/batch['binding']['runs'][case]
            runner.integrity(run)
            config = json.loads((run/'config/effective.json').read_bytes())
            artifacts, manifest = artifacts_for(run, config['e09'])
            observed = verify_provenance(artifacts)
            if source is None:
                source = observed
            check(observed == source, 'off/on application sources differ')
            options = manifest['options']
            check(bool(options.get('vm_pgo')) == (mode == 'on') and
                  options.get('memory_backend') == 'software-mmu' and
                  options.get('host_profile') == dict(opt_level=3,lto=True,codegen_units=1),
                  'off/on PGO or public compilation recipe differs')
            identity = {n:manifest['artifacts'][n] for n in ('kernel.elf','smoke.bpa')}
            check(guest.setdefault(case,identity) == identity, 'PGO comparison changed Guest/Kernel')
            samples = list((run/'raw').glob('*/result.json'))
            check(len(samples) == 1, 'PGO comparison native sample missing or extra')
            raw, verdict, _ = verify_sample(run,config,manifest,samples[0].parent)
            check((raw['case_id'],raw['seed'],raw['iteration']) == (case,0,0), 'PGO sample identity differs')
            spec = sha(samples[0].parent/'input-spec.json')
            check(specs.setdefault(case,spec) == spec and
                  semantics.setdefault(case,verdict['semantic_sha256']) == verdict['semantic_sha256'],
                  'PGO changed transaction inputs, returned values, business state, Gas or fees')
            rows.append(dict(mode=mode,case=case,run=str(run),raw_sha256=sha(samples[0]),
                             semantic_sha256=verdict['semantic_sha256'],
                             artifact_manifest_sha256=sha(artifacts/'manifest.json')))
    return dict(schema='txplane.e08.e09-production-pgo-equivalence.v1',status='PASS',
        source_commit=source['base_commit'],source_patch_sha256=source['patch_sha256'],rows=rows,
        scope='TRANSFER, COUNTER core and builtin cross-contract Coin 1/8, including negative/recovery; no PGO speedup claim')


def statistics(run, runner):
    run = Path(run);runner.integrity(run)
    config = json.loads((run/'config/effective.json').read_text())
    check(config['profile']['name'] == 'paper' and config['profile']['seeds'] == list(range(10)) and
          config['profile']['repetitions'] == 1 and config['profile']['warmup'] == 0, 'not the fixed E09 formal population')
    _, manifest = artifacts_for(run, config['e09'])
    check(manifest['options'].get('vm_pgo') is not None, 'formal E09 performance must retain its production PGO identity')
    blocks, processes, semantic = {}, set(), set()
    for path in sorted((run/'raw').glob('*/result.json')):
        raw, verdict, provenance = verify_sample(run, config, manifest, path.parent)
        block = raw['seed'];check(block in range(10) and block not in blocks and raw['iteration'] == 0,
                                 'extra/duplicate E09 block')
        identity = provenance['process'];identity = (identity['boot_id'],identity['pid'],identity['start_ticks'])
        check(identity not in processes,'independent E09 block reused a native process');processes.add(identity)
        semantic.add(verdict['semantic_sha256'])
        rows = verdict.get('performance_rows', [verdict.get('performance')])
        check(all(row and row['committed'] == row['attempts'] == 100 and row['cold'] == 1 and row['warmup'] == 2 for row in rows),
              'incomplete or failed steady population')
        blocks[block] = dict(raw_sha256=sha(path),process=list(identity),rows=rows)
    check(set(blocks) == set(range(10)) and len(semantic) == 1, 'missing blocks or business disagreement')
    rounds = [1,8] if config['case']['id'] == 'E09-COIN-SPLIT-MERGE' else [None]
    summaries = []
    def estimate(values):
        result=paired(values,True)
        result['qualification']='independent-block-ci'
        result['independent_blocks']=result.pop('independent_pairs')
        return result
    for n in rounds:
        values = [next(row for row in blocks[b]['rows'] if row.get('rounds') == n) for b in range(10)]
        check(all(len(row['service_samples_ns']) == 100 for row in values),'steady service population differs')
        summaries.append(dict(rounds=n,steady_transactions=1000,
            block_service_median_ns=estimate([row['service_median_ns'] for row in values]),
            block_success_tps=estimate([row['success_tps'] for row in values]),
            pooled_success_tps=1000/sum(row['steady_seconds'] for row in values),
            scope=values[0]['scope'],service_scope=values[0]['service_scope']))
    # JSON object keys are strings. Keep the in-memory report equal to its frozen representation.
    exported_blocks = {str(seed): value for seed, value in blocks.items()}
    return dict(schema='txplane.e09.statistics.v1',status='PASS',case=config['case']['id'],blocks=exported_blocks,rows=summaries,
        statistic='median across ten independent blocks; percentile bootstrap, 10000 draws, seed 0, 95% CI',
        negative_transactions_in_tps=0,formal_sampling=True,publication_ready=False)
