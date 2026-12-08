"""R00 identities for the three E10 cases sharing one native batch."""
from hashlib import sha256
from pathlib import Path
from build_storage import verify_provenance
from e10_contract import CASES, frozen_plan, require
from e10_host_policy import verify_phases
from e10_provenance import read,sha
import release_index as index


def _run_key(name):
    return sha256(name.encode()).hexdigest()[:12]


def registered_releases(root, out):
    """Look up the canonical run in both the original and source-bound indexes."""
    profile = out.parent.name
    legacy = 'r10-paper' if profile == 'paper' else 'r10-development'
    old = index.index_path(root, legacy)
    paths = [old]
    if profile == 'paper':
        paths.extend(old.parent.parent.glob('r10-paper-*-'+_run_key(out.name)+'/index.json'))
    return {path.parent.name for path in paths if path.is_file() and any(
        e['experiment_id'] == 'E10' and e['profile'] == profile and e['run_id'] == out.name
        for e in index.read(path)['entries'])}


def register(root,out,*,verified_result=None):
    root,out=Path(root).resolve(),Path(out).resolve()
    source=read(out/'source.json');completion=read(out/'completion.json')
    relative=out.relative_to(root).as_posix();profile=out.parent.name
    require(out.parent==root/'experiments/results/E10'/profile,'noncanonical E10 output')
    require(completion['status'] in ('COMPLETED','INTERRUPTED','FAIL'),
            'only a terminal E10 attempt can enter the immutable R00 index')
    release = 'r10-paper' if profile == 'paper' else 'r10-development'
    paper_base = None
    existing = registered_releases(root, out)
    if profile == 'paper' and completion['status'] == 'COMPLETED':
        protocol = read(out/'protocol.json')
        require(protocol.get('profile') == 'paper' and 'host_policy' in protocol and protocol == frozen_plan(protocol),
                'only the performance-isolated matrix can enter the formal index')
        host = read(out/'measurement-host.json')
        require(host['host_policy'] == protocol['host_policy'],
                'formal matrix lacks a matching host observation')
        verify_phases(protocol, out)
        if release not in existing and host['runtime_commit'] == host['sampler_commit']:
            runtime = verify_provenance(out)
            sampler = verify_provenance(out/'measurement-source')
            require(runtime['base_commit'] == sampler['base_commit'] == host['runtime_commit']
                    and runtime['dirty'] is False and sampler['dirty'] is False
                    and (out/'source.patch').stat().st_size == (out/'measurement-source/source.patch').stat().st_size == 0
                    and runtime['files'] == sampler['files'] and runtime['layout'] == sampler['layout'],
                    'formal R00 registration requires the same clean runtime and sampler source')
            require(host['source_sha256'] == sha(out/'measurement-source/source.json') and
                    host['protocol_sha256'] == sha(out/'protocol.json'), 'formal host identity differs from the frozen sampler')
            require(completion.get('functional_verified') is True and completion.get('formal_sampling') is True,
                    'terminal receipt lacks functional and formal decisions')
            if verified_result is None:
                from e10_experiment import collect
                verified_result = collect(root, out, persist=False)
            require(verified_result == read(out/'summary.json') and verified_result.get('status') == 'PASS'
                    and verified_result.get('schema') == 'txplane.e10.statistics.v1'
                    and verified_result.get('samples') == len(protocol['jobs'])
                    and verified_result.get('statistics') == protocol['bootstrap']
                    and verified_result.get('profile') == 'paper' and verified_result.get('formal_sampling') is True,
                    'E10 formal statistics were not verified against native samples')
            paper_base = runtime['base_commit']
            require(index.COMMIT.fullmatch(paper_base), 'formal R00 registration requires a full source SHA')
            release = f'r10-paper-{paper_base}-{_run_key(out.name)}'
    require(not existing or existing == {release}, 'E10 run already registered under another source identity')
    # Materialize generated source links before publishing a portable inventory.
    for path in out.rglob('*'):
        if path.is_symlink():
            target=path.resolve();require(target.is_file() and target.is_relative_to(root),'external E10 source link')
            data=target.read_bytes();mode=target.stat().st_mode;path.unlink();path.write_bytes(data);path.chmod(mode&0o777)
    raw=index.inventory(root,relative)
    index.init(root,release,paper_base=paper_base)
    entries=[]
    batch_scope = 'batch'
    if (out/'protocol.json').is_file():
        recorded_cells = read(out/'protocol.json').get('cells')
        if isinstance(recorded_cells, list):
            batch_scope = f"{len(recorded_cells)}-cell batch"
    for case in CASES:
        entry=index.template('E10',case,profile,out.name,relative)
        entry.update(source=dict(commit=source['base_commit'],dirty=source['dirty']),
            design_version='OPT-012-R10',contract_version='ENG-002-defined-writers-v3',
            oracle_version='R10-independent-workloads-and-full-receipt-difference-v1',raw=raw)
        def role(name,paths):
            paths=sorted({p for p in paths if p.is_file()})
            if paths:entry['evidence'][name]=dict(state='recorded',files=[dict(path=p.relative_to(root).as_posix(),sha256=sha(p)) for p in paths])
        role('source',[out/'source.json',out/'source.patch',out/'measurement-host.json',out/'measurement-source/source.json',out/'measurement-source/source.patch'])
        role('design',[out/'protocol.json', *sorted((out/'protocol').glob('*')),out/'specification.md',out/'experimental-navigation.md',out/'opt012-design.json',
                       out/'opt012-specification.json',out/'r06-design-source.json'])
        role('configuration',[out/'configuration.json',out/'runtime.json'])
        if (out/'configuration.json').is_file():entry['configuration']=dict(sha256=sha(out/'configuration.json'),flags=['PGO-on','fixed-worker-model','shared-activity-lock'],features=[])
        if (out/'measurement-host.json').is_file():
            entry['configuration']['flags'].append(read(out/'measurement-host.json')['host_policy'])
        role('toolchain',out.rglob('toolchains.json'))
        if entry['evidence']['toolchain']['state']=='recorded':entry['toolchain']=dict(identity='Pinned compiler identities and retained PGO tool/version records')
        role('host',[out/'coordination.json',out/'host-phases.json',*out.glob('raw/*/isolation.json'),*out.glob('raw/*/pool.json'),*out.glob('raw/*/process.json')])
        for name,suffix in (('kernel','elf'),('bpa','bpa'),('txar','txar')):role(name,out.rglob('*.'+suffix))
        if entry['evidence']['txar']['state']=='missing':entry['evidence']['txar']=dict(state='not_applicable',reason='E10 uses frozen Kernel/BPA inputs; no appended FUNCTION/SECURITY module')
        role('inputs',[out/'inputs.json',out/'protocol.json',*out.glob('inputs/*.json'),*out.glob('semantic-inputs/*.json')])
        role('oracle',[*(out/'oracle-source').rglob('*.py'),*(out/'measurement-source/checkout').rglob('*.py')])
        role('pgo',[out/'pgo/protocol.json',out/'pgo/source.json',*out.glob('pgo/*/manifest.json'),*out.glob('pgo/*/profiles/*.profraw'),*out.glob('pgo/**/*.profdata')])
        if (out/'pgo/protocol.json').is_file():entry['pgo']=dict(mode='on',profile_id=sha(out/'pgo/protocol.json'))
        role('acceptance',[out/'completion.json',out/'summary.json',out/'equivalence-verification.json',out/'directed-verification.json',*out.glob('failure-*.json')])
        if completion['status']=='COMPLETED':
            role('statistics',[out/'summary.json',out/'samples.csv',out/'cells.csv',out/'comparisons.csv',
                *out.glob('scaling-*.svg'),*out.glob('scaling-*.png'),out/'contention.svg',out/'contention.png'])
            entry['statistics_version']='paired-block-bootstrap-10000-seed0' if profile=='paper' else 'quick-correctness-only-no-CI'
        else:entry['evidence']['statistics']=dict(state='not_applicable',reason='Batch did not complete; attempted native records remain in raw inventory')
        entry['local_acceptance']=dict(status={'COMPLETED':'pass','INTERRUPTED':'incomplete','FAIL':'fail'}[completion['status']],
            scope=case+f'; complete shared {batch_scope} and full semantic gates; publication acceptance separate')
        entry['external_gates']=[dict(id='portable-archive',status='pending',reason='Independent retrieval and offline raw recount required')]
        if profile!='paper':entry['external_gates'].append(dict(id='clean-PAPER_BASE',status='pending',reason='Development quick is not formal sampling'))
        entries.append(index.add(root,release,entry))
    print('E10 R00', index.index_path(root, release), flush=True)
    return entries
