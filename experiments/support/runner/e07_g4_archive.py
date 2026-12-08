"""R00 append-only registration of complete, failed and interrupted R05 runs.

This records local integrity, never upgrades development evidence to PAPER_BASE
or claims that the pending long-term archive has been configured/retrieved.
"""
import json
from pathlib import Path
import shutil
import os

from e07_g4_catalog import CASE
from e07_g4_build import ROOT


def record_build_dependencies(run, builds):
    """Bind reused artifacts before execution; do not mutate their old batch."""
    from e07_g4_run import build_manifest
    from e07_security import sha
    records=[]
    for directory in sorted({Path(p).resolve() for p in builds}):
        if not directory.is_relative_to(ROOT/'experiments/results/E07'):
            raise ValueError('R05 artifact dependency must be in this checkout E07 results')
        build_manifest(directory)
        records.append(dict(directory=directory.relative_to(ROOT).as_posix(),
            resolved_sha256=sha(directory/'resolved.json')))
    (Path(run)/'artifact-dependencies.json').write_text(json.dumps(dict(
        schema='txplane.e07.g4-artifact-dependencies.v1',builds=records),indent=2)+'\n')


def dependency_builds(run):
    from e07_g4_run import build_manifest
    from e07_security import sha
    path=Path(run)/'artifact-dependencies.json'
    if not path.exists():return []
    document=json.loads(path.read_text())
    if document.get('schema')!='txplane.e07.g4-artifact-dependencies.v1':
        raise ValueError('unknown R05 artifact dependency schema')
    directories=[]
    for record in document['builds']:
        relative=Path(record['directory']);directory=(ROOT/relative).resolve()
        if relative.is_absolute() or '..' in relative.parts or not directory.is_relative_to(ROOT/'experiments/results/E07'):
            raise ValueError('R05 artifact dependency escapes the checkout E07 results')
        if directory in directories or sha(directory/'resolved.json')!=record['resolved_sha256']:
            raise ValueError('duplicate or changed R05 artifact dependency')
        build_manifest(directory)
        directories.append(directory)
    return directories


def formal_sampling_evidence(run, source, completion, builds):
    """Replay admission and the sampled population before indexing a paper decision."""
    from build_storage import verify_provenance
    from e05_experiment import read, require
    from e07_g4_sampling import verify_admission, verify_sample
    samples = run/'samples'
    require(completion['status'] == 'COMPLETED' and completion['action'] == 'sample'
            and run.parent.name == 'paper' and source['dirty'] is False and
            (run/'source.patch').read_bytes() == b'', 'R05 formal registration requires a completed clean paper sample')
    plan = read(samples/'plan.json')
    build = Path(plan['build']).resolve()
    config = read(samples/'admission-input.json')
    require(build in builds and Path(config['trace_build']).resolve() in builds and
            verify_provenance(build) == source and verify_provenance(run) == source,
            'R05 registration source or off/trace dependency differs from sampling')
    require(plan['profile'] == 'paper' and config['sampling_revision'] == plan['sampling_revision'] and
            verify_admission(build, config) == plan['admission'], 'R05 recorded sampling admission differs from replay')
    statistics = read(samples/'statistics.json')
    require(statistics.get('formal_timing_eligible') is True and statistics.get('profile') == 'paper' and
            statistics.get('status') == 'PASS' and
            completion['result'] == statistics, 'R05 completion does not identify the accepted sampling statistics')
    require(verify_sample(build, samples) == read(samples/'verification.json'),
            'R05 recorded sampling verification differs from raw replay')


def register(run,release_id=None):
    import release_index as index
    run=Path(run).resolve();relative=run.relative_to(ROOT).as_posix()
    if run.parent.parent != ROOT/'experiments/results/E07':
        raise ValueError('R00 requires E07/profile/run-id')
    completion=json.loads((run/'completion.json').read_text())
    source=json.loads((run/'source.json').read_text())
    # Generated guest workspaces reference only a small explicit input set.
    # Seal those files before registering; later checkout edits cannot mutate
    # an earlier build record. This is not a full-checkout snapshot/copy.
    for path in run.rglob('*'):
        if path.is_symlink():
            target=path.resolve()
            if not target.is_relative_to(ROOT) or not target.is_file():
                raise ValueError('unexpected external/directory evidence link')
            data=target.read_bytes();mode=target.stat().st_mode
            path.unlink();path.write_bytes(data);path.chmod(mode&0o777)
    entry=index.template('E07',CASE,run.parent.name,run.name,relative)
    dependencies=dependency_builds(run)
    builds=[run/'build',*dependencies]
    def record(role,paths):
        paths=sorted({Path(p) for p in paths if Path(p).is_file()})
        if paths:
            entry['evidence'][role]=dict(state='recorded',files=[
                dict(path=p.relative_to(ROOT).as_posix(),sha256=index.sha(p)) for p in paths])
    record('source',[run/'source.json',run/'source.patch',run/'artifact-dependencies.json',
        *[p for b in builds for p in (b/'resolved.json',b/'source.json',b/'source.patch')]])
    entry['source']=dict(commit=source['base_commit'],dirty=source['dirty'])
    record('design',[run/'specification.md',run/'registration.json',run/'opt012-design.json',
                     *sorted((run/'protocol').glob('*')), run/'experimental-navigation.md',run/'opt012-specification.json',run/'r06-design-source.json'])
    from e07_r06_contract import opt012_design_version
    entry['design_version']=opt012_design_version(run, source, 'OPT-012-R05')
    entry['contract_version']='SyntheticFunctionV1+CoinSequenceV2'
    record('configuration',[run/'configuration.json',*[b/'build-options.json' for b in builds]])
    if entry['evidence']['configuration']['state']=='recorded':
        entry['configuration']=dict(sha256=index.sha(run/'configuration.json'),
            flags=['offline','shared-activity-lock','no-per-route-capacity-override'],features=[])
    record('toolchain',[run/'toolchains.json',*[b/'toolchains.json' for b in builds]])
    if entry['evidence']['toolchain']['state']=='recorded':
        entry['toolchain']=dict(identity='pinned compiler/linker versions and hashes in toolchains.json')
    record('host',[run/'coordination.json',run/'samples/host.json',run/'calibration/host.json'])
    for role,extension in (('kernel','elf'),('bpa','bpa'),('txar','txar')):
        record(role,[p for b in builds for p in b.glob('*.'+extension)])
    entry['pgo']=dict(mode='off',profile_id=None)
    entry['evidence']['pgo']=dict(state='not_applicable',reason='R05 mechanism experiment is built without PGO')
    record('inputs',[run/'registration.json',*run.rglob('request.json')])
    oracle=run/'oracle-source'
    record('oracle',sorted(oracle.rglob('*.py')))
    entry['oracle_version']='txplane.e07.g4-r05.v1'
    record('statistics',[run/'samples/statistics.json',run/'calibration/verification.json'])
    if entry['evidence']['statistics']['state']=='recorded':entry['statistics_version']='paired-block-10-seed0-bootstrap10000-v1'
    else:entry['evidence']['statistics']=dict(state='not_applicable',reason='No completed timing statistics in this batch')
    status=completion['status']
    qualified = completion.get('formal_sampling') is True
    acceptance = [run/'completion.json']
    if qualified:
        formal_sampling_evidence(run, source, completion, dependencies)
        acceptance.extend(run/'samples'/name for name in
                          ('admission-input.json','plan.json','verification.json','statistics.json'))
    record('acceptance',acceptance)
    prepared = completion['action'] in ('prepare', 'refresh-drivers')
    local = ('not_run' if prepared else 'pass') if status=='COMPLETED' else 'fail' if status=='FAIL' else 'incomplete'
    entry['local_acceptance']=dict(status=local,
        scope=completion['action']+' only; code/function/formal/archive remain distinct')
    entry['external_gates']=[dict(id='long-term-archive',status='pending',reason='Archive and verified retrieval receipt are required in experiments/test-result')]
    if not qualified:
        entry['external_gates'].insert(0,dict(id='clean-PAPER_BASE',status='pending',
            reason='Final same-source clean strict regression and all R05 admission gates must be verified'))
    # Inventory after all evidence writes, including partial raw/logs on failure.
    entry['raw']=index.inventory(ROOT,relative)
    if release_id is None:
        import hashlib
        run_key = hashlib.sha256(run.name.encode()).hexdigest()[:12]
        release_id = f"r05-paper-{source['base_commit'][:12]}-{run_key}" if qualified else 'r05-development'
    index.init(ROOT,release_id,paper_base=source['base_commit'] if qualified else None)
    return index.add(ROOT,release_id,entry)
