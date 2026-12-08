"""R08 per-transaction backend/probe representatives, with portable raw replay.

This supplements A--F's W-SMOKE evidence. G1/G2 retain their own complete raw
correctness matrices; no historical source can satisfy a current-source row.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import traceback

from build_storage import record_source, seal_inputs, source_identity, verify_inputs, verify_provenance
from e05_experiment import read, require, write
from e07_build import sha
from e07_g4_resource_gate import require_released
from e07_r06_contract import configuration_replay_inputs, freeze_opt012_design
from e08_group_contract import plan, matched
from performance_host import exclusive, selected_cpu, snapshot, topology, check_snapshot

ROOT = Path(__file__).resolve().parents[3]


def upstream_source(directory, group):
    if group == 'G2':
        from e08_g2_upstream import source
        return source(directory)
    return verify_provenance(directory)


def verify_upstream(directory, source):
    from e07_experiment import verify as cleanup
    result = {}
    for group in ('G1', 'G2'):
        side = directory / group
        from source_applicability import require_applicable
        producer=upstream_source(side,group)
        applicability=require_applicable(producer,source,'e07-'+group+'-evidence')
        if group == 'G1':
            summary, _ = cleanup(side)
            require(summary['status'] == 'PASS' and summary['semantic_pass'], 'R08 G1 matrix incomplete')
            # This current matrix includes off/count/trace negative and recovery
            # paths, beyond its count/trace-only historical predecessor.
            jobs = read(side / 'run.json')['jobs']
            cells = {(j['variant'], j['path'], j['scenario']) for j in jobs
                     if j['group'] == 'reset-negative'}
            expected = {(p+'-'+o, path, failure) for p in ('full', 'dirty')
                        for o in ('off', 'count', 'trace') for path in ('resident', 'store')
                        for failure in ('user-fail', 'oog', 'fault')}
            require(cells == expected, 'R08 G1 rejection/recovery probe coverage incomplete')
            result[group] = dict(status='PASS', sequences=summary['executed_sequences'],
                                rejection_recovery_sequences=len(cells), backend='software-mmu')
        else:
            from e08_g2_upstream import verify as objects
            result[group] = objects(side, source)
        if applicability['unrelated_changes'] or producer.get('base_commit')!=source.get('base_commit'):
            result[group]=dict(result[group],source_applicability=applicability)
    return result


def inventory(directory):
    return {p.relative_to(directory).as_posix(): sha(p) for p in directory.rglob('*') if p.is_file()}


def verify(directory):
    from e08_group_build import verify as build_verify
    from e08_group_run import verify as raw_verify
    from e08_g6_representatives import verify as cache_verify
    from e08_g7_native_tests import verify as organization_verify
    directory = Path(directory).resolve()
    protocol = read(directory / 'protocol.json')
    require(protocol['matrix'] == plan(), 'R08 preregistered representative matrix changed')
    seal = read(directory / 'seal.json')
    require(all(not Path(n).is_absolute() and '..' not in Path(n).parts and
                (directory/n).resolve().is_relative_to(directory) and sha(directory/n) == h
                for n,h in seal.items()), 'R08 frozen raw/artifacts changed')
    source = verify_provenance(directory)
    verify_inputs(directory / 'replay', protocol['replay_inputs'])
    require(build_verify(directory / 'build')['files'] == source['files'], 'R08 build/source differs')
    for name, reference in protocol.get('reused_builds', {}).items():
        require(name in {family+'-'+probe for family in ('G3','G4') for probe in ('off','count','trace')},
                'unknown reused build identity')
        copied=directory/'build'/name
        reused=read(copied/'reuse.json');producer=verify_provenance(copied)
        require(sha(copied/'resolved.json')==reference['manifest_sha256']
                and reused['original_build']==reference['path'],'copied representative build/source differs')
        if 'source_applicability' in reused:
            from source_applicability import verify as verify_applicability
            verify_applicability(reused['source_applicability'],producer,source,'e08-'+name.split('-')[0]+'-build')
        else:
            require(producer==source,'legacy copied representative build/source differs')
    upstream = verify_upstream(directory / 'upstream', source)
    origins=protocol.get('raw_origins',{})
    if origins:
        reuse=read(directory/'raw-reuse.json')
        require(reuse['source_commit']==source['base_commit'] and set(origins)==set(reuse['jobs']),
                'raw reuse source/population differs')
        require(set(origins)<=set(j['id'] for j in protocol['matrix']['jobs']),'unknown reused representative')
        for name,item in reuse['jobs'].items():
            require(origins[name]==item.get('original_build',reuse.get('original_build')) and item['driver_changed'] is False,
                    'reused raw belongs to a changed observer')
            require(all(not Path(n).is_absolute() and '..' not in Path(n).parts and
                        sha(directory/'raw'/name/n)==digest for n,digest in item['files'].items()),
                    'reused raw was rewritten')
    rows = []
    for job in protocol['matrix']['jobs']:
        side = directory / 'raw' / job['id']
        observed = read(side / 'host.json')
        check_snapshot(protocol['host'], observed['before'])
        check_snapshot(protocol['host'], observed['after'])
        rows.append(raw_verify(directory / 'build', side, job,
                               original_build=Path(origins.get(job['id'],protocol['original_build']))))
    groups = matched(rows)
    cache = cache_verify(directory / 'build', directory / 'G6', original_build=Path(protocol.get('cache_original_build',protocol['original_build'])))
    organization = organization_verify(directory / 'build', directory / 'G7-native',
                                       original_build=Path(protocol.get('organization_original_build',protocol['original_build'])))
    extra={}
    if (directory/'build/host-observers/manifest.json').is_file():
        from e08_host_observers import verify as host_observers
        host_proof=host_observers(directory)
        require(host_proof==read(directory/'host-observer-verification.json'),'Host observer proof changed')
        extra['host_observers']=host_proof
    else:
        require(not (directory/'host-observer-source').exists(),'incomplete Host observer composition')
    return dict(schema='txplane.e08.representatives.result.v1', status='PASS', **extra,
        source_commit=source['base_commit'], source_patch_sha256=source['patch_sha256'],
        source_dirty=source['dirty'], backend_probe_groups=groups, upstream=upstream, cache=cache,
        organization_components=organization,
        full_event='NOT_VERIFIED', H6_S='NOT_VERIFIED', formal_sampling=False,
        scope='G1--G7 declared representative semantics only; W-SMOKE A--F and PGO representatives are separate')


def prepare_build(out, owner_path, reuse):
    """Build in the final location so recorded executable and request paths remain valid."""
    from e08_group_build import prepare
    require(out.is_relative_to(ROOT/'experiments/results/E08') and not out.exists(),
            'E08 preparation needs a fresh canonical output')
    owner = read(owner_path)
    require_released(owner)
    os.environ['TXPLANE_ACTIVITY_LOCK'] = owner['activity_lock']
    out.mkdir(parents=True)
    with exclusive() as lease:
        prepare(ROOT, out/'build', lease=lease, reuse=reuse)
        receipt = dict(manifest_sha256=sha(out/'build/manifest.json'), reused_builds=build_references(reuse))
        write(out/'prepared-build.json', receipt)
    return receipt


def build_references(reuse):
    return {name: dict(path=str(Path(path).resolve()), manifest_sha256=sha(Path(path)/'resolved.json'))
            for name, path in (reuse or {}).items()}


def prepared_references(out):
    require({p.name for p in out.iterdir()} == {'build', 'prepared-build.json'},
            'expected only the sealed E08 preparation, before fresh observations')
    receipt = read(out/'prepared-build.json')
    require(receipt['manifest_sha256'] == sha(out/'build/manifest.json'), 'E08 preparation manifest changed')
    return receipt['reused_builds']


def execute(out, owner_path, inputs, *, reuse_builds=None, prepared=False):
    from configured_build import options
    from e08_group_build import prepare
    from e08_group_run import execute as native
    from e08_g6_representatives import execute as cache
    from e08_g7_native_tests import execute as organization_tests
    owner = read(owner_path)
    observation = require_released(owner)
    os.environ['TXPLANE_ACTIVITY_LOCK'] = owner['activity_lock']
    require(out.is_relative_to(ROOT / 'experiments/results/E08'), 'R08 canonical local output required')
    if prepared:
        require(not reuse_builds, 'prepared E08 artifacts already own their producer references')
        references = prepared_references(out)
    else:
        require(not out.exists(), 'preserve the previous R08 attempt; select a new run-id')
        out.mkdir(parents=True)
        references = build_references(reuse_builds)
    source = record_source(ROOT, out)
    replay = {n:h for n,h in source['files'].items() if n.startswith('experiments/support/runner/')}
    replay.update(configuration_replay_inputs(source['files']))
    seal_inputs(ROOT, out / 'replay', replay, source['files'])
    freeze_opt012_design(ROOT, out)
    cpu = selected_cpu()
    protocol = dict(schema='txplane.e08.representatives.protocol.v1', matrix=plan(), cpu=cpu,
                    host=topology(cpu), original_build=str(out / 'build'), replay_inputs=replay)
    if references:
        protocol['reused_builds'] = references
    write(out / 'protocol.json', protocol)
    write(out / 'configuration.json', options(ROOT, dict(pgo=False, scope='R08 representative correctness')))
    write(out / 'coordination.json', dict(owner=owner, observation=observation))
    try:
        (out / 'upstream').mkdir()
        # These builders take their own shared reservation. Never wrap them in
        # another exclusive lease or launch another experiment's campaign.
        if 'G1' not in inputs:
            from e07_experiment import prepare as cleanup, execute as observe_cleanup
            side = out / 'upstream/G1'
            cleanup(ROOT, side, 'consistency', current_protocol=True)
            observe_cleanup(ROOT, side)
        if 'G2' not in inputs:
            from e07_g2_scale_main import STUDIES, kinds, host_layout, prepare as objects, run_batch
            from e07_g2_isolated_build import inputs as compiler_inputs
            from e08_g2_upstream import freeze_workspace
            side = out / 'upstream/G2'
            sources = compiler_inputs()
            arms = dict.fromkeys(arm for study in STUDIES for arm in kinds(study))
            layouts = {arm: host_layout(side / 'host', arm, sources) for arm in arms}
            kernel = None
            for study in STUDIES:
                kernel = objects(side / study, study, 'equivalence', cpu, layouts, kernel)
                freeze_workspace(ROOT, side / study / 'fixture/work', source['files'])
                run_batch(side / study, True)
        with exclusive() as lease:
            for group, path in inputs.items():
                from source_applicability import require_applicable
                require_applicable(upstream_source(path,group),source,'e07-'+group+'-evidence')
                if group == 'G2':
                    from e08_g2_upstream import archive
                    archive(path, out / 'upstream' / group, source)
                else:
                    shutil.copytree(path, out / 'upstream' / group)
            verify_upstream(out / 'upstream', source)
            if prepared:
                from e08_group_build import verify as verify_build
                require(verify_build(out/'build')['files'] == source['files'], 'E08 preparation/source mismatch')
            else:
                prepare(ROOT, out / 'build', lease=lease, reuse=reuse_builds)
            organization_tests(ROOT, out / 'build', out / 'G7-native', cpu)
            for index, job in enumerate(protocol['matrix']['jobs']):
                side = out / 'raw' / job['id']
                before = snapshot(cpu)
                check_snapshot(protocol['host'], before)
                native(ROOT, out / 'build', side, job, cpu)
                after = snapshot(cpu)
                write(side / 'host.json', dict(before=before, after=after))
                check_snapshot(protocol['host'], after)
                write(out / 'progress.json', dict(completed=index+1, total=len(protocol['matrix']['jobs'])))
            cache(ROOT, out / 'build', out / 'G6', cpu)
            require(source_identity(ROOT) == source['files'], 'R08 live source changed during run')
            write(out / 'seal.json', inventory(out))
            result = verify(out)
            write(out / 'verification.json', result)
            return result
    except BaseException as error:
        write(out / 'failure.json', dict(status='INTERRUPTED' if isinstance(error, KeyboardInterrupt) else 'FAIL',
              error=str(error), traceback=traceback.format_exc(), formal_sampling=False))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('all', 'prepare-build', 'verify', 'plan'))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--resource-owner', type=Path)
    parser.add_argument('--g1', type=Path)
    parser.add_argument('--g2', type=Path)
    parser.add_argument('--g3-build-run', type=Path, help='optional same-cohort G3 build output')
    parser.add_argument('--g4-build-run', type=Path, help='optional same-cohort G4 branch output')
    parser.add_argument('--g4-off-build', type=Path)
    parser.add_argument('--g4-trace-build', type=Path)
    parser.add_argument('--prepared-build', action='store_true', help='consume the sealed preparation at --output')
    args = parser.parse_args()
    if args.action == 'plan':
        result = plan()
    else:
        require(args.output is not None, '--output is required')
        if args.action == 'verify':
            result = verify(args.output)
        else:
            require(args.resource_owner, 'R08 requires the shared resource reservation')
            reused = {}
            for probe in ('off','trace'):
                if args.g3_build_run:reused['G3-'+probe]=args.g3_build_run/'builds'/('mixed-'+probe)
                if args.g4_build_run:reused['G4-'+probe]=args.g4_build_run/('build-'+probe)
            for probe, path in (('off', args.g4_off_build), ('trace', args.g4_trace_build)):
                if path:
                    require(not args.g4_build_run, 'choose a G4 branch build or individual probe builds')
                    reused['G4-'+probe] = path
            if args.action == 'prepare-build':
                require(not (args.g1 or args.g2 or args.prepared_build), 'preparation accepts build sources only')
                result = prepare_build(args.output.resolve(), args.resource_owner, reused)
            else:
                result = execute(args.output.resolve(), args.resource_owner,
                                 {g:p.resolve() for g,p in (('G1', args.g1), ('G2', args.g2)) if p},
                                 reuse_builds=reused, prepared=args.prepared_build)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
