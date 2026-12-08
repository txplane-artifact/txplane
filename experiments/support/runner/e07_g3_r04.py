"""R04 entry: one registered G3 catalog, shared sampler, canonical result paths.

Plans are not measurements. Preparation and diagnostics never issue paper PASS.
Existing historical G3 entry points and sealed artifacts keep their identities.
"""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import re

from e05_comp import write
from e07_security import ROOT, sha
from real_evidence import require
from result_layout import run_directory
import release_index

CASE = 'E07-SEMANTIC-PLACEMENT-SEC'
SCHEMA = 'txplane.e07.g3-r04-registration.v2'


def current_config():
    from copy import deepcopy
    from e07_g3_defined_capacity import POLICY
    return dict(protocol_version=4, sampling_revision=2, mode='four-positions', capacity_policy=deepcopy(POLICY))


def registration(config=None):
    import e07_g3_sampling as sampling
    config = config if config is not None else current_config()
    version = config.get('protocol_version')
    require(version in (3, 4) and config.get('mode','four-positions') == 'four-positions', 'R04 registration requires a known four-position catalog')
    scenarios = sampling.selected_scenarios(config)
    count = len(sampling.timing_scenarios(config))
    release_policy = release_index.read(ROOT / release_index.POLICY)
    release_index.check_policy(release_policy)
    value = dict(schema=SCHEMA if version == 4 else 'txplane.e07.g3-r04-registration.v1', case_id=CASE, status='PLAN_NOT_MEASUREMENT',
        protocol_version=version, matrix=[asdict(s) for s in scenarios],
        comparisons=sampling.comparisons(config),
        order=[sampling.positions(config, b) for b in range(12)],
        roles=sampling.roles(config), independent_blocks=12, scenario_count=len(scenarios),
        cell_count=count*4*12, planned_successful_steady_transactions=count*4*12*sampling.roles(config).count('steady'),
        planned_timing_transactions=count*4*12*len(sampling.roles(config)),
        calibration_and_negative_transactions='separate; excluded from successful TPS',
        formal_timing_eligible=False,
        stopping_rule='Stop affected sampling on correctness, capacity, identity or infrastructure failure; retain all originals; no speed-based retry or exclusion.',
        long_term_archive=release_policy['long_term_archive'],
        historical_dependency='Old 135-file source archive remains external; no historical performance is relabelled.')
    if config.get('sampling_revision', 1) == 2:
        value['sampling_revision'] = 2
    from e07_g3_capacity import policy
    if policy(config):
        value.update(capacity_policy=policy(config),timing_scenario_count=count,
                     capacity_scenarios=sampling.capacity_rows(config),
                     protected_invocations='N', actual_cross_domain_calls_per_successful_step=2)
    return value


def initialize(out, config=None):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    write(out/'registration.json', registration(config))
    return out


def prepare(out, families=('mixed', 'nr', 'gs'), probes=('off', 'trace'), *, config=None):
    """Independent family/probe builds; all S points reuse each verified build."""
    from performance_host import exclusive
    from build_storage import source_identity
    out = initialize(out, config)
    frozen = source_identity(ROOT)
    records = {}
    require(all(f in ('mixed','nr','gs') for f in families),'unknown G3 build family')
    require(all(p in ('off','trace') for p in probes),'R04 needs separate off/trace builds')
    def build_one(job):
        family,probe=job
        build = out/'builds'/f'{family}-{probe}'
        if family == 'mixed':
            from e07_g3_synthetic import prepare as build_mixed
            build_mixed(build, probe=probe, borrowed_v4=True, mixed=True)
        elif family == 'nr':
            from e07_security import prepare as build_nr
            build_nr(build, four_positions=True, borrowed_v4=True, probe=probe)
        else:
            from opt009_grant_shape import prepare as build_gs
            build_gs(None, build, borrowed_v4=True, probe=probe)
        require(source_identity(ROOT) == frozen, 'source changed during R04 preparation')
        return f'{family}-{probe}',dict(path=build.relative_to(out).as_posix(), sha256=sha(build/'resolved.json'))
    from intra_execution import parallel_map
    records.update(parallel_map('E07-G3-builds',[(f,p) for f in families for p in probes],build_one,phase='build',out=out))
    write(out/'builds.json',records)
    return records


def check_sampling_config(config):
    require(config.get('protocol_version') == 4 and config.get('mode', 'four-positions') == 'four-positions',
            'R04 main sampling requires protocol_version=4, four-positions')
    require(type(config.get('sampling_revision')) is int and config['sampling_revision'] == 2,
            'new R04 sampling requires sampling_revision=2')
    require(config.get('capacity_policy') == current_config()['capacity_policy'],
            'new R04 sampling requires the registered N=48/64 capacity_policy')
    builds = config.get('builds')
    require(isinstance(builds, dict) and set(builds) == {'nr', 'gs', 'mixed'} and
            all(isinstance(path, (str, Path)) and (Path(path)/'resolved.json').is_file() for path in builds.values()),
            'R04 sampling requires the nr, gs and mixed build manifests')
    admission = config.get('admission')
    require(isinstance(admission, dict) and isinstance(admission.get('path'), (str, Path)) and
            Path(admission['path']).is_file() and isinstance(admission.get('sha256'), str) and
            re.fullmatch(r'[0-9a-f]{64}', admission['sha256']) and sha(admission['path']) == admission['sha256'],
            'R04 sampling requires the frozen admission file and its matching sha256')


def sample(config, out):
    import e07_g3_sampling as sampling
    require(config.get('protocol_version') == 4 and config.get('mode', 'four-positions') == 'four-positions',
            'R04 main sampling requires protocol_version=4, four-positions')
    return sampling.run(config, out)


def diagnostic_builds(build_run):
    """Diagnostics enter admission only against all three measured families."""
    build_run = Path(build_run).resolve()
    records = json.loads((build_run/'builds.json').read_text())
    required = ('nr-off', 'gs-off', 'mixed-off')
    require(all(name in records for name in required),
            'diagnose requires NR, GS and mixed off builds; mixed-only preparation supports capacity only')
    result = {}
    for name in required:
        record = records[name]
        build = (build_run/'builds'/name).resolve()
        require((build_run / record['path']).resolve() == build and sha(build/'resolved.json') == record['sha256'],
                'diagnostic build identity changed: ' + name)
        result[str(build)] = record['sha256']
    return result


def lifecycle(args, runner):
    """Explicit --e07-g3-config connects R04 to experiments/run.sh."""
    require(args.profile == 'paper', 'R04 formal sampler uses --profile full; diagnostics have a separate entry')
    config = json.loads(Path(args.e07_g3_config).read_text()) if args.e07_g3_config else None
    if args.dry_run or args.action == 'list':
        print(json.dumps(registration(config), ensure_ascii=False, indent=2)); return 0
    require(args.run_id, 'R04 requires a new explicit --run-id')
    out = run_directory(ROOT/'experiments/results', 'E07', 'paper', args.run_id)
    if args.action == 'prepare':
        initialize(out, config)
        print(str(out/'registration.json')); return 0
    require(args.action in ('run','all','collect','verify','plot'), 'unsupported R04 action')
    if args.action in ('run', 'all'):
        require(args.e07_g3_config, '--e07-g3-config is required; prepared artifacts alone are not admission')
        result = sample(config, out)
    if args.action in ('all','plot') or (args.action in ('verify','collect') and (out/'acceptance.json').is_file()):
        from e07_g3_report import render, load_formal
        result, cells, provenance = load_formal(out)
        if args.action in ('all','plot'):
            render(result, cells, out/'report', provenance)
    elif args.action in ('collect','verify'):
        import e07_g3_sampling as sampling
        result = sampling.verify(out, collect=args.action == 'collect')
    print(json.dumps(dict(directory=str(out), status=result['status'],
        formal_timing_eligible=result.get('formal_timing_eligible', False))))
    return 0 if result.get('formal_timing_eligible', False) else 2


def main():
    from experiment_profile import protocol_profile, public_profile
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('plan', 'prepare', 'capacity', 'verify-capacity', 'verify-diagnostics',
                                           'verify-words', 'diagnose', 'real-gates', 'admit', 'run', 'verify', 'closeout'))
    parser.add_argument('--run-id')
    parser.add_argument('--capacity-evidence', '--evidence', dest='evidence', type=Path,
                        help='sealed gate evidence.json alongside its raw directories')
    parser.add_argument('--evidence-sha256', help='expected gate evidence digest from the producer or delivery index')
    parser.add_argument('--off-build', type=Path, help='local copy of the original Mixed off build')
    parser.add_argument('--trace-build', type=Path, help='local copy of the original Mixed trace build')
    parser.add_argument('--profile', type=public_profile, choices=('quick', 'full'), default='full')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--delivery', type=Path, help='hashed post-sampling delivery evidence input')
    parser.add_argument('--build-run-id', help='prepared build batch for the selected admission or diagnostic action')
    parser.add_argument('--cpu', type=int)
    parser.add_argument('--capacity-boundary', action='store_true',
                        help='historical N64 policy; use the archived protocol 3 entry for this boundary')
    parser.add_argument('--families', nargs='+', choices=('mixed', 'nr', 'gs'), default=['mixed','nr','gs'])
    parser.add_argument('--probes', nargs='+', choices=('off','trace'), default=['off','trace'])
    args = parser.parse_args()
    args.profile = protocol_profile(args.profile)
    if args.action.startswith('verify-'):
        from e07_g3_r04_admission import load_evidence, verify_capacity, verify_diagnostics, verify_words
        gates = {'verify-words': ('mixed-words', verify_words),
                 'verify-capacity': ('mixed-capacity', verify_capacity),
                 'verify-diagnostics': ('mixed-diagnostics', verify_diagnostics)}
        kind, verifier = gates[args.action]
        if not (args.evidence and args.evidence_sha256 and args.off_build):
            parser.error(f'{args.action} requires --evidence, --evidence-sha256 and --off-build')
        if kind == 'mixed-diagnostics' and not args.trace_build:
            parser.error(f'{args.action} requires --trace-build')
        evidence_path = args.evidence.resolve()
        require(sha(evidence_path) == args.evidence_sha256, 'evidence digest differs from delivery')
        supplied = json.loads(evidence_path.read_text())
        root, evidence = load_evidence(dict(path=str(evidence_path), sha256=args.evidence_sha256),
                                      kind, supplied['builds'])
        policy = evidence.get('capacity_policy')
        if kind == 'mixed-capacity':
            from e07_g3_defined_capacity import POLICY as DEFINED_POLICY
            require(policy is None or policy == DEFINED_POLICY,
                    'use the archived protocol for the historical N=64 boundary')
        elif kind == 'mixed-diagnostics' and args.capacity_boundary:
            from e07_g3_capacity import POLICY
            require('capacity_policy' not in evidence or policy == POLICY, 'diagnostic capacity preregistration differs')
            policy = POLICY
        config = dict(protocol_version=4, capacity_policy=policy, builds={'mixed': str(args.off_build)})
        if args.trace_build:
            config['mixed_trace_build'] = str(args.trace_build)
        print(json.dumps(verifier(root, evidence, config), indent=2, sort_keys=True))
        return 0
    if not args.run_id:
        parser.error('--run-id required')
    config = json.loads(args.config.read_text()) if args.config else current_config()
    if args.capacity_boundary:
        parser.error('the N=64 boundary belongs to historical protocol 3; replay it with its frozen entry')
    out = run_directory(ROOT/'experiments/results', 'E07', args.profile, args.run_id)
    if args.action == 'plan':
        initialize(out, config); print(out/'registration.json')
    elif args.action == 'prepare':
        print(json.dumps(prepare(out, args.families, args.probes, config=config), indent=2))
    elif args.action in ('capacity', 'diagnose', 'real-gates', 'admit'):
        from performance_host import exclusive
        from e07_g3_r04_admission import SEMANTIC_GATES, run_capacity, mixed_evidence, real_evidence
        formal = args.action == 'admit'
        require(not formal or args.profile == 'paper', 'admit requires --profile full')
        require(args.build_run_id, f'{args.action} requires --build-run-id')
        build_run = run_directory(ROOT/'experiments/results', 'E07', 'paper' if formal else 'quick', args.build_run_id)
        off, trace = (build_run/'builds'/f'mixed-{probe}' for probe in ('off', 'trace'))
        identities = diagnostic_builds(build_run) if args.action != 'capacity' else None
        initialize(out, config)
        with exclusive():
            if args.action == 'capacity':
                result = run_capacity(off, out/'capacity', args.cpu, trace=trace,
                                      capacity_policy=config.get('capacity_policy'))
                if result['status'] == 'PASS':
                    from e07_g3_r04_admission import seal
                    proof = seal(out/'capacity', 'mixed-capacity', {str(off.resolve()): sha(off/'resolved.json')},
                                 cells=result['cells'],
                                 **(dict(capacity_policy=config['capacity_policy'],
                                         trace_build=dict(path=str(trace.resolve()/'resolved.json'),
                                                          sha256=sha(trace/'resolved.json')))
                                    if config.get('capacity_policy') else {}))
                    write(out/'capacity-reference.json', dict(path='capacity/evidence.json', sha256=proof['sha256']))
            else:
                references = {}
                if args.action == 'diagnose' or formal:
                    references = mixed_evidence(off, trace, out/'diagnostics', args.cpu, builds=identities,
                                                capacity_policy=config.get('capacity_policy'), share_capacity=formal)
                if args.action == 'real-gates' or (formal and 'mixed-diagnostics' in references):
                    builds = {family:str(build_run/'builds'/f'{family}-off') for family in ('nr','gs','mixed')}
                    trace_builds = {family:build_run/'builds'/f'{family}-trace' for family in ('nr','gs')}
                    references.update(real_evidence(dict(config, builds=builds), trace_builds, out/'real-gates', args.cpu))
                if formal:
                    complete = set(references) == set(SEMANTIC_GATES)
                    if complete:
                        write(out/'references.json', references)
                else:
                    complete = args.action == 'real-gates' or 'mixed-diagnostics' in references
                result = dict(status='PASS' if complete else 'INCOMPLETE', evidence=references, formal_timing_eligible=False)
        print(json.dumps(result, indent=2))
        return 0 if result.get('status') == 'PASS' else 2
    elif args.action == 'run':
        require(args.config is not None and args.profile == 'paper', 'formal run requires --config and --profile full')
        result = sample(config, out)
        print(json.dumps(result, indent=2))
        return 0 if result.get('formal_timing_eligible', False) else 2
    elif args.action == 'closeout':
        from e07_g3_sampling import closeout
        require(args.delivery is not None, 'closeout requires --delivery')
        result = closeout(out, args.delivery)
        print(json.dumps(result, indent=2))
        return 0 if result['acceptance']['formal_timing_eligible'] else 2
    else:
        from e07_g3_sampling import verify
        result = verify(out)
        if (out/'acceptance.json').exists():
            from e07_g3_report import load_formal
            result, _, _ = load_formal(out)
        print(json.dumps(result, indent=2))
        return 0 if result.get('formal_timing_eligible', False) else 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
