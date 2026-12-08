"""Protocol inventory and optional native readiness checks for an E01-E10 campaign.

This is not a result aggregator: a successful preflight never grants science_pass.
Matrix counts come from the same registered generators used by native execution.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
from strict_test_inventory import check as check_test_inventory

ROOT = Path(__file__).resolve().parents[3]


def coverage(expected, observed):
    """A scoped supplement or repeated success cannot stand in for a full matrix."""
    expected, observed = list(expected), list(observed)
    if not expected or len(set(expected)) != len(expected):
        raise ValueError('invalid registered coverage denominator')
    counts = Counter(observed)
    return dict(complete=Counter(expected)==counts, required=len(expected), observed=len(observed),
                missing=sorted(set(expected)-set(observed)), unexpected=sorted(set(observed)-set(expected)),
                duplicates=sorted(key for key,count in counts.items() if count!=1))


def critical_catalogs():
    from e05_comp import sample_plan
    from e07_g4_sampling import expected_gates
    from e07_g7_semantics import jobs
    return {'E05-COMP':[row['id'] for row in sample_plan('paper',(0,1,2))],
            'G4':['/'.join(map(str,(probe,*row))) for probe in ('off','trace') for row in sorted(expected_gates())],
            'G7':[row['id'] for row in jobs()]}


def catalog():
    from calibration_policy import policy
    from domain_workloads import plan as domain, canonical_performance_cases
    from control_workloads import plan as control
    from e05_experiment import CASES
    from e06_r07_diagnostics import catalog as diagnostics
    from e07_g3_r04 import registration as g3
    from e07_g3_r04_admission import SEMANTIC_GATES, REQUIRED_GATES
    from e07_g4_catalog import registration as g4
    from e07_r06 import plan as r06
    from e08_batch import NATIVE
    from e09_cases import CATALOG, PRIMARY
    from e10_contract import native_plan
    e02=runpy.run_path(str(ROOT/'experiments/e02-authorization/contract.py'))['manifest']('paper')
    d, c, r, s, f = domain('paper'), control('paper'), r06(), g3(), g4()
    try:
        parallel = native_plan('paper')
        e10 = dict(kind='strong-scaling', cells=len(parallel['cells']), blocks=parallel['blocks'],
                   core_points=parallel['host']['points'], transactions_per_cell=parallel['transactions_per_cell'],
                   transactions=sum(row['count'] for row in parallel['jobs']))
    except (OSError, ValueError) as error:
        e10 = dict(kind='strong-scaling', status='UNAVAILABLE', reason=str(error))
    catalogs=critical_catalogs()
    return dict(schema='txplane.experiment-preflight.v1', science_pass=False,
        calibration=policy(report_only=True),
        groups={
            'E01':dict(kind='finite-semantics', cases=9, seeds=3, repetitions=1, warmup=0),
            'E02':dict(kind='finite-semantics', cases=len(e02['cases']), conditions=e02['conditions'],
                       qualification='registered authorization matrix; full C1 proof remains separate'),
            'E03':dict(kind='paired-performance', semantic_cases=len(d['cases']),
                       performance_cells=len(canonical_performance_cases(d)), blocks=d['blocks'],
                       steady_per_block=d['measured_transactions'], automatic_extension=d['automatic_extension'],
                       tail_completion_gate=d['tail_completion_gate']),
            'E04':dict(kind='finite-semantics', cases=c['cases'], seeds=c['seeds'],
                       targets={key:len(value) for key,value in c['case_targets'].items()},
                       prerequisite='same-source strict T1-T10, H0, real counterfactuals and physical-effect checks'),
            'E05':dict(kind='finite-semantics', cases=list(CASES), composition_samples=len(catalogs['E05-COMP']),
                       requirement='run all three cases; full COMP matrix, not scoped scenario selection'),
            'E06':dict(kind='representative-diagnostics', sequences=len(diagnostics()),
                       qualification='declared stages and explicit residual; no full-path or latency-tail claim'),
            'G1':r['G1'], 'G2':r['G2'],
            'G3':dict(semantic_gates=list(SEMANTIC_GATES), final_gates=list(REQUIRED_GATES),
                       timing_cells=s['cell_count'], steady_transactions=s['planned_successful_steady_transactions']),
            'G4':dict(semantic_cells=len(catalogs['G4']), timing_transactions=f['planned_timing_transactions'],
                       requirement='both complete off/trace gates, strict proof and same-mechanism calibration'),
            'G5':r['G5'], 'G6':r['G6'], 'G7':dict(r['G7'],semantic_cells=len(catalogs['G7'])),
            'E08':dict(kind='finite-semantics', cases=list(NATIVE), seeds=3, artifact_rebuilds=1,
                       qualification='registered A-F evidence; universal H6 and archive release separate'),
            'E09':dict(kind='two-studies', functional_catalog=len(CATALOG), service_cases=len(PRIMARY),
                       studies=['E09-APP-FIT','E09-PGO-HOLDOUT'],
                       requirement='application functionality/service timing and PGO holdout; no standalone continuous TPS sampling'),
            'E10':e10},
        coverage_catalogs=catalogs,
        interpretation='readiness and registered workload only; execute owning native oracles for scientific acceptance')


def stable_abi_command(root):
    return [sys.executable, '-B', str(root/'common/txplane_abi/tests/stable_release.py')]


def check_stable_abi(root):
    command = stable_abi_command(root)
    checked = subprocess.run(command, cwd=root, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return dict(suite=7, status='PASS' if checked.returncode == 0 else 'FAIL',
                command=command, exit_code=checked.returncode, output=checked.stdout.strip())


def preflight(*, toolchains=False, targets=None, directory=None, continue_diagnostics=False):
    report=catalog()
    report['source_commit']=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    from build_readiness import plot_libraries, preflight as build_preflight
    from reviewer_recipes import select
    selected = select(targets)
    strict = [t for t in selected if t in ('E03','E04','E10') or t.startswith('E07-')]
    report['python']=sys.executable
    report['stable_abi'] = check_stable_abi(ROOT) if strict else dict(status='NOT_REQUIRED')
    report['test_inventory'] = dict(status='NOT_CHECKED' if strict else 'NOT_REQUIRED', targets=strict)
    if toolchains:
        build = build_preflight(ROOT, selected, strict, inventory=not targets)
        report['build_dependencies'] = build
        tools = build['checks']['toolchains']
        report['toolchains'] = tools['status']
        if tools['status'] == 'FAIL':
            report['toolchain_error'] = tools['error']
        plot = build['checks']['plot_libraries']
        missing_sources = build.get('missing_target_sources')
        if tools['status'] == 'PASS' or continue_diagnostics or missing_sources:
            report['test_inventory'] = check_test_inventory(ROOT, strict, directory or ROOT/'target/experiment-preflight',
                                                           continue_diagnostics=continue_diagnostics, missing_sources=missing_sources)
    else:
        try:
            plot = dict(status='PASS', detail=plot_libraries(ROOT))
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            plot = dict(status='FAIL', error=str(error))
    report['plot_libraries'] = plot
    report['plot_dependencies'] = {name: name in plot.get('detail', {}).get('versions', {})
                                   for name in ('numpy','matplotlib','six')}
    stable={key:report[key] for key in ('schema','calibration','groups','coverage_catalogs')}
    report['protocol_sha256']=hashlib.sha256(json.dumps(stable,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    ready_status = 'READY' if toolchains else 'INVENTORY_OK'
    report['status']=ready_status if all(report['plot_dependencies'].values()) else 'MISSING_PLOT_DEPENDENCIES'
    if toolchains and report['build_dependencies']['status'] == 'FAIL':
        report['status']='BUILD_DEPENDENCIES_FAILED'
    if report.get('toolchains') == 'FAIL':
        report['status']='TOOLCHAIN_FAILED'
    if report['stable_abi']['status'] == 'FAIL':
        report['status']='STABLE_ABI_FAILED'
    if report['test_inventory']['status'] == 'FAIL':
        report['status']='TEST_INVENTORY_FAILED'
    return report


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--toolchains',action='store_true', help='check build inputs, host requirements and compiled strict test inventories')
    parser.add_argument('--continue-diagnostics', action='store_true', help='check every applicable native inventory and report all failures (implies --toolchains)')
    parser.add_argument('--target', action='append', help='limit native checks to the selected experiment(s)')
    parser.add_argument('--coverage',type=Path,help='JSON mapping E05-COMP/G4/G7 to observed native job IDs; inventory check only')
    args=parser.parse_args(argv)
    if args.target and not (args.toolchains or args.continue_diagnostics):
        parser.error('--target requires --toolchains')
    directory = args.output.resolve().parent if args.output else None
    if directory and directory.is_relative_to(ROOT) and not any(
            directory.is_relative_to(base) for base in (ROOT/'experiments/results', ROOT/'target')):
        directory = ROOT/'target/experiment-preflight'
    report=preflight(toolchains=args.toolchains or args.continue_diagnostics, targets=args.target,
                     directory=directory, continue_diagnostics=args.continue_diagnostics)
    if args.coverage:
        observed=json.loads(args.coverage.read_text())
        if not observed or set(observed)-set(report['coverage_catalogs']):
            raise ValueError('unknown/empty coverage selection')
        report['coverage']={name:coverage(report['coverage_catalogs'][name],rows) for name,rows in observed.items()}
        if report['status'] in ('READY','INVENTORY_OK') and not all(row['complete'] for row in report['coverage'].values()):
            report['status']='INCOMPLETE_COVERAGE'
    if args.output:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='coverage_catalogs'},ensure_ascii=False,indent=2))
    return 0 if report['status'] in ('READY','INVENTORY_OK') else 2


if __name__=='__main__':raise SystemExit(main())
