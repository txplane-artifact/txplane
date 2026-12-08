"""Scoped source applicability; original provenance and native oracles stay intact.

This module reads identities only. It never builds, launches a workload, edits an
original bundle, or turns source equality into a successful experiment verdict.
Scopes are registered here, not supplied as caller-controlled exclude patterns.
"""
import hashlib
import json
import ast
import base64
import subprocess
from pathlib import Path

from compile_policy import select

ROOT = Path(__file__).resolve().parents[3]
SCHEMA = 'txplane.source-applicability.v1'
SYSTEM = ('chain/', 'vm/', 'kernel/', 'common/', 'sdk-and-tools/')
CONFIG = ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'txplane.toml', 'txplane.local.toml')
BUILD = ('.cargo/', 'scripts/txplane_config/', 'scripts/txplane_build_cache/')
BUILD_FILES = ('scripts/configure.py', 'scripts/build_tools/native_build_policy.py', 'scripts/build_tools/native_link_layout.py',
               'scripts/native_build_policy.py', 'scripts/native_link_layout.py',
               'scripts/build-toolchains.json', 'scripts/txplane-build.py')
RUNNER = 'experiments/support/runner/'
EXPERIMENTS = dict(zip(('E01','E02','E03','E04','E05','E06','E07','E08','E09'),
    ('e01-functional','e02-authorization','e03-domain-tradeoff','e04-control-security',
     'e05-composition-evolution','e06-cost-breakdown','e07-conditional-sharing','e08-consistency','e09-application')))
# These files coordinate, cache or validate an already frozen producer. They
# are retained in the full provenance and in the change ledger, not silently
# discarded. Actual source generators and measurement definitions are separate.
MAINTENANCE = {
    'acceptance_reuse.py', 'source_applicability.py', 'control_strict.py',
    'domain_acceptance.py', 'r07_closeout.py', 'build_storage.py', 'configured_build.py',
    'compile_policy.py', 'component_reuse.py', 'compiler_command.py', 'reuse_registry.py',
    'process_budget.py', 'experiment_timing.py', 'campaign_recommend.py', 'branch_campaign.py',
    'campaign_mixed.py', 'campaign_paper.py', 'runner_regression.py',
    # These preparation readers compare their actual schedules, required tests,
    # generator command, effective configurations and frozen products natively.
    'e10_prepare.py', 'e10_inputs.py', 'e10_directed.py',
    'control_mutant_build.py',  # Build-only adapter; effective inputs/products are checked separately.
    'e07_plot_support.py',  # Restores hash-bound presentation dependencies for the frozen collector.
}
SCOPES = ('strict-t1-t10', 'E01', 'E02', 'E03', 'E04', 'E05', 'E06', 'E07', 'E08', 'E09', 'E10',
          'e10-inputs', 'e10-directed', 'e06-diagnostic-build', 'e07-g3-build', 'e07-g5-build', 'e07-g6-build',
          'e07-G1-evidence', 'e07-G2-evidence', 'e07-G7-evidence', 'e08-G3-build', 'e08-G4-build')
BUILD_SCOPES = {
    'e07-g3-build': (('txplane_foundation_acceptance',),
                     ('w-security-placement-v1','w-security-rollback-v1','w-synthetic-guard-v1','w-mixed-state-guard-v2'),
                     ('e07_security.py','e07_guests.py','e07_g3_synthetic.py','e07_g3_trace_build.py',
                      'e07_g3_build_profile.py','e07_g3_matrix.py','build_workspace.py')),
    'e07-g5-build': (('txplane_frame_reuse_p2','txplane_frame_reuse_p3','txplane_frame_reuse_p4',
                      'txplane_perf_sensitive','txplane_foundation_acceptance'), (),
                     ('e07_r06_build.py','build_workspace.py','e07_g5_wire.py','e07_g5_p3.py','e07_g5_workload.py')),
    'e07-g6-build': (('txplane_perf_sensitive','txplane_foundation_acceptance'), (),
                     ('e07_r06_build.py','build_workspace.py','e07_g6_experiment.py')),
    'e06-diagnostic-build': (('txplane_perf_sensitive','txplane_foundation_acceptance',
                              'txplane_frame_reuse_p2','txplane_frame_reuse_p3','txplane_frame_reuse_p4',
                              'txplane_t8_function_kcall','txplane_t7_entryprobe','txplane_t7_call_router'),
                             ('w-mixed-state-guard-v2','w-synthetic-guard-v1','w-synthetic-function-v1','w-coin-v1'),
                             ('e06_r07_build.py','e06_r07_profile.py','e07_r06_build.py','build_workspace.py',
                              'e07_g3_synthetic.py','e07_g3_trace_build.py','e07_g3_build_profile.py',
                              'e07_g4_build.py','e07_g5_wire.py','e07_g5_p3.py','e07_g5_workload.py','e07_g3_matrix.py')),
    'e08-G3-build': (('txplane_foundation_acceptance',),
                     ('w-mixed-state-guard-v2','w-synthetic-guard-v1'),
                     ('e07_g3_synthetic.py','e07_g3_trace_build.py','e07_g3_build_profile.py',
                      'e07_g3_matrix.py','e07_security.py','e07_guests.py','build_workspace.py')),
    'e08-G4-build': (('txplane_foundation_acceptance','txplane_t8_function_kcall'),
                     ('w-synthetic-function-v1','w-mixed-state-guard-v2','w-synthetic-guard-v1'),
                     ('e07_g4_build.py','e07_g3_synthetic.py','e07_g3_trace_build.py',
                      'e07_g3_build_profile.py','e07_g3_matrix.py','build_workspace.py')),
}
# Only named validation/reuse functions (or E04's build orchestration, whose
# effective compiler inputs/products are checked separately) may be projected.
# Every other statement, constant and newly added function is protected. The
# separate import projection below is limited to a missing standard-library
# import in a completion adapter; it cannot conceal a sampler/oracle change.
# The proof retains the complete original texts so detached verification can
# reconstruct these projections instead of trusting a supplied function hash.
CODE_PROJECTIONS = {
    'E07': {'e07_experiment.py': ('collect',)},
    'e07-G1-evidence': {'e07_experiment.py': ('collect',)},
    'E04': {'control_counterfactual.py': ('build',)},
    'e07-g5-build': {'e07_g5_current.py': ('reuse','checked_build','seal_build','verify_functional',
        'verify_probes','verify_admission','check_effect_receipts','check_cell','collect_samples')},
    'e08-G3-build': {'e08_group_build.py': ('reuse_build','verify')},
    'e08-G4-build': {'e08_group_build.py': ('reuse_build','verify')},
    'E10': {'e10_experiment.py': ('_prepare_inputs','verify_admission','_check_configuration',
        'prepared','replay_matrix','collect','_register_attempt')},
}
CODE_IMPORT_PROJECTIONS = {
    'E07': {'e07_r06.py': ('sys',)},
    'e07-G1-evidence': {'e07_r06.py': ('sys',)},
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=False, allow_nan=False).encode()).hexdigest()


def policy_sha256():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def t9_replay_input(name):
    path = Path(name)
    return (path.parent.as_posix() in ('scripts/acceptance', 'scripts')
            and path.suffix == '.py'
            and (path.name.startswith('t9-') or path.name == 't9_suite_inventory.py'))


def _native_input(name, *, tests):
    if not name.startswith(SYSTEM):
        return False
    parts = Path(name).parts
    if not tests and set(parts) & {'tests', 'benches', 'examples', 'docs'}:
        return False
    return not (set(parts) & {'target', 'out', '__pycache__'})


def inputs(files, scope, *, root=ROOT):
    """Conservative registered dependency populations, with included data kept.

    Native source changes are never inferred to be harmless from their filename.
    A narrower target-specific proof may be added separately; these scopes keep
    all native production sources, including unknown additions under those roots.
    """
    if scope not in SCOPES:
        raise ValueError('unknown source applicability scope: ' + str(scope))
    strict = scope == 'strict-t1-t10'
    native_tests = strict or scope == 'e10-directed'
    selected = {n:h for n,h in files.items() if _native_input(n, tests=native_tests)
                or n in CONFIG + BUILD_FILES or n.startswith(BUILD)}
    if scope not in ('strict-t1-t10','e10-inputs','e10-directed'):
        selected.update({n:h for n,h in files.items() if n.startswith('experiments/support/transaction-driver/')})
    if strict:
        for name in ('experiments/workloads/w-callback-v1.json', 'experiments/workloads/w-app-liquidation-v1.json'):
            if name in files:
                selected[name] = files[name]
        # The complete native suites, fixture definitions and launchers remain
        # protected. This E04-only fixture is not referenced by T1--T10 or by
        # its native component tests; it must not force a strict-suite rerun.
        selected.update({n:h for n,h in files.items() if
            n.startswith(('scripts/', 'contract-examples/')) and
            not n.startswith('contract-examples/txplane_control_security/')})
        # Source/profile preparation used by the strict umbrella is a dependency.
        for n in (RUNNER+'strict_artifacts.py', RUNNER+'performance_host.py', RUNNER+'workspace_paths.py'):
            if n in files:selected[n]=files[n]
    elif scope in BUILD_SCOPES:
        projects, workloads, helpers = BUILD_SCOPES[scope]
        prefixes = tuple('contract-examples/'+p+'/' for p in projects) + tuple(
            'experiments/workloads/'+p+'/' for p in workloads)
        selected.update({n:h for n,h in files.items() if n.startswith(prefixes)
                         or n in {RUNNER+p for p in helpers}})
    elif scope in ('e10-inputs', 'e10-directed'):
        projects = ('txplane_perf_sensitive', 'txplane_foundation_acceptance',
                    'txplane_fib_entry1', 'txplane_t7_object_effect_probe')
        selected.update({n:h for n,h in files.items() if any(
            n.startswith('contract-examples/'+p+'/') for p in projects)})
        # Input schedule / directed required-test sets are compared by their
        # native verifier. The Python coordinator's file hash is provenance,
        # while native generator/test code and the frozen products remain inputs.
    elif scope in ('e07-G1-evidence','e07-G2-evidence','e07-G7-evidence'):
        group = scope.split('-')[1]
        projects = ('txplane_perf_sensitive','txplane_foundation_acceptance')
        projects += {'G1':('txplane_private_reset',),'G2':('txplane_ipc_object',),
                     'G7':('txplane_execution_organization',)}[group]
        selected.update({n:h for n,h in files.items() if any(
            n.startswith('contract-examples/'+p+'/') for p in projects)})
        for n,h in files.items():
            if n.startswith(RUNNER) and '/' not in n[len(RUNNER):]:
                name=Path(n).name
                if (group=='G1' and name.startswith('e07_') and name not in MAINTENANCE and not name.startswith(tuple('e07_g'+str(i)+'_' for i in range(2,8)))
                        or group=='G2' and name.startswith('e07_g2_')
                        or group=='G7' and name.startswith('e07_g7_') and name!='e07_g7_r06_admission.py'
                        or name in ('execution_protocol.py','e07_stats.py')):
                    selected[n]=h
    else:
        experiment = scope[:3] if scope.startswith('E') else ('E08' if scope.startswith('e08-') else 'E07')
        prefix='experiments/'+EXPERIMENTS.get(experiment,'parallel')+'/'
        selected.update({n:h for n,h in files.items() if n.startswith(prefix)
                         and not set(Path(n).parts)&{'tests','evidence','reports','results'}})
        selected.update({n:h for n,h in files.items() if n.startswith('contract-examples/')})
        if experiment == 'E05':
            selected.update({n:h for n,h in files.items() if t9_replay_input(n)})
        # Build reuse must retain actual generators. Evidence reuse instead
        # compares the original frozen products and the experiment definitions.
        for n,h in files.items():
            if n.startswith('experiments/workloads/'):
                if experiment != 'E04' and n.startswith('experiments/workloads/control-security/'):
                    continue
                if experiment != 'E08' and n.startswith('experiments/workloads/w-backend-crossover-v1/'):
                    continue
                selected[n]=h
            if n.startswith(RUNNER) and '/' not in n[len(RUNNER):]:
                base = Path(n).name
                family = base.startswith(experiment.lower()+'_')
                if experiment == 'E01':family |= base.startswith(('real_', 't6_'))
                if experiment == 'E03':family |= base.startswith(('domain_', 'r07_'))
                if experiment == 'E04':family |= base.startswith('control_')
                family |= base in ('execution_protocol.py','e07_stats.py')
                if family and base not in MAINTENANCE and not base.startswith('test_'):
                    selected[n]=h
        if experiment != 'E04':
            selected = {n:h for n,h in selected.items()
                        if not n.startswith('contract-examples/txplane_control_security/')}
    # An include_str!/include_bytes! dependency stays protected even if named
    # README.md. The raw configuration is an evidence input, not a compiler key.
    if not selected:
        # Do not grant equivalence to an empty/unrecognised synthetic population.
        selected = dict(files)
    retained = [n for n in selected if strict and n.startswith(('scripts/', 'vm/scripts/'))
                and Path(n).suffix in ('.sh','.py')]
    return select(selected, root=root, inventory=files, included=retained)


def _source_bytes(source, name, root, witness):
    expected = source['files'][name]
    if witness is not None:
        data = base64.b64decode(witness, validate=True)
    else:
        path = Path(root) / name
        if path.is_file():
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() == expected:
                return data
        data = subprocess.check_output(['git', '-C', str(root), 'show', source['base_commit'] + ':' + name],
                                       stderr=subprocess.PIPE)
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('source witness differs: ' + name)
    return data


def config_values_sha256(data):
    """Hash the complete typed project TOML, independent of its textual formatting."""
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib
    parsed = tomllib.loads(data.decode('utf-8'))
    try:
        return digest(parsed)
    except (TypeError, ValueError) as error:
        raise ValueError('unsupported project configuration value') from error


def config_projection(original, consumer, root, witnesses=None):
    name = 'txplane.toml'
    old, new = (source['files'].get(name) for source in (original, consumer))
    if old is None or new is None or old == new:
        return None
    layout = original.get('layout', {}).get(name)
    if not layout or layout != consumer.get('layout', {}).get(name) or layout['mode'] not in ('100644', '100755'):
        return None
    values, retained = {}, {}
    for label, source in (('producer', original), ('consumer', consumer)):
        data = _source_bytes(source, name, root, (witnesses or {}).get(label))
        values[label] = config_values_sha256(data)
        retained[label] = base64.b64encode(data).decode('ascii')
    return dict(file_sha256=dict(producer=old, consumer=new), values_sha256=values, witnesses=retained)


def _project_code(source, name, ignored, root, witness=None, ignored_imports=()):
    data = _source_bytes(source, name, root, witness)
    tree=ast.parse(data,filename=name)
    tree.body=[node for node in tree.body if not isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))
               or node.name not in ignored]
    for node in tree.body:
        if isinstance(node,ast.Import):
            node.names=[alias for alias in node.names
                        if alias.name not in ignored_imports or alias.asname is not None]
    tree.body=[node for node in tree.body if not isinstance(node,ast.Import) or node.names]
    for node in ast.walk(tree):
        if isinstance(node,(ast.Module,ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) and node.body:
            first=node.body[0]
            if isinstance(first,ast.Expr) and isinstance(first.value,ast.Constant) and isinstance(first.value.value,str):
                node.body=node.body[1:]
    return hashlib.sha256(ast.dump(tree,include_attributes=False).encode()).hexdigest(),base64.b64encode(data).decode()


def assess(original, consumer, scope, *, root=ROOT, witnesses=None):
    before, after = inputs(original['files'], scope, root=root), inputs(consumer['files'], scope, root=root)
    retained={}
    config = config_projection(original, consumer, root, (witnesses or {}).get('txplane.toml'))
    if config:
        before['txplane.toml'] = config['values_sha256']['producer']
        after['txplane.toml'] = config['values_sha256']['consumer']
        retained['txplane.toml'] = config['witnesses']
    functions=CODE_PROJECTIONS.get(scope,{})
    imports=CODE_IMPORT_PROJECTIONS.get(scope,{})
    for filename in sorted(set(functions) | set(imports)):
        ignored=functions.get(filename,())
        name=RUNNER+filename;retained[name]={}
        for label,source,selected in (('producer',original,before),('consumer',consumer,after)):
            if name not in source['files']:continue
            witness=(witnesses or {}).get(name,{}).get(label)
            selected[name],retained[name][label]=_project_code(
                source,name,ignored,root,witness,imports.get(filename,()))
    def entry(source, name):
        return {'sha256':source['files'][name], 'layout':source.get('layout', {}).get(name)} if name in source['files'] else None
    changed = [n for n in sorted(set(original['files']) | set(consumer['files']))
               if entry(original,n) != entry(consumer,n)]
    dependencies = set(before) | set(after)
    def projected(source, selected, name):
        return {'sha256':selected[name], 'layout':source.get('layout',{}).get(name)} if name in selected else None
    blocked = [n for n in sorted(dependencies) if projected(original,before,n)!=projected(consumer,after,n)]
    result=dict(schema=SCHEMA, policy_sha256=policy_sha256(), scope=scope,
        producer_commit=original.get('base_commit'), consumer_commit=consumer.get('base_commit'),
        producer_identity_sha256=digest(original), consumer_identity_sha256=digest(consumer),
        inputs={n:projected(original,before,n) for n in sorted(dependencies)},
        changed_inputs=blocked, unrelated_changes=[n for n in changed if n not in blocked],
        applicable=not blocked,
        checks_required=['original provenance', 'native artifact/raw integrity',
                         'effective options and tools', 'native protocol and backend'])
    if config:
        result['configuration'] = dict(file_sha256=config['file_sha256'], values_sha256=config['values_sha256'])
    if retained:result['code_witnesses']=retained
    return result


def require_applicable(original, consumer, scope, *, root=ROOT):
    record = assess(original, consumer, scope, root=root)
    if not record['applicable']:
        raise ValueError(scope+' relevant source inputs differ: '+', '.join(record['changed_inputs'][:12]))
    return record


def verify(record, original, consumer, scope, *, root=ROOT):
    expected = assess(original, consumer, scope, root=root,witnesses=record.get('code_witnesses'))
    if not expected['applicable']:
        raise ValueError(scope+' relevant source inputs differ: '+', '.join(expected['changed_inputs'][:12]))
    if record != expected:
        raise ValueError('source applicability receipt changed or belongs to another scope/source pair')
    return expected


def live_build(build, root, scope, manifest_source):
    """Assess an immutable base before deriving a new diagnostic fixture.

    The caller still freezes and checks its full live snapshot across the new
    operation. Only the comparison to a previous producer is dependency-scoped.
    """
    from build_storage import verify_provenance, source_identity, source_layout
    original=verify_provenance(build)
    if original['files']!=manifest_source:
        raise ValueError('base artifact manifest and original source differ')
    files=source_identity(root)
    current=dict(files=files,layout=source_layout(root,files),
        base_commit=subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip(),
        snapshot_kind='working-tree; full operation freeze remains required')
    return files,require_applicable(original,current,scope,root=root)
