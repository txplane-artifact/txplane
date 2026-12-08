"""R04 evidence admission, independently replayed before formal sampling.

Evidence manifests locate immutable raw files. Their claimed status is ignored:
the registered oracle for each gate is rerun. Missing delivery dependencies are
reported separately from permission to start the fixed performance schedule.
Long-term archive configuration may remain pending as specified by R00.
"""
import argparse
from copy import deepcopy
import hashlib
import json
import math
import re
import shutil
from pathlib import Path

from e05_comp import write
from e07_g3_matrix import PLACEMENTS
from e07_g3_mixed import cell, request, verify as verify_mixed
from e07_g3_mixed_replay import portable_inputs
from e07_g3_mixed_trace import analyze
from e07_security import sha
from e07_security_oracle import transcript
from real_evidence import require

SEMANTIC_GATES = ('mixed-words', 'mixed-capacity', 'mixed-diagnostics', 'real-rules', 'real-scope')
DELIVERY_GATES = ('clean-regression', 'same-mechanism-calibration', 'archive-reproduction')
REQUIRED_GATES = SEMANTIC_GATES + DELIVERY_GATES + ('sampling-completeness',)
DIAGNOSTIC_POINTS = ((64, 1, 1), (1024, 1, 1), (65536, 1, 1),
                     (1048576, 1, 1), (1024, 4096, 1), (1024, 1, 32))
CAPACITY_POINTS = ((1048576, 1, 1), (1024, 4096, 1), (1024, 1, 32))
WORD_CASES = tuple((1024, obj, offset) for obj in range(4)
                   for offset in (0, 128, 252)) + ((1048576, 3, 262140),)
def capacity_points(declared):
    from e07_g3_defined_capacity import POLICY as DEFINED_POLICY
    return CAPACITY_POINTS + ((1024,1,48),(1024,1,64)) if declared == DEFINED_POLICY else CAPACITY_POINTS


def diagnostic_points(declared):
    from e07_g3_defined_capacity import POLICY as DEFINED_POLICY
    return DIAGNOSTIC_POINTS[:-1] + ((1024,1,64),) if declared == DEFINED_POLICY else DIAGNOSTIC_POINTS


def capacity_point(n, declared):
    return bool(declared and f'MIX-1024-1-{n}' in declared['scenarios'])


def shared_capacity_cell(s, r, n, placement, probe, declared):
    """The same build, placement, request, seed and probe already ran in this admission."""
    if (s, r, n) in capacity_points(declared):
        if capacity_point(n, declared):
            return Path('boundary') / f'N{n}' / placement / probe
        if probe == 'off':
            return Path(f'MIX-{s}-{r}-{n}') / placement
    return None


INPUT_SCHEMA = 'txplane.e07.g3-r04-admission-input.v1'
EVIDENCE_SCHEMA = 'txplane.e07.g3-r04-evidence.v1'


def read(path):
    return json.loads(Path(path).read_text())


def reference(path):
    path = Path(path).resolve()
    return dict(path=str(path), sha256=sha(path))


def point(s, r, n):
    return dict(id=f'MIX-{s}-{r}-{n}', S=s, R=r, N=n)


def steps(n):
    return [('sample', None), ('negative', n - 1), ('recovery', None)]


def safe_path(root, name):
    require(isinstance(name, str) and name and not Path(name).is_absolute()
            and '..' not in Path(name).parts, 'invalid relative evidence path')
    value = Path(root) / name
    require(value.resolve().is_relative_to(Path(root).resolve()) and not value.is_symlink(),
            'evidence escapes its package')
    return value


def inventory(root):
    root = Path(root)
    return {str(path.relative_to(root)): sha(path) for path in sorted(root.rglob('*'))
            if path.is_file() and path.name != 'evidence.json'}


def seal(root, kind, builds, **fields):
    root = Path(root)
    value = dict(schema=EVIDENCE_SCHEMA, kind=kind, builds=builds,
                 files=inventory(root), original_root=str(root.resolve()), **fields)
    write(root / 'evidence.json', value)
    return reference(root / 'evidence.json')


def load_evidence(item, kind, identities):
    path = Path(item['path']).resolve()
    require(sha(path) == item['sha256'], 'evidence manifest changed')
    evidence = read(path)
    require(evidence.get('schema') == EVIDENCE_SCHEMA and evidence.get('kind') == kind,
            'wrong evidence kind/schema')
    require(evidence.get('builds') == identities, 'evidence belongs to different measured builds')
    require(isinstance(evidence.get('files'), dict) and evidence['files'], 'empty evidence inventory')
    for name, digest in evidence['files'].items():
        require(sha(safe_path(path.parent, name)) == digest, 'evidence bytes changed: ' + name)
    return path.parent, evidence


def gate_driver(build, placement, probe='off', rule='mixed'):
    prefix = 'host' if placement == 'host-reference' else 'plain'
    return Path(build) / (prefix + ('-' + probe if rule != 'gs' else '') + '-driver')



def raw_cell(root, evidence, name, driver=None, *, allow_setup=False, original_driver=None, original_directory=None):
    directory = safe_path(root, name)
    for filename in ('request.json', 'raw.jsonl'):
        key = str((directory / filename).relative_to(root))
        require(key in evidence['files'], 'unsealed raw evidence: ' + key)
    from e07_g3_execution import verify_command, absolute_locator
    require(driver is not None, 'missing frozen gate process driver')
    original_root = absolute_locator(evidence.get('original_root', str(Path(root).resolve())))
    process = verify_command(directory, read(directory / 'request.json'), driver,
        original_directory=original_directory or Path(original_root) / name, original_driver=original_driver,
        allow_setup=allow_setup)
    for filename, digest in process['files'].items():
        key = str((directory / filename).relative_to(root))
        require(evidence['files'].get(key) == digest, 'unsealed gate process evidence: ' + key)
    return directory


def sealed_tree(root, evidence, name):
    directory = safe_path(root, name)
    require(directory.is_dir(), 'missing sealed evidence directory')
    files = [path for path in directory.rglob('*') if path.is_file()]
    require(files, 'empty sealed evidence directory')
    for path in files:
        relative = str(path.relative_to(root))
        require(not path.is_symlink() and relative in evidence['files']
                and sha(path) == evidence['files'][relative], 'unsealed evidence file: ' + relative)
    return directory


def build_source(build, manifest):
    return manifest.get('source') or read(Path(build) / 'source.json')['files']


def trace_build(item, off, *, relocated=None):
    from e07_g3_trace_build import audit_kernel_probes
    manifest_path = (Path(relocated) / 'resolved.json' if relocated is not None else Path(item['path'])).resolve()
    require(sha(manifest_path) == item['sha256'], 'trace build manifest changed')
    trace, off = manifest_path.parent, Path(off).resolve()
    om, tm = read(off / 'resolved.json'), read(manifest_path)
    require(build_source(off, om) == build_source(trace, tm), 'off/trace source identity differs')
    require(tm.get('compiled_probe') == 'trace', 'diagnostics do not use separate trace build')
    for name, digest in tm['files'].items():
        require(sha(trace / name) == digest, 'trace artifact changed')
    require('build-options.json' in om['files'] and 'build-options.json' in tm['files'],
            'off/trace configuration is not sealed')
    require(read(off / 'build-options.json')['configuration'] ==
            read(trace / 'build-options.json')['configuration'], 'off/trace public configuration differs')
    require('kernel-probe-audit.json' in tm['files'] and
            read(trace / 'kernel-probe-audit.json') == audit_kernel_probes(trace, 'trace', write_output=False),
            'trace Kernel probe audit differs from actual artifact')
    return trace


def compare_request(actual, expected):
    actual, expected = deepcopy(actual), deepcopy(expected)
    # The script checksum identifies the historical generator. Semantic inputs,
    # seeds, artifact names and artifact hashes must still regenerate exactly.
    actual.pop('plan_sha256', None)
    expected.pop('plan_sha256', None)
    require(portable_inputs(actual) == portable_inputs(expected), 'gate input/build differs from registered request')


def semantic_fingerprint(directory):
    rows, req = transcript(Path(directory) / 'raw.jsonl', Path(directory) / 'request.json')
    records = []
    for raw in rows[1]['executions']:
        execution = raw['execution']
        receipt = deepcopy(execution['receipt'])
        receipt.pop('gas', None)
        receipt.pop('fee', None)
        # These records are emitted only by the diagnostic build. Preserve all
        # other trace entries (especially the canonical returned bytes), and
        # retain cache hit/miss counts while dropping its wall-clock timings.
        diagnostic = ('txplane-loaded-artifacts-v1;',
                      'txplane-workload-observation-v1;',
                      'txplane-suite4-observation-v1;',
                      'txplane-suite4-entry-bindings-v1;')
        trace = []
        for line in receipt.get('trace', []):
            if line.startswith(diagnostic):
                continue
            if line.startswith('txplane-suite4-cache-v1;'):
                line = ';'.join(field for field in line.split(';')
                                if not field.startswith(('parse_ns=', 'prelink_ns=')))
            if raw['role'] == 'capacity-rejection' and req['vectors'][0]['family'] == 'e07-g3-mixed-v5':
                from e07_g3_defined_capacity import normalize_fault
                line = normalize_fault(line)
            trace.append(line)
        if 'trace' in receipt:
            receipt['trace'] = trace
        # Diagnostic marker instructions can change gas, never business state.
        records.append(dict(role=raw['role'], receipt=receipt,
            before={k: v for k, v in execution['before'].items() if k != 'gas'},
            after={k: v for k, v in execution['after'].items() if k != 'gas'}))
    return dict(genesis=req['genesis'], steps=req['vectors'][0]['recipe']['steps'], records=records)


def run_capacity(build, output, cpu=None, *, trace=None, capacity_policy=None):
    """Keep every endpoint failure; a resource rejection never yields TPS."""
    build, output = Path(build).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    from e07_g3_capacity import policy, run_boundary
    declared = policy(dict(protocol_version=4, capacity_policy=capacity_policy))
    if declared:
        require(trace is not None, 'registered capacity boundary requires a trace build')
        run_boundary(build, trace, output/'boundary', cpu)
    records = []
    for s, r, n in capacity_points(declared):
        for placement in PLACEMENTS:
            if capacity_point(n, declared):
                records.append(dict(point=point(s,r,n), placement=placement,
                    directory=f'boundary/N{n}/{placement}/off', status='EXPECTED_CAPACITY_REJECTION'))
                continue
            relative = f'MIX-{s}-{r}-{n}/{placement}'
            try:
                result = cell(build, output / relative, placement, point(s, r, n),
                              0, steps(n), cpu=cpu)
                require([row['allowed'] for row in result['results']] == [True, False, True],
                        'endpoint did not complete positive/rejection/recovery')
                row = dict(status='PASS')
            except (ValueError, AssertionError, RuntimeError) as error:
                row = dict(status='FAIL', reason=str(error))
                write(output / relative / 'verification.json', row)
            records.append(dict(point=point(s, r, n), placement=placement, directory=relative, **row))
    result = dict(status='PASS' if all(row['status'] in ('PASS','EXPECTED_CAPACITY_REJECTION') for row in records) else 'FAIL',
                  cells=records, formal_timing_eligible=False,
                  qualification='Maximum-axis admission only. Registered capacity endpoints retain null successful TPS.')
    write(output / 'verification.json', result)
    return result


def run_diagnostics(off_build, trace_build, output, cpu=None, *, capacity_policy=None, share_capacity=False):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    records = []
    from e07_g3_capacity import policy, run_cell, verify_rejection
    declared = policy(dict(protocol_version=4, capacity_policy=capacity_policy))
    for s, r, n in diagnostic_points(declared):
        for placement in PLACEMENTS:
            relative = f'MIX-{s}-{r}-{n}/{placement}'
            for probe, build in (('off', off_build), ('trace', trace_build)):
                shared = shared_capacity_cell(s, r, n, placement, probe, declared) if share_capacity else None
                if shared is not None:
                    # Both gates can be replayed from their own sealed files after relocation.
                    shutil.copytree(output.parent/'capacity'/shared, output/relative/probe)
                elif capacity_point(n, declared):
                    run_cell(build, output/relative/probe, placement, n, probe, cpu)
                else:
                    cell(build, output / relative / probe, placement, point(s, r, n),
                         0, steps(n), probe=probe, cpu=cpu)
            detail = (verify_rejection(output/relative/'trace', trace_build, placement, n, 'trace')
                      if capacity_point(n, declared) else analyze(output / relative / 'trace'))
            require(semantic_fingerprint(output / relative / 'off') ==
                    semantic_fingerprint(output / relative / 'trace'), 'off/trace semantic disagreement')
            write(output / relative / 'diagnostic.json', detail)
            records.append(dict(point=point(s, r, n), placement=placement, directory=relative))
    return records


def mixed_evidence(off_build, trace_build, output, cpu=None, builds=None, *, capacity_policy=None, share_capacity=False):
    """Produce the three mixed gate groups; real-rule/delivery groups stay separate."""
    from e07_g3_mixed_semantics import run as words
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    off_build, trace_build = Path(off_build).resolve(), Path(trace_build).resolve()
    identities = builds or {str(off_build): sha(off_build / 'resolved.json')}
    words(off_build, output / 'words', cpu)
    capacity = run_capacity(off_build, output / 'capacity', cpu, trace=trace_build, capacity_policy=capacity_policy)
    result = {'mixed-words': seal(output / 'words', 'mixed-words', identities)}
    result['mixed-capacity'] = seal(output / 'capacity', 'mixed-capacity', identities, cells=capacity['cells'],
        **(dict(capacity_policy=capacity_policy,trace_build=reference(trace_build/'resolved.json')) if capacity_policy else {}))
    # Do not start diagnostic long endpoints after a capacity failure. Preserve
    # completed raw samples and explicitly leave the diagnostic gate missing.
    if capacity['status'] == 'PASS':
        records = run_diagnostics(off_build, trace_build, output / 'diagnostics', cpu, capacity_policy=capacity_policy,
                                  share_capacity=share_capacity)
        result['mixed-diagnostics'] = seal(output / 'diagnostics', 'mixed-diagnostics', identities,
            trace_build=reference(trace_build / 'resolved.json'), cells=records, capacity_policy=capacity_policy,
            **({'shared_capacity': True} if share_capacity else {}))
    write(output / 'references.json', result)
    return result


def real_evidence(config, trace_builds, output, cpu=None):
    """Generate the retained real-rule and scope proofs on the current baseline.

    The caller holds the shared performance-host lock for this whole operation:
    scope construction uses the repository Kernel and shared compiler caches.
    No historical SyntheticGuard performance matrix is built or executed.
    """
    from build_storage import source_identity
    from configured_build import options
    from e07_security import ROOT
    from e07_security_nr import run as run_nr
    from opt009_grant_shape import run as run_gs
    from e07_g3_context_faults import run as run_context
    from e07_g3_gs_overwide import run as run_overwide
    require(config.get('protocol_version') == 4 and set(config['builds']) == {'nr', 'gs', 'mixed'},
            'real gates require the R04 three-build baseline')
    require(set(trace_builds) == {'nr', 'gs'}, 'real gates need NR and GS trace builds')
    off = {role: Path(path).resolve() for role, path in config['builds'].items()}
    identities = {str(path): sha(path / 'resolved.json') for path in off.values()}
    initial_source = source_identity(ROOT)
    current_configuration = options(ROOT, {})['configuration']
    for role, build in off.items():
        manifest = read(build / 'resolved.json')
        require(manifest.get('compiled_probe') == 'off', 'real gates need separate probe-off timing builds')
        require(build_source(build, manifest) == initial_source, 'scope construction source differs from frozen build: ' + role)
        require('build-options.json' in manifest['files'] and
                read(build / 'build-options.json')['configuration'] == current_configuration,
                'scope construction configuration differs from frozen build: ' + role)
        for name, digest in manifest['files'].items():
            require(sha(build / name) == digest, 'measured artifact changed: ' + name)
    traces = {role: trace_build(reference(Path(path).resolve() / 'resolved.json'), off[role])
              for role, path in trace_builds.items()}
    trace_refs = {role: reference(path / 'resolved.json') for role, path in traces.items()}
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    rules_root, scope_root = output / 'real-rules', output / 'real-scope'
    rules_root.mkdir()
    cells, refs = [], {}
    phase = 'real-rules'
    try:
        for contracts, calls in ((2, 1), (2, 8), (5, 8)):
            name = f'NR-{contracts}-{calls}'
            run_nr(traces['nr'], rules_root / name, calls=calls, contracts=contracts,
                   probe='trace', repetitions=2, cpu=cpu)
            cells.extend(dict(rule='NoReentry', contracts=contracts, calls=calls,
                              repetitions=2, placement=placement, directory=name + '/' + placement)
                         for placement in PLACEMENTS)
        run_gs(traces['gs'], None, rules_root / 'GS',
               points=[(4, 1), (16, 1), (64, 1), (16, 8)], negative=True, cpu=cpu)
        cells.extend(dict(rule='GrantShapeGuard', placement=placement, directory='GS/' + placement)
                     for placement in PLACEMENTS)
        candidate = dict(files=inventory(rules_root), cells=cells, trace_builds=trace_refs)
        verified = verify_real_rules(rules_root, candidate, config)
        refs['real-rules'] = seal(rules_root, 'real-rules', identities,
                                  trace_builds=trace_refs, cells=cells, verification=verified)
        write(output / 'references.json', refs)
        phase = 'real-scope'
        scope_root.mkdir()
        # Compiler cache is deliberately outside the sealed evidence tree.
        cache = ROOT / 'experiments/results/compiler-cache/g3-r04-real-scope'
        run_context(scope_root / 'context', None, traces['gs'], rules=('grant-shape',),
                    cpu=cpu, compiler_cache=cache / 'context')
        run_overwide(traces['gs'], scope_root / 'overwide', cpu=cpu, compiler_cache=cache / 'overwide')
        cells = [dict(kind='context', fault=fault, directory='context/grant-shape-' + fault)
                 for fault in ('missing', 'corrupt', 'stale')]
        cells += [dict(kind='overwide', placement=placement, directory='overwide/run-' + placement)
                  for placement in (*PLACEMENTS, 'unwired', 'forged')]
        require(source_identity(ROOT) == initial_source and options(ROOT, {})['configuration'] == current_configuration,
                'source/configuration changed during real gate construction')
        candidate = dict(files=inventory(scope_root), cells=cells, trace_builds=trace_refs)
        verified = verify_real_scope(scope_root, candidate, config)
        refs['real-scope'] = seal(scope_root, 'real-scope', identities,
                                  trace_builds=trace_refs, cells=cells, verification=verified)
        write(output / 'references.json', refs)
        write(output / 'verification.json', dict(status='PASS', phases=['real-rules', 'real-scope'],
              formal_timing_eligible=False, qualification='Current real NR/GS semantics and scope only; no performance qualification.'))
        return refs
    except Exception as error:
        write(output / 'verification.json', dict(status='FAIL', phase=phase, reason=str(error),
              formal_timing_eligible=False, retained_completed_gates=list(refs)))
        raise


def verify_words(root, evidence, config):
    from e07_g3_mixed_semantics import mutated_request
    build = Path(config['builds']['mixed']).resolve()
    original = original_mixed_build(evidence, build)
    results = []
    for placement in PLACEMENTS:
        for s, obj, offset in WORD_CASES:
            name = f'{placement}/{s}-object{obj}-offset{offset}'
            directory = raw_cell(root, evidence, name, gate_driver(build, placement),
                                 original_driver=gate_driver(original, placement))
            compare_request(read(directory / 'request.json'), mutated_request(build, placement, s, obj, offset))
            result = verify_mixed(directory)
            require([row['allowed'] for row in result['results']] == [False, True], 'word mutation bypass/failed recovery')
            results.append(name)
    require(len(results) == 52, 'word gate denominator changed')
    return dict(status='PASS', cells=52, expected_rejections=52, recoveries=52)


def original_mixed_build(evidence, build):
    """Resolve the recorded process locator by the local build manifest's digest."""
    if 'builds' not in evidence:
        return build
    from e07_g3_execution import absolute_locator
    checksum = sha(build / 'resolved.json')
    matches = [name for name, digest in evidence['builds'].items() if digest == checksum]
    require(len(matches) == 1, 'missing or ambiguous frozen mixed build identity')
    return Path(absolute_locator(matches[0]))


def verify_capacity(root, evidence, config):
    from e07_g3_capacity import policy, verify_boundary
    declared = policy(config)
    require(evidence.get('capacity_policy') == declared, 'capacity certificate/preregistration differs')
    build = Path(config['builds']['mixed']).resolve()
    original_off = original_mixed_build(evidence, build)
    expected = {(s, r, n, place) for s, r, n in capacity_points(declared) for place in PLACEMENTS}
    seen = set()
    for row in evidence['cells']:
        p, placement = row['point'], row['placement']
        key = (p['S'], p['R'], p['N'], placement)
        require(key in expected and key not in seen, 'duplicate/unregistered capacity cell')
        seen.add(key)
        if capacity_point(p['N'], declared):
            require(row['directory'] == f'boundary/N{p["N"]}/{placement}/off', 'capacity endpoint proof relocated incorrectly')
            continue
        directory = raw_cell(root, evidence, row['directory'], gate_driver(build, placement),
                             original_driver=gate_driver(original_off, placement))
        compare_request(read(directory / 'request.json'), request(build, placement, *key[:3], steps=steps(p['N'])))
        result = verify_mixed(directory)
        require([entry['allowed'] for entry in result['results']] == [True, False, True],
                'capacity rejection is not a successful endpoint')
    require(seen == expected, 'missing maximum resource endpoint/placement')
    if declared:
        traced = trace_build(evidence['trace_build'], build, relocated=config.get('mixed_trace_build'))
        boundary = verify_boundary(root, evidence, config, traced, original_off=original_off)
        return dict(status='PASS',cells=len(seen),capacity_boundary=boundary,
                    successful_timing_endpoints=sum(not capacity_point(n,declared) for _,_,n in capacity_points(declared))*4,
                    registered_capacity_endpoints=sum(capacity_point(n,declared) for _,_,n in capacity_points(declared))*4)
    return dict(status='PASS', cells=len(seen), successful_transactions=24, expected_rejections=12)


def verify_diagnostics(root, evidence, config):
    from e07_g3_capacity import policy, verify_rejection
    declared = policy(config)
    if 'capacity_policy' in evidence:
        require(evidence['capacity_policy'] == declared, 'diagnostic capacity preregistration differs')
    off = Path(config['builds']['mixed']).resolve()
    trace = trace_build(evidence['trace_build'], off, relocated=config.get('mixed_trace_build'))
    original = {'off': original_mixed_build(evidence, off), 'trace': Path(evidence['trace_build']['path']).parent}
    expected = {(s, r, n, place) for s, r, n in diagnostic_points(declared) for place in PLACEMENTS}
    seen, reports = set(), []
    for row in evidence['cells']:
        p, placement = row['point'], row['placement']
        key = (p['S'], p['R'], p['N'], placement)
        require(key in expected and key not in seen, 'duplicate/unregistered diagnostic point')
        seen.add(key)
        directories = {}
        for probe, build in (('off', off), ('trace', trace)):
            original_directory = None
            if evidence.get('shared_capacity'):
                shared = shared_capacity_cell(*key, probe, declared)
                if shared is not None:
                    original_directory = Path(evidence['original_root']).parent/'capacity'/shared
            directory = raw_cell(root, evidence, row['directory'] + '/' + probe,
                                 gate_driver(build, placement, probe),
                                 original_driver=gate_driver(original[probe], placement, probe),
                                 original_directory=original_directory)
            if capacity_point(p['N'], declared):
                verify_rejection(directory, build, placement, p['N'], probe)
            else:
                compare_request(read(directory / 'request.json'), request(build, placement, *key[:3],
                                steps=steps(p['N']), probe=probe))
                verify_mixed(directory)
            directories[probe] = directory
        require(semantic_fingerprint(directories['off']) == semantic_fingerprint(directories['trace']),
                'off/trace business semantics differ')
        if capacity_point(p['N'], declared):
            detail = verify_rejection(directories['trace'],trace,placement,64,'trace')
        else:
            detail = analyze(directories['trace'])
            require(all(result.get('fee_recomputation', {}).get('status') == 'PASS' for result in detail['results']),
                    'R04 requires current-protocol independent service pricing')
        reports.append(dict(point=p, **detail))
    require(seen == expected, 'six-point diagnostic matrix incomplete')
    return dict(status='PASS', cells=len(seen), reports=reports,
                qualification='Separate diagnostic timings; nested windows are not added or subtracted from formal off timings.')


def relocated_build_artifact(path, original_build, build):
    from e07_g3_execution import absolute_locator
    path = Path(absolute_locator(str(path)))
    original_build = Path(absolute_locator(str(original_build)))
    require(path.is_relative_to(original_build), 'artifact outside registered original build')
    return safe_path(build, path.relative_to(original_build).as_posix())


def verify_real_rules(root, evidence, config):
    from e07_security_nr import verify as verify_nr
    from opt009_grant_shape_oracle import verify as verify_gs
    from opt009_grant_shape import make_request as gs_request
    from e07_g3_providers import provider_artifacts
    builds = {rule: trace_build(evidence['trace_builds'][rule], config['builds'][rule],
                              relocated=config.get('real_trace_builds', {}).get(rule))
              for rule in ('nr', 'gs')}
    expected_nr = {(c, n, p) for c, n in ((2, 1), (2, 8), (5, 8)) for p in PLACEMENTS}
    found_nr, found_gs = set(), set()
    for row in evidence['cells']:
        rule = 'nr' if row['rule'] == 'NoReentry' else 'gs'
        original_build = Path(evidence['trace_builds'][rule]['path']).parent
        directory = raw_cell(root, evidence, row['directory'],
                             gate_driver(builds[rule], row['placement'], 'trace', rule),
                             original_driver=gate_driver(original_build, row['placement'], 'trace', rule))
        if row['rule'] == 'NoReentry':
            key = (row['contracts'], row['calls'], row['placement'])
            require(key in expected_nr and key not in found_nr, 'unknown/duplicate real NR point')
            verify_nr(builds['nr'], directory, key[2], key[1], key[0], 'trace', row['repetitions'])
            found_nr.add(key)
        else:
            require(row['rule'] == 'GrantShapeGuard', 'unknown real rule')
            build, placement = builds['gs'], row['placement']
            require(placement in PLACEMENTS, 'unknown GS placement')
            expected = gs_request(build, [(4, 1), (16, 1), (64, 1), (16, 8)], True)
            expected['run_id'] = placement
            tag = dict(zip(PLACEMENTS, ('builtin', 'module', 'host', 'static')))[placement]
            expected['artifacts'] = dict(kernel=reference(build / (tag + '.elf')),
                symbols=reference(build / (tag + '-symbols.txt')),
                guest_bpa=reference(build / ('static.bpa' if tag == 'static' else 'bound.bpa')),
                **provider_artifacts(build, placement, 'GrantShapeGuard'))
            compare_request(read(directory / 'request.json'), expected)
            header = transcript(directory / 'raw.jsonl', directory / 'request.json')[0][0]
            require(header['capabilities']['compiled_g3_probe'] == 'trace', 'real GS scope lacks actual trace producer')
            result = verify_gs(directory, artifact_resolver=lambda path:
                relocated_build_artifact(path, original_build, build))
            for case in result['cases']:
                if case['status'] == 'PASS' and '-rights-' not in case['case']:
                    found_gs.add((case['case'], result['placement']))
    expected_gs = {(f'GS-{k}x{n}', p) for k, n in ((4, 1), (16, 1), (64, 1), (16, 8)) for p in PLACEMENTS}
    require(found_nr == expected_nr and found_gs == expected_gs, 'real seven-point scope incomplete')
    return dict(status='PASS', real_scenarios=7, placements=4)


def verify_real_scope(root, evidence, config):
    from e07_g3_context_faults import verify as verify_context, verify_build as verify_context_build, distinct_fault
    from e07_g3_gs_overwide import verify as verify_overwide, verify_forged_build
    from opt009_grant_shape import make_request as gs_request
    from e07_g3_providers import provider_artifacts
    from e07_g3_execution import absolute_locator, relocated_reference
    gs = trace_build(evidence['trace_builds']['gs'], config['builds']['gs'],
                     relocated=config.get('real_trace_builds', {}).get('gs'))
    original_gs = Path(absolute_locator(evidence['trace_builds']['gs']['path'])).parent
    original_root = Path(absolute_locator(evidence.get('original_root', str(root.resolve()))))
    contexts, controls, context_proofs = set(), set(), []
    for row in evidence['cells']:
        placement = row.get('placement', 'contract-static')
        directory = raw_cell(root, evidence, row['directory'], gate_driver(gs, placement, 'trace', 'gs'),
                             allow_setup=row['kind'] == 'context',
                             original_driver=gate_driver(original_gs, placement, 'trace', 'gs'))
        if row['kind'] == 'context':
            fault = row['fault']
            require(fault in ('missing', 'corrupt', 'stale') and fault not in contexts, 'wrong context fault matrix')
            identity = read(directory / 'identity.json')
            require(str((directory / 'identity.json').relative_to(root)) in evidence['files'],
                    'unsealed context build identity')
            require(identity['base_manifest']['sha256'] == sha(gs / 'resolved.json'),
                    'context proof is not bound to current real GS build')
            require(identity['kernel_feature'] == 'e07-gs-static,e07-context-' + fault + ',e07-stage-trace',
                    'wrong fault artifact')
            actual = read(directory / 'request.json')
            require(actual['artifacts']['guest_bpa']['sha256'] == sha(gs / 'static.bpa'),
                    'context proof uses another guest')
            require(actual['artifacts']['kernel'] == identity['kernel'], 'context identity does not bind actual Kernel')
            fault_kernel = relocated_reference(identity['kernel'], original_root, root)
            require(str(fault_kernel.relative_to(root)) in evidence['files'], 'unsealed fault Kernel')
            for key, value in provider_artifacts(gs, 'contract-static', 'GrantShapeGuard').items():
                require(portable_inputs(actual['artifacts'][key]) == portable_inputs(value), 'context provider changed')
            for path in (directory/'commands.json', directory.parent/'source.json',
                         directory.parent/'e07_grant_shape.rs', directory.parent/'build-configuration.json',
                         directory/'symbols.txt'):
                require(str(path.relative_to(root)) in evidence['files'],'unsealed context construction proof')
            for command in read(directory/'commands.json'):
                require(str((directory/command['log']).relative_to(root)) in evidence['files'],
                        'unsealed context construction log')
            proof=verify_context_build(directory,'grant-shape',fault,gs,
                original_directory=original_root/row['directory'],original_base=original_gs)
            distinct_fault(proof,context_proofs)
            verify_context(directory, 'grant-shape')
            context_proofs.append(proof)
            contexts.add(fault)
        else:
            require(row['kind'] == 'overwide', 'unknown real scope proof')
            placement = row['placement']
            require(placement in (*PLACEMENTS, 'unwired', 'forged') and placement not in controls,
                    'duplicate/unknown static scope control')
            actual = read(directory / 'request.json')
            guest = relocated_reference(actual['artifacts']['guest_bpa'], original_root, root)
            require(str(guest.relative_to(root)) in evidence['files'], 'unsealed scope variant guest')
            expected = gs_request(gs, [(4, 1)], False)
            recipe = expected['vectors'][0]['recipe']['steps']
            recipe[0]['payload_hex'] = (0x40001).to_bytes(4, 'little').hex()
            if placement != 'forged':
                for ref in recipe[0]['objects']:
                    ref['access'] = 'write'
            recipe.append(dict(deepcopy(recipe[0]), role='recovery', transaction_id=1001,
                payload_hex='01000000', function='batch_2',
                objects=[dict(id=101, access='write'), dict(id=201, access='read')]))
            effective = 'contract-static' if placement in ('unwired', 'forged') else placement
            tag = dict(zip(PLACEMENTS, ('builtin', 'module', 'host', 'static')))[effective]
            expected['artifacts'] = dict(kernel=reference(gs / (tag + '.elf')),
                symbols=reference(gs / (tag + '-symbols.txt')), guest_bpa=reference(guest),
                **provider_artifacts(gs, effective, 'GrantShapeGuard'))
            expected['run_id'] = 'gs-overwide-' + placement
            compare_request(actual, expected)
            if placement == 'forged':
                variant = sealed_tree(root, evidence, str(guest.parent.relative_to(root)))
                verify_forged_build(variant, gs,original_directory=original_root/guest.parent.relative_to(root))
            verify_overwide(directory, placement)
            controls.add(placement)
    require(contexts == {'missing', 'corrupt', 'stale'} and controls == set((*PLACEMENTS, 'unwired', 'forged')),
            'context/static self-protection/unwired scope incomplete')
    return dict(status='PASS', context_faults=3, scope_controls=6,context_builds=context_proofs,
                static_scope='Voluntary self-protection; deliberately unwired contract is not globally enforced.')


def verify_clean(root, evidence, config):
    from control_strict import verify_build as strict_verify
    # Reuse the actual child-log/coverage/source verifier. It rejects DEV_PASS,
    # dirty snapshots, functional-only runs and another source revision.
    return strict_verify(sealed_tree(root, evidence, evidence['directory']), Path(config['builds']['mixed']))


def replay_schedule(root, evidence, name, config, mode, build_overrides=None, *, path_resolver=None):
    import e07_g3_sampling as sampling
    directory = sealed_tree(root, evidence, name)
    plan = read(directory / 'plan.json')
    calibration = plan['config']
    resolve = path_resolver or Path
    require(calibration.get('mode') == mode, 'wrong replay schedule mode')
    require(calibration.get('protocol_version') == 4, 'historical calibration is not current R04 evidence')
    for key in ('nr', 'gs', 'mixed'):
        require(sha(resolve(calibration['builds'][key]) / 'resolved.json') ==
                sha(Path(config['builds'][key]) / 'resolved.json'), 'replay uses other artifacts')
    require(plan['runner_sha256'] == sha(Path(sampling.__file__)), 'replay sampler version changed')
    sampling.validate_plan_protocol(plan)
    replay_config = deepcopy(calibration)
    if build_overrides is not None:
        require(set(build_overrides) == {'nr', 'gs', 'mixed'}, 'missing relocated real/mixed build')
        for key, path in build_overrides.items():
            require(sha(Path(path) / 'resolved.json') == sha(Path(config['builds'][key]) / 'resolved.json'),
                    'relocated replay artifact identity differs')
        replay_config['builds'] = {key: str(path) for key, path in build_overrides.items()}
    cells = []
    for scenario in sampling.timing_scenarios(calibration):
        for block in range(12):
            assigned = sampling.assigned_plan(plan, scenario.id, block)
            for placement in sampling.positions(calibration, block):
                cell_dir = directory / scenario.id / f'{block:02}' / placement
                sampling.verify_host_cell(cell_dir, assigned)
                expected = sampling.request_for(sampling.build_for(replay_config, scenario), scenario, placement, block, replay_config)
                compare_request(read(cell_dir / 'request.json'), expected)
                actual_build = sampling.build_for(replay_config, scenario)
                original_build = sampling.build_for(calibration, scenario)
                result = sampling.verify_cell(cell_dir, scenario, placement, config=calibration, process=dict(
                    driver=sampling.driver_for(actual_build, scenario, placement),
                    original_driver=sampling.driver_for(original_build, scenario, placement),
                    expected_cpu=assigned['cpu'],
                    original_directory=Path(plan['sampling_directory']) / scenario.id / f'{block:02}' / placement))
                result['block'] = block
                cells.append(result)
    result = sampling.summarize(cells, calibration)
    require(result['status'] == 'PASS', 'calibration incomplete')
    return result


def verify_calibration(root, evidence, config):
    result = replay_schedule(root, evidence, evidence['directory'], config, 'unbound-calibration')
    return dict(status='PASS', statistics=result,
                scope='Same-build bound versus unbound real NR/GS calibration; not a pure Mixed boundary cost or subtraction from main curves.')


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


def bound_raw_inventory(root, evidence, timed, expected):
    """Read only registered sampling paths; R00 mirrors are separate inventory.

    The complete enclosing tree is sealed by ``sealed_tree`` and the release
    index. Matrix replay independently requires every original sampling cell,
    so a copied file under run/raw cannot substitute for a missing original.
    """
    require(isinstance(expected, dict) and expected, 'missing sampled raw inventory')
    actual = {}
    for name, digest in expected.items():
        path = safe_path(timed, name)
        require(path.name in ('request.json', 'raw.jsonl', 'host.json', 'commands.json')
                or re.fullmatch(r'command-[0-9]{3,}\.log', path.name), 'unknown sampled evidence file')
        sealed_name = str(path.relative_to(root))
        require(evidence['files'].get(sealed_name) == digest, 'sampled file is not sealed at its original path')
        actual[name] = sha(path)
        require(actual[name] == digest, 'archived sampled file changed: ' + name)
    return actual


def verify_archive(root, evidence, config, batch_binding=None, *, original_root=None, path_resolver=None):
    from build_storage import source_identity, source_layout, verify_provenance
    from release_index import verify as verify_index
    require(batch_binding is not None, 'archive qualification requires post-sampling batch binding')
    source = verify_provenance(Path(config['builds']['mixed']))
    checkout = safe_path(root, evidence['checkout'])
    # Original invocation locators stay sealed; only file reads move with the package.
    from e07_g3_execution import absolute_locator
    original_root = Path(absolute_locator(str(original_root if original_root is not None else Path(root).resolve())))
    invocation_evidence = dict(evidence, original_root=str(original_root))
    require(source_identity(checkout) == source['files'] and source_layout(checkout) == source['layout'],
            'fresh checkout differs from sealed source')
    # Independently recheck the relocated live smoke, not its PASS JSON.
    copied_builds = {key: sealed_tree(root, evidence, name)
                     for key, name in evidence['relocated_builds'].items()}
    require(set(copied_builds) == {'nr', 'gs', 'mixed'}, 'archive omits real-rule builds')
    copied = copied_builds['mixed']
    original = Path(config['builds']['mixed'])
    require(sha(copied / 'resolved.json') == sha(original / 'resolved.json'), 'relocated build identity differs')
    for role, build in copied_builds.items():
        require(sha(build / 'resolved.json') == sha(Path(config['builds'][role]) / 'resolved.json'),
                'relocated manifest belongs to another batch')
        for name, digest in read(build / 'resolved.json')['files'].items():
            require(sha(build / name) == digest, 'relocated artifact differs')
    for placement in PLACEMENTS:
        directory = raw_cell(root, invocation_evidence, evidence['smoke'] + '/' + placement,
                             gate_driver(copied, placement),
                             original_driver=gate_driver(original_root / evidence['relocated_builds']['mixed'], placement))
        compare_request(read(directory / 'request.json'), request(copied, placement, 1024, 1, 4,
                        steps=[('sample', None), ('negative', 3), ('recovery', None)]))
        verify_mixed(directory)
        commands_path = directory / 'commands.json'
        require(str(commands_path.relative_to(root)) in evidence['files'], 'missing sealed relocated smoke command')
        commands = read(commands_path)
        original_directory = original_root / evidence['smoke'] / placement
        binary = original_root / evidence['relocated_builds']['mixed'] / (('host' if placement == 'host-reference' else 'plain') + '-off-driver')
        require(len(commands) == 1 and commands[0].get('exit_code') == 0
                and commands[0].get('outcome') == 'finished'
                and commands[0]['argv'][-4:] == [str(binary), '--control-sequence',
                    str(original_directory / 'request.json'), str(original_directory / 'raw.jsonl')],
                'live reproduction did not execute the relocated driver')
    timed = sealed_tree(root, evidence, evidence['timed'])
    require(sha(timed / 'plan.json') == batch_binding['plan_sha256'], 'archive contains another sampled plan')
    raw_inventory = bound_raw_inventory(root, evidence, timed, batch_binding['raw_inventory'])
    require(raw_inventory == batch_binding['raw_inventory']
            and canonical_digest(raw_inventory) == batch_binding['raw_inventory_sha256'],
            'archive omits/changes current batch raw/request/host evidence')
    stats = read(timed / 'statistics.json')
    numerical = {key: value for key, value in stats.items() if key not in ('acceptance', 'formal_timing_eligible')}
    require(canonical_digest(numerical) == batch_binding['numerical_statistics_sha256'],
            'archive contains other numerical statistics')
    replayed = replay_schedule(root, evidence, evidence['timed'], config, 'four-positions', copied_builds,
                               path_resolver=path_resolver)
    import e07_g3_sampling as sampling
    count = len(sampling.timing_scenarios(config))
    require(replayed['scenario_count'] == count and replayed['cell_count'] == count*4*12, 'relocated formal matrix incomplete')
    require(replayed.get('capacity_policy') == config.get('capacity_policy'), 'relocated capacity preregistration changed')
    numerical_replay = {key: value for key, value in replayed.items() if key not in ('acceptance', 'formal_timing_eligible')}
    require(canonical_digest(numerical_replay) == batch_binding['numerical_statistics_sha256'],
            'archived statistics do not equal independent relocated recomputation')
    release_root = (path_resolver or Path)(evidence['release_root'])
    index = verify_index(release_root, evidence['release_id'], require_complete=True)
    from release_index import index_path
    entries = read(index_path(release_root, evidence['release_id']))['entries']
    matches = [entry for entry in entries if entry['experiment_id'] == 'E07'
               and entry['case_id'] == 'E07-SEMANTIC-PLACEMENT-SEC'
               and entry['profile'] == 'paper' and entry['run_id'] == evidence['run_id']]
    require(len(matches) == 1, 'current R04 run absent from release index')
    entry = matches[0]
    require(entry['source'] == dict(commit=source['base_commit'], dirty=source['dirty'])
            and entry['statistics_version'] == 'txplane.e07.g3-x5-statistics.v4', 'release entry identifies another source/protocol')
    require(entry['raw']['state'] == 'recorded', 'release entry has no raw inventory')
    recorded = set(entry['raw']['files'].values())
    require(all(digest in recorded for name, digest in raw_inventory.items()
                if Path(name).name == 'raw.jsonl'), 'release inventory omits relocated raw samples')
    return dict(status='PASS', release=index, long_term_archive=index['archive']['status'],
                scope='Local source restoration, relocated live smoke and R00 index integrity; no long-term retrieval claim.')


VERIFIERS = dict(zip(SEMANTIC_GATES + DELIVERY_GATES,
    (verify_words, verify_capacity, verify_diagnostics, verify_real_rules, verify_real_scope,
     verify_clean, verify_calibration, verify_archive)))


def audit(spec, config=None, identities=None):
    require(spec.get('schema') == INPUT_SCHEMA, 'wrong R04 admission input schema')
    config = config or spec.get('config')
    require(isinstance(config, dict) and config.get('protocol_version') == 4, 'R04 config/version required')
    from e07_g3_sampling import roles
    roles(config)
    require((spec.get('config') or config).get('sampling_revision', 1) == config.get('sampling_revision', 1),
            'admission sampling preregistration differs')
    from e07_g3_capacity import policy
    declared = policy(config)
    require(policy(spec.get('config') or config) == declared, 'admission capacity preregistration differs')
    require(set(config['builds']) == {'nr', 'gs', 'mixed'}, 'R04 requires NR, GS and one shared mixed build')
    identities = identities or {str(Path(path).resolve()): sha(Path(path) / 'resolved.json')
                               for path in config['builds'].values()}
    require(spec.get('builds') == identities, 'admission does not bind exact measured build manifests')
    common_source, common_configuration, settings = None, None, spec.get('common_settings', {})
    for path, digest in identities.items():
        build = Path(path)
        require(sha(build / 'resolved.json') == digest, 'measured build manifest changed')
        manifest = read(build / 'resolved.json')
        source = build_source(build, manifest)
        require(source, 'missing build source identity')
        if common_source is None:
            common_source = source
        require(source == common_source, 'build sources differ')
        for name, actual in manifest['files'].items():
            require(sha(build / name) == actual, 'measured artifact changed: ' + name)
        require('build-options.json' in manifest['files'], 'build configuration is not sealed')
        configuration = read(build / 'build-options.json')['configuration']
        if common_configuration is None:
            common_configuration = configuration
        require(configuration == common_configuration, 'measured builds use different public configuration')
        require(settings.get('toolchain') == read(build / 'toolchains.json')['toolchains'],
                'declared toolchain differs from actual build')
        require(settings.get('optimization') == read(build / 'compile-profile.json')['environment'],
                'declared optimization differs from actual build')
    require(read(Path(config['builds']['mixed']) / 'resolved.json')['schema'] == 'txplane.e07.g3-mixed-build.v5',
            'R04 requires current configured defined-writer mixed build v5')
    require(settings.get('resource_budgets') == common_configuration['projections']['abi'],
            'declared resource configuration differs from frozen ABI')
    require(settings.get('memory_backend') == 'software-mmu'
            and settings.get('interpreter_loop') == 'reference-with-step-quiet', 'wrong common execution mode')
    require(all(settings.get(key) for key in ('toolchain', 'optimization', 'resource_budgets')),
            'missing common compiler/resource settings')
    evidence = spec.get('evidence', {})
    require(set(evidence) <= set(VERIFIERS), 'unknown admission evidence gate')
    gates, results = {}, {}
    for gate, verifier in VERIFIERS.items():
        if gate not in evidence:
            gates[gate] = 'MISSING'
            continue
        try:
            root, record = load_evidence(evidence[gate], gate, identities)
            results[gate] = verifier(root, record, config)
            gates[gate] = 'PASS'
        except (ValueError, AssertionError, KeyError, TypeError, FileNotFoundError) as error:
            gates[gate] = 'FAIL'
            results[gate] = dict(status='FAIL', reason=str(error))
    sampling_eligible = all(gates[name] == 'PASS' for name in SEMANTIC_GATES)
    formal_ready = all(value == 'PASS' for value in gates.values())
    return dict(**(dict(sampling_revision=2) if config.get('sampling_revision', 1) == 2 else {}),
                schema='txplane.e07.g3-r04-admission.v2',protocol_version=4, status='PASS' if formal_ready else 'INCOMPLETE',
                builds=identities, common_settings=settings, gates=gates, results=results, capacity_policy=declared,
                evidence=evidence, sampling_eligible=sampling_eligible, formal_ready=formal_ready,
                formal_timing_eligible=False, gaps=[name for name, value in gates.items() if value != 'PASS'],
                external_dependencies=['E04 complete mediation is outside this G3 placement comparison',
                    'Historical 135 missing source files are not replaced by current source',
                    'Long-term retrieval requires a verified receipt in the originating R00 release index'])


def verify_admission(config, identities):
    item = config['admission']
    require(sha(item['path']) == item['sha256'], 'admission input changed')
    spec = read(item['path'])
    # The current run does not yet exist here. Even a valid previous archive
    # cannot pre-admit its successor's future files.
    spec = deepcopy(spec)
    spec.setdefault('evidence', {}).pop('archive-reproduction', None)
    return audit(spec, config, identities)


def verify_delivery(delivery_input, batch_binding, frozen_admission):
    """Post-sampling proof; never rewrites or upgrades the frozen input plan."""
    require(sha(delivery_input['path']) == delivery_input['sha256'], 'delivery input changed')
    spec = read(delivery_input['path'])
    require(spec.get('schema') == 'txplane.e07.g3-r04-delivery-input.v1', 'wrong delivery input schema')
    require(batch_binding.get('schema') == 'txplane.e07.g3-r04-batch-binding.v1', 'wrong sampled batch binding')
    require(spec.get('batch_binding') == batch_binding, 'delivery does not bind this sampled batch')
    require(canonical_digest(batch_binding['raw_inventory']) == batch_binding['raw_inventory_sha256'],
            'invalid sampled raw inventory digest')
    config = batch_binding['config']
    identities = {str(Path(path).resolve()): sha(Path(path) / 'resolved.json')
                  for path in config['builds'].values()}
    require(identities == frozen_admission['builds'], 'delivery uses another build baseline')
    references = spec.get('evidence', {})
    require(set(references) <= set(DELIVERY_GATES), 'delivery cannot replace frozen semantic gates')
    result = deepcopy(frozen_admission)
    require(set(result['gates']) == set(SEMANTIC_GATES + DELIVERY_GATES), 'frozen gate denominator changed')
    for gate in DELIVERY_GATES:
        # Delivery always revalidates its explicit evidence. A missing new
        # reference cannot inherit an unbound earlier PASS.
        result['gates'][gate] = 'MISSING'
        result['results'].pop(gate, None)
        result['evidence'].pop(gate, None)
        if gate not in references:
            continue
        try:
            root, record = load_evidence(references[gate], gate, identities)
            verified = (verify_archive(root, record, config, batch_binding) if gate == 'archive-reproduction'
                        else VERIFIERS[gate](root, record, config))
            result['gates'][gate] = 'PASS'
            result['results'][gate] = verified
            result['evidence'][gate] = references[gate]
        except (ValueError, AssertionError, KeyError, TypeError, FileNotFoundError) as error:
            result['gates'][gate] = 'FAIL'
            result['results'][gate] = dict(status='FAIL', reason=str(error))
    result['sampling_eligible'] = all(result['gates'][name] == 'PASS' for name in SEMANTIC_GATES)
    result['formal_ready'] = all(value == 'PASS' for value in result['gates'].values())
    result['status'] = 'PASS' if result['formal_ready'] else 'INCOMPLETE'
    result['gaps'] = [name for name, value in result['gates'].items() if value != 'PASS']
    result['delivery'] = dict(input=delivery_input, batch_binding=batch_binding)
    return result


def finalize(admission, statistics):
    if admission.get('schema') == 'txplane.e07.g3-r04-admission.v1':
        require(admission.get('protocol_version', 3) == 3, 'historical admission version differs')
        version = 3
    else:
        require(admission.get('schema') == 'txplane.e07.g3-r04-admission.v2' and admission.get('protocol_version') == 4, 'wrong R04 admission result')
        version = 4
    require(set(admission.get('gates', {})) == set(SEMANTIC_GATES + DELIVERY_GATES), 'admission gate denominator changed')
    require(all(value in ('PASS', 'FAIL', 'MISSING') for value in admission['gates'].values()), 'unknown gate state')
    gates = dict(admission['gates'])
    from e07_g3_sampling import selected_scenarios, timing_scenarios, capacity_rows, roles
    from e07_g3_capacity import policy
    revision = admission.get('sampling_revision', 1)
    config = dict(protocol_version=version, mode='four-positions', capacity_policy=admission.get('capacity_policy'),
                  sampling_revision=revision)
    steady_per_cell = roles(config).count('steady')
    registered = len(selected_scenarios(config))
    declared = policy(config)
    expected = {scenario.id for scenario in timing_scenarios(config)}
    count = len(expected)
    coverage = statistics.get('capacity_policy') == declared
    if declared:
        coverage = coverage and statistics.get('registered_scenario_count') == registered and \
            json.loads(json.dumps(statistics.get('capacity_scenarios'))) == json.loads(json.dumps(capacity_rows(config)))
    results = statistics.get('results', [])
    complete = (statistics.get('schema') == f'txplane.e07.g3-x5-statistics.v{version}'
                and statistics.get('sampling_revision', 1) == revision
                and statistics.get('status') == 'PASS' and statistics.get('mode') == 'four-positions'
                and coverage and statistics.get('scenario_count') == count and statistics.get('cell_count') == count*48
                and statistics.get('steady_sample_count') == count*48*steady_per_cell
                and statistics.get('cold_sample_count') == count*48
                and statistics.get('warmup_sample_count') == count*96
                and len(results) == count and {row['scenario']['id'] for row in results} == expected
                and all(set(row.get('block_steady_ms', {})) == set(PLACEMENTS)
                        and set(row.get('block_cold_ms', {})) == set(PLACEMENTS)
                        and all(len(values) == 12 and all(type(v) in (int, float) and math.isfinite(v) and v > 0 for v in values)
                                for name in ('block_steady_ms', 'block_cold_ms')
                                for values in row[name].values()) for row in results))
    gates['sampling-completeness'] = 'PASS' if complete else 'MISSING'
    gaps = [name for name in REQUIRED_GATES if gates[name] != 'PASS']
    eligible = not gaps
    from science_acceptance import result as science_result
    return dict(**(dict(sampling_revision=2) if revision == 2 else {}),
                **science_result('G3 registered four-position security semantics and paired performance',
                                 {name: value=='PASS' for name,value in gates.items()}),
                schema='txplane.e07.g3-r04-acceptance.v1', status='PASS' if eligible else 'INCOMPLETE',
                formal_timing_eligible=eligible,
                sampling_eligible=all(gates[name] == 'PASS' for name in SEMANTIC_GATES),
                gates=gates, gaps=gaps, planned_successful_steady_transactions=count*48*steady_per_cell,
                registered_scenarios=registered, timing_scenarios=count, capacity_policy=declared,
                qualification='Formal qualification is derived from replayed gates and complete paired blocks; statistics PASS alone is insufficient.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists(), 'admission output already exists')
    value = audit(read(args.input))
    write(args.output, value)
    print(json.dumps({key: value[key] for key in ('status', 'sampling_eligible', 'formal_ready', 'gates', 'gaps')}, indent=2))
