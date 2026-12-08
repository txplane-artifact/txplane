"""Independently bind a completed strict Stable V1 T1–T10 run to E04.

This is an offline reader of the run directory, not a test launcher.  The
umbrella summary is only a consistency check: the four stage transcripts,
their child evidence and the clean source identity must all agree.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

from build_storage import verify_provenance


STAGES = ('t1-t8', 'components', 't9', 't10')
COMPONENTS = ('abi-identity', 'gate-oracles', 'chain-default', 'chain-runtime',
              'vm-library', 'vm-contracts', 'host-call', 'ledger-interface',
              'kernel-abi', 'kernel-unit', 'sdk-host', 'sdk-runtime',
              'workspace-default', 'workspace-runtime')
CHECK_ONLY = {'ledger-interface', 'workspace-default', 'workspace-runtime'}
FOUNDATION_ROWS = {
    'RootSuccess', 'ReadOnly', 'ReadWriteNoStore', 'ReadWriteOneStore',
    'A1_B1_A2', 'CreateTransferLookupUpdate', 'TransferImportedDelete',
    'ChildPanic', 'ChildCrossSlotJalr', 'ChildPrivilegedHcall',
    'ExactOutOfGas', 'MemoryBeforePublish', 'ContextBeforeInstall',
    'CommitConflictThenRetry', 'InTransactionResidentVsEvicted',
    'CrossTransactionScrubAndReadonlyCache',
}
FOUNDATION_GATES = {'ArtifactsMatchFrozenProfile', 'BpaMetadataDrivesChainDeployment'}
T10_ROLES = {'kernel', 'object_reader', 'object_writer', 'multi_member', 'byte_return',
             'observe_module', 'observe_error_module', 'observe_no_write_module',
             'direct_module', 'cross_view'} | {f'observe_{n}' for n in (0, 1, 2, 8, 9, 20)}
HEX40 = re.compile(r'[0-9a-f]{40}\Z')
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
ABI_RELEASE = 'common/txplane_abi/releases/stable-v1'


def require(condition, reason):
    if not condition:
        raise ValueError('strict T1-T10: ' + reason)


def within(root, path):
    root, path = Path(root).resolve(), Path(path)
    resolved = path.resolve()
    require(resolved.is_relative_to(root), 'evidence path escapes strict run: ' + str(path))
    require(path.is_file(), 'missing evidence file: ' + str(path))
    return path


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def read(root, path):
    return within(root, path).read_text(errors='replace')


def document(root, path):
    return json.loads(read(root, path))


def fields(line, prefix):
    require(line.startswith(prefix), 'wrong evidence record prefix')
    result = {}
    for token in line[len(prefix):].split():
        require('=' in token, 'malformed evidence field: ' + token)
        key, value = token.split('=', 1)
        require(key and key not in result, 'duplicate evidence field: ' + key)
        result[key] = value
    return result


def records(root, path, prefix):
    return [fields(line, prefix) for line in read(root, path).splitlines()
            if line.startswith(prefix)]


def one(rows, scope=None):
    require(len(rows) == 1, 'missing or duplicate evidence record: ' + str(scope))
    result = rows[0]
    if scope is not None:
        require(result.get('scope') == scope, 'wrong evidence scope: ' + str(scope))
    return result


def equals(row, **expected):
    for key, value in expected.items():
        require(row.get(key) == str(value), f'{key} must be {value!s}')


def source_commit(batch):
    batch = Path(batch)
    provenance = batch if (batch / 'source.json').is_file() else batch / 'build'
    source = verify_provenance(provenance)
    require(source.get('dirty') is False and (provenance / 'source.patch').read_bytes() == b'',
            'E04 was built from an uncommitted source snapshot')
    commit = source.get('base_commit')
    require(isinstance(commit, str) and HEX40.fullmatch(commit), 'invalid E04 source commit')
    return commit


def backend_count(root, directory, backend):
    directory = Path(directory)
    require(directory.is_dir() and directory.resolve().is_relative_to(root),
            'missing child backend evidence directory: ' + str(directory))
    count = 0
    for path in sorted(directory.rglob('*.log')):
        for line in read(root, path).splitlines(keepends=True):
            # The producer writes stderr directly; stdout may be interrupted
            # inside a test name or status, not just after "test name ... ".
            marker = re.search(r'TXPLANE_MEMORY_BACKEND(?=\s|$)', line)
            if marker is None:
                continue
            line = line[marker.start():]
            require(line.endswith('\n'), 'incomplete backend evidence: ' + str(path))
            row = fields(line, 'TXPLANE_MEMORY_BACKEND ')
            require(all(row.values()), 'empty backend evidence field: ' + str(path))
            equals(row, requested=backend, actual=backend, ready=1)
            count += 1
    require(count > 0, 'no real backend observations in ' + directory.name)
    return count


def verify_backend(root, backend):
    paths = {'t1-t8': ('foundation-results', 't6-t8-results'),
             't9': ('t9-results',), 't10': ('t10-results',)}
    counts = {}
    for stage, names in paths.items():
        report = document(root, root / (stage + '-memory-backend.json'))
        equals(report, status='PASS', memory_backend=backend, kind='vm')
        sources = report.get('sources')
        require(isinstance(sources, list) and len(sources) == len(names),
                'backend source count changed: ' + stage)
        for item, name in zip(sources, names):
            observed = backend_count(root, root / name, backend)
            require(Path(item.get('path', '')).name == name and item.get('records') == observed,
                    'backend report differs from raw observations: ' + name)
            counts[name] = observed
    return counts


def verify_components(root):
    log = root / 'components.log'
    # PASS component=... is not key/value syntax, so parse the precise shell line.
    entries = [re.fullmatch(r'PASS component=([a-z-]+) log=(\S+)', line)
               for line in read(root, log).splitlines() if line.startswith('PASS component=')]
    require(len(entries) == len(COMPONENTS) and all(entries), 'component executions missing')
    require({row.group(1) for row in entries} == set(COMPONENTS), 'component order/coverage changed')
    for match in entries:
        name = match.group(1)
        require(Path(match.group(2)).name == f'component-{name}.log', 'wrong component log')
        output = read(root, root / f'component-{name}.log')
        require(not re.search(r'^(?:FAILED(?: \([^\n]*\))?$|test result: FAILED\b)', output, re.M),
                'component reported failure: ' + name)
        if name == 'gate-oracles':
            runs = re.findall(r'^Ran (\d+) tests? in ', output, re.M)
            # Stable V1 runs the umbrella, T6-T8, T10 and build-jobs regressions.
            require(len(runs) == 4 and all(int(n) > 0 for n in runs), 'oracle groups were skipped')
            require(len(re.findall(r'^OK(?: \(skipped=\d+\))?$', output, re.M)) == len(runs),
                    'missing successful oracle conclusions')
        elif name not in CHECK_ONLY:
            runs = re.findall(r'^test result: ok\. (\d+) passed; (\d+) failed;', output, re.M)
            require(runs and sum(int(p) for p, _ in runs) > 0 and all(int(f) == 0 for _, f in runs),
                    'component tests were filtered or failed: ' + name)


def only_child(root, directory):
    children = [p for p in (root / directory).glob('run-*') if p.is_dir()]
    require(len(children) == 1, 'missing or ambiguous child run: ' + directory)
    require(children[0].resolve().is_relative_to(root), 'child run escapes strict root')
    return children[0]


def verify_foundation(root, commit):
    child = root / 'foundation-results'
    manifest = document(root, child / 'artifact-manifest.json')
    build = manifest.get('build', {})
    require(manifest.get('schema') == 1 and manifest.get('source_commit') == commit
            and manifest.get('source_dirty') is False and manifest.get('fallback_count') == 0
            and build.get('kernel_status') == build.get('contract_status') == 'PASS'
            and build.get('errors') == [], 'Foundation source-built artifact manifest mismatch')
    kernel = child / 'kernel-stable-v1.elf'
    require(Path(manifest.get('kernel', {}).get('path', '')).name == kernel.name
            and sha(within(root, kernel)) == manifest['kernel'].get('sha256'),
            'Foundation Kernel artifact changed')
    scenarios = records(root, child / 'test-output.log', 'FOUNDATION_CASE_RESULT ')
    gates = records(root, child / 'test-output.log', 'FOUNDATION_GATE_RESULT ')
    require(len(scenarios) == len(FOUNDATION_ROWS)
            and {row.get('name') for row in scenarios} == FOUNDATION_ROWS
            and len(gates) == len(FOUNDATION_GATES)
            and {row.get('name') for row in gates} == FOUNDATION_GATES,
            'Foundation real scenario/gate inventory changed')
    for row in scenarios + gates:
        equals(row, status='PASS', reason_hex='-')
    return dict(scenarios=len(scenarios), gates=len(gates))


def verify_t6(root, commit):
    child = root / 't6-t8-results' / 'runs' / 'stable-final'
    manifest = document(root, child / 'artifact-manifest.json')
    source = manifest.get('source', {})
    acceptance = manifest.get('acceptance', {})
    fallback = manifest.get('fallback', {})
    require(manifest.get('schema') == 1 and manifest.get('scope') == 't6-t8-final-acceptance'
            and manifest.get('run_id') == 'stable-final'
            and source.get('commit') == commit and source.get('dirty') is False
            and source.get('strict') is True and source.get('status') == 'PASS'
            and acceptance.get('total') == acceptance.get('pass') == 25
            and acceptance.get('fail') == acceptance.get('missing') == 0
            and fallback.get('build_count') == fallback.get('runtime_count') == 0,
            'T6-T8 source/artifact acceptance manifest mismatch')
    case_log = acceptance.get('case_log', {})
    require(Path(case_log.get('path', '')).name == 'acceptance-cases.txt'
            and case_log.get('sha256') == sha(within(root, child / 'acceptance-cases.txt')),
            'T6-T8 25-case transcript hash changed')
    observers = acceptance.get('host_observer_records', {})
    require(set(observers) == {'t6', 't7', 't8'}, 'T6-T8 observer scopes missing')
    for scope, record in observers.items():
        path = child / f'{scope}-host-observer.records'
        require(Path(record.get('path', '')).name == path.name
                and record.get('sha256') == sha(within(root, path)) and path.stat().st_size > 0,
                'T6-T8 raw observer record missing or changed: ' + scope)
    rows = records(root, child / 'acceptance-cases.txt', 'TXPLANE_ACCEPTANCE_CASE ')
    require(len(rows) == 25 and len({(r.get('point'), r.get('case')) for r in rows}) == 25,
            'T6-T8 fixed 25-case denominator changed')
    for row in rows:
        equals(row, status='PASS', source_commit=commit, run_id='stable-final', fallback=0)
        require(row.get('point') in {'Common', 'T6', 'T7', 'T8'}, 'unknown T6-T8 scope')
    return len(rows)


def verify_abi(root, retained, source_files):
    """Bind the T6 ABI attachments to their retained bytes and the consuming build."""
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    abi = document(root, root / 't6-t8-results/runs/stable-final/artifact-manifest.json')['abi']
    require(abi.get('suite_id') == 7 and abi.get('release_status') == 'PASS', 'T6 Stable ABI was not verified')
    folder = root / retained / 'source-artifacts' / ABI_RELEASE
    files = {}
    for role, name in (('lock', 'abi-lock.toml'), ('wire_manifest', 'wire-manifest.txt')):
        file = within(root, folder / name)
        relative = ABI_RELEASE + '/' + name
        require(abi[role]['path'].endswith('/' + relative)
                and sha(file) == abi[role]['sha256'], 'T6 retained ABI attachment differs: ' + name)
        files[relative] = abi[role]['sha256']
    lock = tomllib.loads((folder / 'abi-lock.toml').read_text())
    require(lock.get('suite_id') == 7 and lock.get('state') == 'candidate'
            and lock.get('wire_manifest_sha256') == abi['wire_manifest']['sha256']
            and HEX64.fullmatch(lock.get('test_vectors_sha256', '')), 'T6 Stable ABI lock and wire manifest differ')
    files[ABI_RELEASE + '/profile-vectors.txt'] = lock['test_vectors_sha256']
    if source_files is not None:
        require(all(source_files.get(name) == digest for name, digest in files.items()),
                'strict ABI differs from sealed build source')
    return files


def verify_t9(root, commit):
    child = only_child(root, 't9-results')
    result = document(root, child / 'acceptance.json')
    performance = document(root, child / 'performance.json')
    require(result.get('source', {}).get('commit') == commit
            and result['source'].get('dirty') is False
            and result['source'].get('status_sha256') == hashlib.sha256(b'').hexdigest()
            and result.get('abi_suite_id') == 7 and result.get('mode') == 'full'
            and result.get('overall_status') == result.get('performance_status') == 'PASS',
            'T9 child source, suite, mode or verdict changed')
    cases, invariants = result.get('cases'), result.get('invariants')
    require(isinstance(cases, list) and len(cases) == 45
            and len({r.get('case_id') for r in cases}) == 45
            and all(r.get('status') == 'PASS' and r.get('abi_suite_id') == 7 for r in cases),
            'T9 45 real cases not complete')
    require(isinstance(invariants, list) and len(invariants) == 10
            and {r.get('invariant_id') for r in invariants} == set(range(1, 11))
            and all(r.get('status') == 'PASS' and r.get('abi_suite_id') == 7 for r in invariants),
            'T9 ten invariants not complete')
    require(result.get('summary') == {'PASS': 45, 'FAIL': 0, 'BLOCKED': 0, 'NOT_RUN': 0}
            and result.get('invariant_summary') == {'PASS': 10, 'FAIL': 0, 'BLOCKED': 0,
                                                     'NOT_RUN': 0, 'PARTIAL': 0},
            'T9 child totals differ from rows')
    require(result.get('artifacts', {}).get('performance_report_sha256') == sha(child / 'performance.json'),
            'T9 performance report hash changed')
    require(performance.get('abi_suite_id') == 7 and performance.get('measurement_class') == 'formal-candidate'
            and type(performance.get('warmup')) is int and performance['warmup'] >= 3
            and type(performance.get('repetitions')) is int and performance['repetitions'] >= 20,
            'T9 formal sampling omitted')
    samples = performance.get('samples')
    require(isinstance(samples, list) and len(samples) >= 12 * performance['repetitions']
            and {r.get('case_id') for r in samples} == {f'P{i:02}' for i in range(1, 8)}
            and len({(r.get('case_id'), r.get('variant'), r.get('repetition')) for r in samples}) == len(samples)
            and len({(r.get('case_id'), r.get('variant')) for r in samples}) == 12
            and all(type(r.get('repetition')) is int and 0 <= r['repetition'] < performance['repetitions']
                    for r in samples)
            and all(type(r.get('native_instructions')) is int and r['native_instructions'] > 0
                    and type(r.get('elapsed_ns')) is int and r['elapsed_ns'] > 0 for r in samples),
            'T9 formal performance samples missing or invalid')
    return dict(cases=len(cases), invariants=len(invariants), samples=len(samples))


def verify_t10(root, commit, abi):
    child = only_child(root, 't10-results')
    result = document(root, child / 'summary.json')
    ledger = document(root, child / 'run.json')
    expected_abi = {Path(path).name: digest for path, digest in abi.items()}
    require(result.get('abi') == ledger.get('abi') == expected_abi,
            'T10 ABI digests differ from the verified Stable ABI')
    require(result.get('source_commit') == ledger.get('source_commit') == commit
            and result.get('schema') == ledger.get('schema') == 1
            and result.get('suite_id') == ledger.get('suite_id') == 7
            and result.get('source_strict') == ledger.get('source_strict') == 1
            and result.get('scope') == ledger.get('scope') == 't10-final-acceptance'
            and result.get('status') == 'PASS' and result.get('mode') == 'run'
            and result.get('candidate') == ledger.get('candidate') == 1
            and result.get('suite_frozen') is ledger.get('suite_frozen') is False
            and result.get('development_source') is None,
            'T10 child identity or strict verdict changed')
    for key in ('product_fail', 'infra_fail', 'coverage_missing', 'fallback'):
        require(result.get(key) == 0, 'T10 failure counter changed: ' + key)
    require(result.get('infra') == result.get('product') == []
            and result.get('cases') == ledger.get('cases')
            and result.get('commands') == ledger.get('commands'),
            'T10 child ledger differs from final report')
    inventory = ledger.get('inventory')
    cases = result.get('cases')
    require(isinstance(cases, list) and len(cases) == 46
            and isinstance(inventory, list) and len(inventory) == 46
            and len({r.get('id') for r in cases}) == 46
            and {r.get('id') for r in cases} == {r.get('id') for r in inventory},
            'T10 46-case inventory incomplete')
    artifacts = document(root, child / 'artifacts' / 'manifest.json')
    require(artifacts.get('source_commit') == commit and artifacts.get('suite_id') == 7
            and artifacts.get('schema') == 1 and artifacts.get('fallback') == 0,
            'T10 source-built artifact manifest mismatch')
    roles = {}
    for item in artifacts['artifacts']:
        role, filename = item['role'], item['path']
        require(role not in roles and HEX64.fullmatch(item['sha256']), 'T10 artifact role/digest invalid')
        require(sha(within(child / 'artifacts', child / 'artifacts' / filename)) == item['sha256'],
                'T10 artifact bytes changed: ' + role)
        roles[role] = item['sha256']
    require(T10_ROLES <= roles.keys(), 'T10 required artifacts missing')
    reported = result.get('artifacts')
    require(isinstance(reported, dict) and set(reported) == set(roles)
            and reported == ledger.get('artifacts')
            and all(reported[role].get('sha256') == digest for role, digest in roles.items()),
            'T10 final artifact ledger differs from source-built manifest')
    for case in cases:
        name = case.get('id')
        require(re.fullmatch(r'[a-z0-9_]+', name or '') and case.get('test') == 't10_real_' + name
                and case.get('status') == 'PASS' and case.get('fallback') == 0,
                'T10 case row invalid')
        sample_path = child / (name + '.json')
        sample = document(root, sample_path)
        require(case.get('evidence_sha256') == sha(sample_path)
                and sample.get('case_id') == name and sample.get('run_id') == child.name
                and sample.get('source_commit') == commit and sample.get('suite_id') == 7
                and sample.get('profile_version') == 2 and sample.get('execution_kind') == 'real_vm'
                and sample.get('status') == 'PASS' and sample.get('fallback') == 0
                and sample.get('sessions_cleaned') is True and sample.get('kernel_sha256') == roles['kernel']
                and isinstance(sample.get('observations'), list) and sample['observations'],
                'T10 real case evidence mismatched: ' + name)
        text = read(root, child / (name + '.log'))
        require(len(re.findall(r'^test result:', text, re.M)) == 1
                and len(re.findall(r'^test result: ok\. 1 passed; 0 failed; 0 ignored;', text, re.M)) == 1
                and len(re.findall(r'^test t10_real_\S+ \.\.\.', text, re.M)) == 1
                and re.search(r'^test ' + re.escape(case['test']) + r' \.\.\.', text, re.M),
                'T10 real test was skipped/failed: ' + name)
    commands = result.get('commands')
    require(isinstance(commands, list) and commands, 'T10 command ledger absent')
    for row in commands:
        name = Path(row.get('log', '')).name
        require(row.get('exit_code') == 0 and name and name != '.'
                and row.get('sha256') == sha(within(root, child / name)),
                'T10 command failed or transcript changed')
    return len(cases)


def verify(strict_run, e04_batch):
    batch=Path(e04_batch)
    provenance=batch if (batch/'source.json').is_file() else batch/'build'
    return verify_build(strict_run,provenance)


def verify_build(strict_run, build, *, reuse=None, source_repo=None):
    """Use the same strict regression oracle for a sealed non-E04 build."""
    from build_storage import verify_provenance
    source = verify_provenance(Path(build))
    require(source.get('dirty') is False and (Path(build)/'source.patch').read_bytes() == b'',
            'strict regression requires a clean committed build source')
    require(isinstance(source.get('base_commit'), str) and HEX40.fullmatch(source['base_commit']),
            'invalid sealed build source commit')
    provenance = dict(line.split('=', 1) for line in (Path(strict_run) / 'provenance.txt').read_text().splitlines())
    original_commit = provenance.get('source_commit')
    if original_commit == source['base_commit']:
        return _verify_commit(strict_run, source['base_commit'], source_files=source['files'])
    # Explicit applicability proof, never a fallback after a failing strict run.
    # The old commit stays in every transcript and in the returned verification.
    # A retained validator may live outside a Git checkout. Its caller can name
    # the object repository; both commits and the sealed source still bind it.
    repository = Path(source_repo) if source_repo is not None else Path(__file__).resolve().parents[3]
    receipt = reuse or os.environ.get('TXPLANE_STRICT_REUSE')
    from acceptance_reuse import verify as verify_reuse, source_record, git_equivalence, digest
    if receipt is None:
        from acceptance_reuse import create_for_source
        import subprocess
        try:
            record=create_for_source(original_commit,source,repository,
                                     scope='strict-t1-t10')
        except (OSError,subprocess.CalledProcessError) as error:
            raise ValueError('strict T1-T10: automatic source applicability unavailable; '
                             'supply a verified maintenance assessment: '+str(error)) from error
    else:
        record = receipt if isinstance(receipt, dict) else json.loads(Path(receipt).read_text())
    verify_reuse(record)
    scope = record.get('applicability_scope', 'all')
    require(scope in ('all', 'strict-t1-t10'), 'strict reuse requires the complete strict-suite scope')
    require(source_record(source) == record['validation']
            and original_commit == record['original']['base_commit'], 'strict reuse source pair differs')
    require(git_equivalence(repository, original_commit, source['base_commit'], scope=scope)
            == record['protected_git_tree_sha256'], 'strict protected source identity differs')
    result = _verify_commit(strict_run, original_commit, source_files=source['files'])
    return dict(result, validation_source_commit=source['base_commit'],
                reuse_assessment_sha256=digest(record), reuse_assessment=record,
                evidence_disposition='reused unchanged')


def _verify_commit(strict_run, commit, *, source_files=None):
    root = Path(strict_run).resolve()
    require(root.is_dir(), 'strict run directory missing')
    provenance = {}
    for line in read(root, root / 'provenance.txt').splitlines():
        row = fields(line, '')
        require(len(row) == 1 and not (row.keys() & provenance.keys()), 'duplicate provenance key')
        provenance.update(row)
    equals(provenance, source_head=commit, source_commit=commit, source_strict=1,
           suite_id=7, release_state='candidate', stable_kind='final', t9_performance='REQUIRED')
    backend = provenance.get('memory_backend')
    require(backend in {'software-mmu', 'host-mmu'}, 'unknown memory backend')
    for name in ('source-changes.txt', *(f'source-after-{stage}.txt' for stage in STAGES)):
        require(within(root, root / name).stat().st_size == 0, 'source changed during strict run: ' + name)
    timings = read(root, root / 'timings.tsv').splitlines()
    require(timings[0] == 'stage\tseconds\texit' and len(timings) == 6,
            'missing or duplicate strict stage timing')
    for line, stage in zip(timings[1:], ('prepare', *STAGES)):
        fields_ = line.split('\t')
        require(len(fields_) == 3 and fields_[0] == stage and fields_[1].isdigit()
                and fields_[2] == '0', 'strict stage not executed successfully: ' + stage)
    final = one(records(root, root / 'summary.txt', 'TXPLANE_E2E_SUMMARY '), 'stable-v1-t1-t10')
    equals(final, mode='run', status='PASS', suite_id=7, source_strict=1, candidate=1,
           suite_frozen=0, stages_fail=0, memory_backend=backend, stable_kind='final',
           t9_performance='PASS', stable_final='PASS')
    require(Path(final.get('result_dir', '')).name == root.name, 'strict summary names another run')
    t1 = records(root, root / 't1-t8.log', 'TXPLANE_E2E_SUMMARY ')
    require(len(t1) == 3, 'T1-T8 child stage summary count changed')
    equals(t1[0], scope='t1-t5', mode='run', status='PASS', product_fail=0, infra_fail=0, fallback=0)
    equals(t1[1], scope='t6-t8-final-acceptance', mode='run', status='PASS',
           cases_total=25, cases_pass=25, cases_fail=0, cases_missing=0,
           product_fail=0, infra_fail=0, coverage_missing=0, fallback=0,
           suite_id=7, source_dirty=0, source_strict=1, run_id='stable-final')
    equals(t1[2], scope='t1-t8', mode='run', status='PASS', stages_pass=2, stages_fail=0)
    component = one(records(root, root / 'components.log', 'TXPLANE_E2E_SUMMARY '), 'stable-v1-components')
    equals(component, mode='run', status='PASS', checks_pass=14, failed=0)
    verify_components(root)
    t9 = one(records(root, root / 't9.log', 'TXPLANE_E2E_SUMMARY '), 't9-final-acceptance')
    equals(t9, mode='run', status='PASS', performance_rc=0, acceptance_rc=0, source_dirty=0)
    acceptance = one(records(root, root / 't9.log', 'TXPLANE_T9_ACCEPTANCE_SUMMARY '))
    equals(acceptance, mode='full', performance='PASS', overall='PASS', **{'pass': 45},
           fail=0, blocked=0, not_run=0)
    invariant = one(records(root, root / 't9.log', 'TXPLANE_T9_INVARIANT_SUMMARY '))
    equals(invariant, **{'pass': 10}, fail=0, blocked=0, not_run=0, partial=0)
    t10 = one(records(root, root / 't10.log', 'TXPLANE_E2E_SUMMARY '), 't10-final-acceptance')
    equals(t10, mode='run', status='PASS', source_strict=1, suite_id=7, candidate=1,
           suite_frozen=0, product_fail=0, infra_fail=0, coverage_missing=0, fallback=0)
    backend_counts = verify_backend(root, backend)
    foundation = verify_foundation(root, commit)
    t6_count = verify_t6(root, commit)
    t9_report = verify_t9(root, commit)
    from strict_artifacts import RETENTION_DIR, verify as verify_retained
    retained_manifest = RETENTION_DIR + '/manifest.json'
    retention = verify_retained(root, within(root, root / retained_manifest))
    abi = verify_abi(root, RETENTION_DIR, source_files)
    t10_count = verify_t10(root, commit, abi)
    return dict(status='PASS', scope='stable-v1-t1-t10', source_commit=commit,
                memory_backend=backend, stages=list(STAGES), t6_t8_cases=t6_count,
                foundation=foundation, t9=t9_report, t10_cases=t10_count, components=len(COMPONENTS),
                backend_observations=backend_counts, retained_artifacts=retention, abi_sha256=abi,
                evidence_sha256={name: sha(root / name) for name in
                                 ('provenance.txt', 'summary.txt', 'timings.tsv',
                                  't1-t8.log', 'components.log', 't9.log', 't10.log', retained_manifest,
                                  *(f'component-{name}.log' for name in COMPONENTS))})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--strict-run', required=True, type=Path)
    parser.add_argument('--e04-batch', required=True, type=Path)
    args = parser.parse_args()
    try:
        result = verify(args.strict_run, args.e04_batch)
    except (ValueError, OSError, KeyError, IndexError, TypeError, json.JSONDecodeError) as error:
        print(json.dumps(dict(status='FAIL', reason=str(error)), sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
