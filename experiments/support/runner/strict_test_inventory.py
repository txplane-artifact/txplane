"""Enumerate the selected strict suites before dispatching any native experiment."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from experiment_cargo import require_target_sources
from performance_host import active_lease, exclusive
from workspace_paths import experiment_status


def backends(targets):
    if not targets:
        return []
    return ['software-mmu', 'host-mmu'] if 'E10' in targets else ['software-mmu']


def component_targets(root):
    """Check auto-discovered integration targets that disappear silently from Cargo metadata on deletion."""
    names = (root/'vm/scripts/stable-chain-tests.txt').read_text().splitlines()
    if not names or not all(names) or len(names) != len(set(names)):
        raise ValueError('empty or duplicate Stable chain test target')
    packages, errors = [], []
    for manifest in (root/'Cargo.toml', root/'vm/tests/Cargo.toml'):
        if not manifest.is_file():
            errors.append(f'missing Cargo manifest: {manifest}')
            continue
        cargo = subprocess.run(['cargo', 'metadata', '--no-deps', '--locked', '--offline', '--format-version', '1',
                                '--manifest-path', manifest], cwd=manifest.parent, capture_output=True,
                               text=True, env=dict(os.environ, RUSTUP_AUTO_INSTALL='0'))
        if cargo.returncode:
            errors.append(cargo.stderr.strip() or f'{manifest}: cargo metadata exited {cargo.returncode}')
            continue
        metadata = json.loads(cargo.stdout)
        try:
            require_target_sources(metadata, manifest)
        except ValueError as error:
            errors.append(str(error))
        packages.extend(metadata['packages'])
    available = {t['name'] for pkg in packages if pkg['name'] == 'txplane-chain' for t in pkg['targets']
                 if 'test' in t['kind'] and Path(t['src_path']).is_file()}
    missing = sorted(set(names) - available)
    if missing:
        errors.append('missing registered txplane-chain test targets: ' + ', '.join(missing))
    if errors:
        raise ValueError('\n'.join(errors))
    return names


def check_suite(root, backend, name, scope, command, log, env, lease):
    print(f'[preflight] {backend}/{name}: {log}', file=sys.stderr, flush=True)
    with log.open('w') as stream:
        rc = subprocess.run(['bash', *command], cwd=root, env=env, pass_fds=lease,
                            stdout=stream, stderr=subprocess.STDOUT).returncode
    lines = log.read_text(errors='replace').splitlines()
    summaries = [dict(field.split('=', 1) for field in line.split()[1:] if '=' in field)
                 for line in lines if line.startswith('TXPLANE_E2E_SUMMARY ')]
    valid = len(summaries) == 1 and all(summaries[0].get(key) == value for key, value in
                                        dict(scope=scope, mode='list', status='PASS').items())
    row = dict(backend=backend, suite=name, log=str(log), exit_code=rc, status='PASS' if rc == 0 and valid else 'FAIL')
    if row['status'] == 'FAIL':
        reasons = [line.strip() for line in lines if 'INFRA FAIL' in line or ' MISSING ' in line]
        if not valid and rc == 0:
            reasons.append(f'{name}: expected one passing list summary for {scope}')
        row['error'] = '\n'.join(reasons or lines[-12:]) or f'{name} exited {rc} without an inventory summary'
        print(row['error'], file=sys.stderr, flush=True)
    return row


def check(root, targets, directory, *, continue_diagnostics=False, missing_sources=None):
    selected = backends(targets)
    report = dict(status='NOT_REQUIRED', targets=list(targets), backends=selected, checks=[],
                  mode='continue-diagnostics' if continue_diagnostics else 'fail-fast')
    if missing_sources:
        report.update(status='FAIL', missing_target_sources=missing_sources)
        for error in missing_sources.values():
            print(f'[preflight] INFRA FAIL {error}', file=sys.stderr, flush=True)
        if not continue_diagnostics:
            return report
    if not selected:
        return report
    try:
        directory.mkdir(parents=True, exist_ok=True)
        run = Path(tempfile.mkdtemp(prefix='inventory-', dir=directory)).resolve()
        report.update(status='FAIL' if missing_sources else 'PASS', directory=str(run))
        print(f'[preflight] Enumerating compiled strict tests before dispatch; logs: {run}', file=sys.stderr, flush=True)
        try:
            report['component_targets'] = dict(status='PASS', targets=component_targets(root))
        except (OSError, ValueError, KeyError) as error:
            report['component_targets'] = dict(status='FAIL', error=str(error))
            report['status'] = 'FAIL'
            print(f'[preflight] INFRA FAIL {error}', file=sys.stderr, flush=True)
            if not continue_diagnostics:
                return report
        dirty = bool(experiment_status(root))
        with exclusive(lease=active_lease(), wait=True) as lease:
            for backend in selected:
                dest = run/backend
                dest.mkdir()
                policy = dest/'build-policy.json'
                # The same compiler partition is available to the subsequent strict execution.
                setup = subprocess.run([sys.executable, '-B', root/'vm/scripts/acceptance-build-policy.py',
                                        '--source', root, '--run', dest, '--policy', 'source', '--backend', backend,
                                        '--output', policy], cwd=root, text=True, capture_output=True)
                if setup.returncode:
                    report['checks'].append(dict(backend=backend, suite='build-policy', status='FAIL',
                                                 exit_code=setup.returncode, error=setup.stderr.strip()))
                    print(setup.stderr, file=sys.stderr, flush=True)
                    report['status'] = 'FAIL'
                    if continue_diagnostics:
                        continue
                    return report
                env = dict(os.environ, PROFILE='release', OFFLINE='1', RUSTUP_AUTO_INSTALL='0',
                           TXPLANE_MEMORY_BACKEND=backend, TXPLANE_ACCEPTANCE_CACHE_ROOT=json.loads(
                               policy.read_text())['compiler_partition'],
                           TXPLANE_CONFIG_RECIPES=(os.environ.get('TXPLANE_CONFIG_RECIPES', '')+' '+backend.split('-')[0]).strip(),
                           TXPLANE_T6_T8_RESULTS=str(dest/'t6-t8'), TXPLANE_FOUNDATION_RESULTS=str(dest/'foundation'),
                           TXPLANE_T10_RESULTS=str(dest/'t10'))
                suites = [('t6-t8', 't6-t8-final-acceptance', ['vm/scripts/e2e-txplane-t6-t8.sh', '--list'] +
                           (['--continue-diagnostics'] if continue_diagnostics else [])),
                          ('foundation', 't1-t5', ['vm/scripts/e2e-txplane-foundation.sh', '--list']),
                          ('t9', 't9-methods', ['scripts/acceptance/e2e-t9-acceptance.sh', '--list-methods', '--keep-logs', '--output', dest/'t9.json']),
                          ('t10', 't10-final-acceptance', ['vm/scripts/e2e-txplane-t10.sh', '--list'])]
                for name, scope, command in suites:
                    log = dest/(name+'.log')
                    # T10 can enumerate a developer's edits using its native clean snapshot.
                    child_env = dict(env, TXPLANE_STRICT_SOURCE='0') if dirty and name == 't10' else env
                    row = check_suite(root, backend, name, scope, command, log, child_env, lease)
                    report['checks'].append(row)
                    if row['status'] == 'FAIL':
                        report['status'] = 'FAIL'
                        if not continue_diagnostics:
                            return report
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        report.update(status='FAIL', error=str(error))
        print(f'[preflight] test inventory: {error}', file=sys.stderr, flush=True)
    return report
