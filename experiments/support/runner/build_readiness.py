"""Admission of native build inputs. No compilation, host changes or measurement."""
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from experiment_cargo import MissingTargetSources, check_standard_library, locked_metadata, manifests, standard_libraries, target_manifests


def run_check(command, cwd):
    result = subprocess.run(command, cwd=cwd, text=True, capture_output=True)
    if result.returncode:
        raise ValueError((result.stderr.strip() or result.stdout.strip() or
                          f'{command[0]} exited {result.returncode}')[-4000:])
    return result.stdout.strip()


def plot_libraries(root, python=None):
    python = python or os.environ.get('TXPLANE_PLOT_PYTHON') or sys.executable
    # Import the native extension and the actual headless rendering backend.
    versions = run_check([python, '-B', '-c', 'import json,numpy,six,matplotlib; '
        'from matplotlib.backends.backend_agg import FigureCanvasAgg; '
        'print(json.dumps(dict(numpy=numpy.__version__,matplotlib=matplotlib.__version__,six=six.__version__)))'], root)
    return dict(interpreter=python, versions=json.loads(versions))


def toolchains(root):
    output = run_check([sys.executable, '-B', str(root/'scripts/build_tools/check-build-toolchains.py')], root)
    record = json.loads(output)
    from e07_g3_build_profile import llvm_tool
    for name in ('llvm-nm', 'llvm-objdump', 'llvm-strip', 'llvm-size'):
        run_check([llvm_tool(record['toolchains'], name), '--version'], root)
    for role in ('host', 'kernel'):
        channel = record['toolchains'][role]['toolchain']
        targets = run_check(['rustup', 'target', 'list', '--installed', '--toolchain', channel], root)
        if 'riscv32im-unknown-none-elf' not in targets.split():
            raise ValueError(f'{channel}: missing target riscv32im-unknown-none-elf')
    return {role: (data['tree']['sha256'] if data['rustc']['commit-hash'] == 'unknown'
                   else data['rustc']['commit-hash']) for role, data in record['toolchains'].items()}


def native_commands():
    from shutil import which
    names = ('git', 'make', 'cc', 'c++', 'ar', 'ld', 'readelf', 'nm', 'taskset', 'flock',
             'tar', 'gzip', 'rg', 'riscv64-unknown-elf-as', 'riscv64-unknown-elf-ld', 'cargo', 'rustc', 'rustup')
    missing = [name for name in names if not which(name)]
    if missing:
        raise ValueError('missing build commands: ' + ', '.join(missing))
    return list(names)


def driver_settings():
    from control_execution import driver_environment
    remaining = sorted(k for k in driver_environment() if k.startswith('TXPLANE_') or k == 'RISCV_ITEXT')
    if remaining:
        raise ValueError('unrecorded TxPlane execution environment override: ' + ', '.join(remaining))
    return 'PASS'


def guest_provenance(root):
    # Exercise the same shell -> Python -> configuration imports as Make's
    # strip step, including the chosen interpreter's virtual environment.
    with tempfile.TemporaryDirectory() as tmp:
        artifact = Path(tmp)/'guest.so'
        artifact.write_bytes(b'provenance preflight')
        run_check([str(root/'scripts/build_tools/write-txplane-provenance.sh'), str(artifact)], root)
        record = json.loads(artifact.with_suffix('.so.provenance.json').read_bytes())
        compiler_id = record.get('depend_compile_id') if isinstance(record, dict) else None
        if (not isinstance(compiler_id, str) or not re.fullmatch('[0-9a-f]{64}', compiler_id) or record.get('schema') != 2 or
                record.get('artifact_sha256') != hashlib.sha256(artifact.read_bytes()).hexdigest()):
            raise ValueError('Guest provenance did not bind the probe artifact and compiler identity')
        return compiler_id


def preflight(root, targets, strict=(), *, fetch=False, inventory=False):
    """Resolve each unique input once; a failure names only its consumers."""
    root = Path(root).resolve()
    targets = list(targets)
    sys.path.insert(0, str(root/'scripts'))
    report = {'checks': {}, 'workspaces': {}, 'errors': {t: [] for t in targets}}

    def check(key, owners, action, section='checks'):
        if not owners:
            return
        try:
            detail = action()
            row = dict(status='PASS', detail=detail)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError) as error:
            row = dict(status='FAIL', error=str(error))
            if isinstance(error, MissingTargetSources):
                report.setdefault('missing_target_sources', {})[key] = str(error)
            for target in owners:
                report['errors'][target].append(f'{key}: {error}')
        report[section][key] = dict(row, targets=sorted(owners))

    check('commands', targets, native_commands)
    check('guest provenance', targets, lambda: guest_provenance(root))
    check('strict build job isolation', set(strict).intersection(targets),
          lambda: run_check([sys.executable, '-B', 'vm/scripts/test_acceptance_build_jobs.py',
                             'BuildJobsTests.test_fixture_owns_configuration_under_prepared_campaign',
                             'BuildJobsTests.test_conflicting_job_aliases_remain_rejected'], root) or 'PASS')
    check('plot_libraries', targets, lambda: plot_libraries(root))
    if os.environ.get('TXPLANE_PLOT_PYTHON', sys.executable) != sys.executable:
        # Native analysis subprocesses run with the coordinator's Python.
        native_plots = set(targets) - {'E01','E02'}
        check('runner_plot_libraries', native_plots, lambda: plot_libraries(root, sys.executable))
    check('toolchains', targets, lambda: toolchains(root))
    check('build-std toolchains', targets, lambda: standard_libraries(root))
    for channel in report['checks']['build-std toolchains'].get('detail', ()):
        check('build-std/' + channel, targets, lambda: check_standard_library(channel, fetch=fetch))
    check('driver_environment', set(targets) & {'E04','E05','E07-G3','E07-G4','E07-G7','E08'}, driver_settings)

    from e09_executor import llvm_tool
    def profdata(target):
        requested = os.environ.get('LLVM_PROFDATA') if target == 'E10' else None
        if requested and Path(requested).is_file():
            # The standalone E10 selector also tries the pinned host tool if
            # an explicit binary belongs to another LLVM major.
            try:
                return str(llvm_tool(root, requested)[0])
            except ValueError:
                pass
        return str(llvm_tool(root, None)[0])
    for target in sorted(set(targets) & {'E09','E10'}):
        check(target+'/llvm-profdata', [target], lambda: profdata(target))
    if 'E10' in targets:
        host = root/'experiments/support/runner/e10_host_access.py'
        check('E10/host-control', ['E10'], lambda: json.loads(run_check(
            [sys.executable, '-B', str(host), 'preflight'], root)))
    owners = defaultdict(set)
    for target in targets:
        try:
            for path in target_manifests(root, target, target in strict):
                owners[path].add(target)
        except (OSError, ValueError, KeyError) as error:
            report['errors'][target].append(f'workspace inventory: {error}')
    if inventory:
        try:
            for path in manifests(root):
                if path not in owners:
                    owners[path].update(targets)
        except (OSError, ValueError, KeyError) as error:
            for target in targets:
                report['errors'][target].append(f'workspace inventory: {error}')
    for manifest, consumers in sorted(owners.items()):
        check(str(manifest.relative_to(root)), consumers,
              lambda: locked_metadata(manifest, fetch=fetch), 'workspaces')
    report['errors'] = {t: errors for t, errors in report['errors'].items() if errors}
    report['status'] = 'FAIL' if report['errors'] else 'PASS'
    return report
