"""Source-bound G7 component checks for both R08 backend selections.

The caller holds the shared lease. Compilation, execution and portable raw
verification are separate; an empty or filtered-out test run cannot pass.
"""
import json
from pathlib import Path
import re
import shutil

from e05_experiment import read, require, write
from e07_build import sha
from e07_g7_contract import MODES
from e07_g7_isolation import component_tests
from e07_r06_build import command
from e08_group_contract import BACKENDS
from execution_protocol import execution_environment

HOST_TESTS = (
    'g7_host_separate_execution_preserves_native_bytes_dirty_evidence_and_faults',
    'g7_host_projection_rejects_changed_authority_and_preserves_original_publication',
    'g7_host_dirty_evidence_must_return_before_projection_reset',
)


def log_verdict(log, backend, mode):
    require(backend in BACKENDS and mode in MODES, 'unregistered G7 component selection')
    count = component_tests(log, mode, 'txplane.e07.g7.build.v7')
    required = HOST_TESTS if backend == 'host-mmu' and mode != 'T' else ()
    rows = re.findall(r'^test (\S+) \.\.\. (.+)$', log, re.MULTILINE)
    require(all([status for test, status in rows if test.rsplit('::', 1)[-1] == name] == ['ok']
                for name in required),
            'G7 Host publication/authority/dirty-return component evidence missing')
    return dict(passed=count, host_publication_tests=len(required))


def prepare(root, build):
    for backend in BACKENDS:
        for mode in MODES:
            out = build / 'G7-native' / (backend + '-' + mode)
            selected = read(build / ('G7-' + backend) / (mode + '-off') / 'features.json')['riscv32_vm']
            other = next(b for b in BACKENDS if b != backend)
            require(backend in selected and not any(f.startswith(other) for f in selected),
                    'G7 component backend selection differs')
            command(out, 'build', ['cargo', 'test', '--offline', '--locked', '-p', 'riscv32_vm',
                '--lib', '--no-default-features', '--features', ','.join(selected),
                '--no-run', '--message-format=json-render-diagnostics'], root=root,
                env=dict(CARGO_TARGET_DIR=str(root / 'experiments/results/compiler-cache/r08-g7-native')))
            rows = [json.loads(line) for line in (out / 'build.stdout').read_text().splitlines()
                    if line.startswith('{')]
            tests = [r for r in rows if r.get('reason') == 'compiler-artifact'
                     and r['target']['name'] == 'riscv32_vm' and r['profile']['test'] and r.get('executable')]
            require(len(tests) == 1 and set(tests[0]['features']) == set(selected),
                    'G7 component compiler selection differs')
            shutil.copy2(tests[0]['executable'], out / 'tests')
            write(out / 'producer.json', dict(backend=backend, mode=mode, selected=selected,
                  executable_sha256=sha(out / 'tests'), filter='g7_'))


def execute(root, build, out, cpu):
    out.mkdir()
    for backend in BACKENDS:
        for mode in MODES:
            name = backend + '-' + mode
            command(out / name, 'execute', ['taskset', '-c', str(cpu),
                    build / 'G7-native' / name / 'tests', 'g7_', '--nocapture', '--test-threads=1'],
                    root=root, env=execution_environment(), inherit=False, timeout=180)
    return verify(build, out, original_build=build)


def verify(build, out, *, original_build):
    results = {}
    for backend in BACKENDS:
        for mode in MODES:
            name = backend + '-' + mode
            producer = build / 'G7-native' / name
            info = read(producer / 'producer.json')
            selected = read(build / ('G7-' + backend) / (mode + '-off') / 'features.json')['riscv32_vm']
            require(info == dict(backend=backend, mode=mode, selected=selected,
                                executable_sha256=sha(producer / 'tests'), filter='g7_'),
                    'G7 component producer identity differs')
            rows = [json.loads(line) for line in (producer / 'build.stdout').read_text().splitlines()
                    if line.startswith('{')]
            tests = [r for r in rows if r.get('reason') == 'compiler-artifact'
                     and r['target']['name'] == 'riscv32_vm' and r['profile']['test'] and r.get('executable')]
            require(len(tests) == 1 and set(tests[0]['features']) == set(selected),
                    'G7 retained compiler selection differs')
            for record in (read(producer / 'build.command.json'), read(out / name / 'execute.command.json')):
                require(record['exit_code'] == 0 and record['outcome'] == 'finished',
                        'G7 component command failed or interrupted')
            argv = read(out / name / 'execute.command.json')['argv']
            require(len(argv) == 7 and argv[:2] == ['taskset', '-c'] and argv[2].isdigit()
                    and argv[3:] == [str(original_build / 'G7-native' / name / 'tests'),
                                     'g7_', '--nocapture', '--test-threads=1'],
                    'G7 component execution/filter identity differs')
            results[name] = log_verdict((out / name / 'execute.stdout').read_text(), backend, mode)
    return dict(status='PASS', selections=len(results), component_tests=results,
                host_publication_assertions=sum(r['host_publication_tests'] for r in results.values()))
