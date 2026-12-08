#!/usr/bin/env python3
"""Real default / copy-512KiB / events-4 acceptance; diagnostics are not timings.

Requires the controlled, already installed toolchains. Never overwrites evidence.
Each case builds a matching Kernel and BPA and runs the real production factory.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'experiments/support/runner')]
from txplane_config import resolve
from txplane_config.integration import build_environment
from performance_host import exclusive
from t6_build import source_files

CASES = {'default': None, 'copy-512k': ('max_copied_bytes_per_tx', 1048576, 524288),
         'events-4': ('max_events_per_tx', 64, 4)}
TEST = 'opt010_l02::real_l02_child_copy_budget_and_root_return_charge'


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--case', choices=CASES, action='append')
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    commands = []
    summary = {'status': 'RUNNING', 'cases': [], 'performance': 'NOT_RUN'}
    base_env = dict(os.environ)
    if any(base_env.get(k) for k in ('TXPLANE_CONFIG', 'TXPLANE_LOCAL_CONFIG', 'TXPLANE_CONFIG_RECIPES')):
        parser.error('run without inherited configuration overrides; this acceptance owns all three configurations')
    base_env.update(CARGO_INCREMENTAL='0', CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0')
    source = source_files(ROOT)
    write(out / 'source-files.json', source)
    summary['source_commit'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    (out / 'source.patch').write_bytes(subprocess.check_output(['git', 'diff', 'HEAD', '--binary'], cwd=ROOT))
    for raw in subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', '-z'], cwd=ROOT).split(b'\0'):
        name = os.fsdecode(raw)
        if name in source:
            target = out / 'untracked-source' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
    # The explicit config path is independent of each Cargo target directory.
    text = (ROOT / 'txplane.toml').read_text()
    original = resolve(env=base_env)
    manifest = ROOT / original['values']['toolchain']['manifest']
    text = text.replace('manifest = "scripts/build-toolchains.json"', 'manifest = ' + json.dumps(str(manifest)))

    def run(label, argv, folder, env):
        argv = [str(arg) for arg in argv]
        started = time.monotonic()
        with (folder / (label + '.log')).open('w') as log:
            process = subprocess.run(argv, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        commands.append({'step': label, 'argv': argv, 'cwd': str(ROOT), 'exit': process.returncode,
                         'elapsed_seconds': time.monotonic() - started,
                         'configuration': env.get('TXPLANE_CONFIG'), 'recipes': env.get('TXPLANE_CONFIG_RECIPES')})
        write(out / 'commands.json', commands)
        print(label, process.returncode, flush=True)
        if process.returncode:
            raise RuntimeError(f'{label} failed; see {folder / (label + ".log")}')

    try:
        with exclusive():
            run('toolchains', [sys.executable, '-B', 'scripts/build_tools/check-build-toolchains.py', '--output', out / 'toolchains.json'], out, base_env)
            for name in args.case or CASES:
                folder = out / name
                folder.mkdir()
                config = folder / 'txplane.toml'
                modified = text
                if CASES[name]:
                    field, old, new = CASES[name]
                    pattern = re.compile(rf'(?m)^({field}\s*=\s*)([0-9_]+)')
                    matches = list(pattern.finditer(modified))
                    assert len(matches) == 1 and int(matches[0][2].replace('_', '')) == old
                    modified = pattern.sub(lambda m: m[1] + str(new), modified)
                config.write_text(modified)
                env = base_env | {'TXPLANE_CONFIG': str(config)}
                result = resolve(config, env=env)
                write(folder / 'resolved-config.json', result)
                kernel = folder / 'kernel.elf'
                argv = ['make', '-C', 'kernel', f'CARGO_TARGET_DIR={out / "kernel-target"}',
                        f'KERNEL_ELF={kernel}', 'FEATURES=capacity-observation', 'all']
                run(name + '-kernel', argv, folder, build_environment(argv, env))
                shutil.copy2(out / 'kernel-target/riscv32im-unknown-none-elf/release-lto/minikernel', folder / 'kernel-symbols.elf')
                run(name + '-bpa', ['make', '-C', 'contract-examples/txplane_bytes_roundtrip', 'verify-bpa'], folder, env)
                bpa = ROOT / 'contract-examples/txplane_bytes_roundtrip/out/txplane_bytes_roundtrip.bpa'
                shutil.copy2(bpa, folder / bpa.name)
                row = {'case': name, 'execution_identity': result['execution_identity'],
                       'kernel_sha256': sha(kernel), 'bpa_sha256': sha(bpa), 'backends': {}}
                for backend in ('software-mmu', 'host-mmu'):
                    argv = ['cargo', 'test', '--offline', '--locked', '--release', '--message-format=json', '--target-dir', out / 'host-target',
                            '-p', 'txplane-chain', '--no-default-features', '--features', backend + '-only,workload-measurement',
                            '--test', 'toolchain_roundtrip', TEST, '--', '--exact', '--nocapture', '--test-threads=1']
                    selected = build_environment(argv, env | {'TXPLANE_RISCV32_KERNEL': str(kernel),
                        'TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL': '1', 'TXPLANE_MEMORY_BACKEND': backend}, prepare=True)
                    step = name + '-' + backend
                    run(step, argv, folder, selected)
                    log = (folder / (step + '.log')).read_text()
                    if 'test result: ok. 1 passed; 0 failed; 0 ignored;' not in log:
                        raise RuntimeError('exactly one real test must execute')
                    built = [json.loads(line) for line in log.splitlines() if line.startswith('{"reason":')]
                    executable, = {message['executable'] for message in built if message.get('reason') == 'compiler-artifact'
                                   and message.get('executable') and message['target']['name'] == 'toolchain_roundtrip'}
                    binary = folder / (backend + '.test')
                    shutil.copy2(executable, binary)
                    work = [json.loads(line.split('L02_WORK ', 1)[1]) for line in log.splitlines() if line.startswith('L02_WORK ')]
                    raw = [json.loads(line.split('L02_RAW ', 1)[1]) for line in log.splitlines() if line.startswith('L02_RAW ')]
                    if len(work) != 13 or len(raw) != 13:
                        raise RuntimeError('incomplete boundary and recovery observations')
                    write(folder / (backend + '-work.json'), work)
                    write(folder / (backend + '-receipts.json'), raw)
                    row['backends'][backend] = {'status': 'PASS', 'executable': binary.name, 'sha256': sha(binary)}
                summary['cases'].append(row)
                write(out / 'summary.json', summary)
            if source_files(ROOT) != source:
                raise RuntimeError('source changed during acceptance')
            summary['status'] = 'PASS'
    except Exception as error:
        summary.update(status='FAIL', error=str(error))
        raise
    finally:
        write(out / 'summary.json', summary)


if __name__ == '__main__':
    main()
