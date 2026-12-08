#!/usr/bin/env python3
"""Real serial/parallel runtime configuration acceptance, without timing claims."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'experiments/support/runner')]
from performance_host import exclusive
from t6_build import source_files
from txplane_config.integration import prepare_environment


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ)
    if any(env.get(k) for k in ('TXPLANE_CONFIG', 'TXPLANE_LOCAL_CONFIG', 'TXPLANE_CONFIG_RECIPES')):
        parser.error('acceptance owns its configuration; clear inherited overrides')
    env.update(CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0', CARGO_INCREMENTAL='0')
    inventory = source_files(ROOT)
    write(out/'source-files.json', inventory)
    (out/'source.patch').write_bytes(subprocess.check_output(['git', 'diff', 'HEAD', '--binary'], cwd=ROOT))
    for raw in subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', '-z'], cwd=ROOT).split(b'\0'):
        name = os.fsdecode(raw)
        if name in inventory:
            destination = out/'untracked-source'/name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT/name, destination)
    commands, results = [], []
    summary = dict(status='RUNNING', cases=results, performance='NOT_RUN',
        source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
    wrapper = [sys.executable, '-B', str(ROOT/'scripts/txplane-build.py')]

    def run(name, argv, selected=env, expected=0):
        argv = list(map(str, argv))
        start = time.monotonic()
        with (out/(name+'.log')).open('w') as log:
            result = subprocess.run(argv, cwd=ROOT, env=selected, stdout=log, stderr=subprocess.STDOUT)
        commands.append(dict(name=name, argv=argv, exit=result.returncode,
                             seconds=time.monotonic()-start, local=selected.get('TXPLANE_LOCAL_CONFIG')))
        write(out/'commands.json', commands)
        assert result.returncode == expected, (name, result.returncode, expected)
        print(name, result.returncode, flush=True)

    try:
        with exclusive():
            run('tools', [sys.executable, '-B', ROOT/'scripts/build_tools/check-build-toolchains.py', '--output', out/'toolchains.json'])
            kernel = out/'kernel.elf'
            run('kernel', ['make', '-C', 'kernel', f'KERNEL_ELF={kernel}',
                           f'CARGO_TARGET_DIR={out / "kernel-target"}', 'all', 'check-layout'])
            run('guest', ['make', '-C', 'contract-examples/txplane_perf_sensitive', 'parallel-bpa'])
            bpa = out/'txplane_parallel_update.bpa'
            shutil.copy2(ROOT/'contract-examples/txplane_perf_sensitive/out/txplane_parallel_update.bpa', bpa)
            target = out/'host-target'
            run('host', wrapper+['--recipe', 'dual', 'cargo', 'build', '--locked', '--offline', '--release',
                '--target-dir', target, '-p', 'txplane-chain', '--features', 'host-mmu,software-mmu',
                '--bin', 'txplane-parallel-bench'])
            binary = out/'txplane-parallel-bench'
            shutil.copy2(target/'release/txplane-parallel-bench', binary)
            identity = {p.name: sha(p) for p in (kernel, bpa, binary)}
            input_path = out/'input.json'
            run('generate', wrapper+['run', binary, 'generate', '--count', '16', '--object-bytes', '262144',
                '--workload', 'object-update', '--kernel', kernel, '--bpa', bpa, '--input', input_path])
            write(out/'artifacts.json', identity)
            configs = {
                'default': '',
                'disabled': '[chain.scheduler]\nworkers=2\nwindow_size=8\nledger_shards=2\n'
                            '[chain.cache]\nobject_backing_mib=0\ndomain_template_entries=0\ncoin_config_memo_bytes=0\n',
                'small': '[chain.scheduler]\nworkers=2\nwindow_size=4\nledger_shards=2\n'
                         '[chain.cache]\nobject_backing_mib=1\ndomain_template_entries=1\ncoin_config_memo_bytes=1\n',
            }
            for name, text in configs.items():
                local = out/(name+'.toml'); local.write_text(text)
                selected = prepare_environment(env | {'TXPLANE_LOCAL_CONFIG': str(local)})
                shutil.copy2(selected['TXPLANE_RUNTIME_MANIFEST'], out/(name+'-resolved.json'))
                for backend in ('software-mmu', 'host-mmu'):
                    label = name+'-'+backend
                    output = out/(label+'.json')
                    run(label, [binary, 'verify', '--input', input_path, '--output', output,
                        '--memory-backend', backend, '--thermal-state', 'warm', '--rounds', '6'], selected)
                    result = json.loads(output.read_bytes())
                    assert result['summary']['status'] == 'PASS'
                    results.append(dict(case=name, backend=backend, status='PASS', output=output.name))
            # Exercise CPU 0 as a present value, using different physical cores.
            allowed = sorted(os.sched_getaffinity(0))
            def core(cpu):
                folder = Path(f'/sys/devices/system/cpu/cpu{cpu}/topology')
                return tuple((folder/name).read_text().strip() for name in ('physical_package_id', 'core_id'))
            workers = [cpu for cpu in allowed if cpu != 0 and core(cpu) != core(0)] if 0 in allowed else []
            local = out/'cpu-zero.toml'
            local.write_text('[chain.scheduler]\ncontrol_cpu=0\n' +
                (f'cpu_set=[{workers[0]}]\n' if workers else ''))
            if workers:
                selected = prepare_environment(env | {'TXPLANE_LOCAL_CONFIG': str(local)})
                for backend in ('software-mmu', 'host-mmu'):
                    label = 'cpu-zero-'+backend
                    run(label, [binary, 'run', '--input', input_path, '--output', out/(label+'.json'),
                        '--memory-backend', backend, '--mode', 'parallel'], selected)
                    result = json.loads((out/(label+'.json')).read_bytes())
                    assert result['manifest']['control_cpu'] == 0
                    results.append(dict(case='control-cpu-zero', backend=backend, status='PASS'))
            else:
                results.append(dict(case='control-cpu-zero', status='NOT_RUN', reason='CPU 0 or distinct worker core unavailable'))
            invalid = out/'invalid-cpu.toml'
            invalid.write_text(f'[chain.scheduler]\ncontrol_cpu={max(allowed)+10000}\n')
            run('invalid-cpu', wrapper+['--local-config', invalid, 'run', binary, 'run', '--input', input_path], expected=2)
            results.append(dict(case='invalid-cpu', status='PASS', expected_exit=2))
            assert {p.name: sha(p) for p in (kernel, bpa, binary)} == identity
            assert source_files(ROOT) == inventory, 'source changed during acceptance'
            summary.update(status='PASS', cpu_zero_accepted=bool(workers))
    except Exception as error:
        summary.update(status='FAIL', error=str(error))
        raise
    finally:
        write(out/'summary.json', summary)


if __name__ == '__main__':
    main()
