#!/usr/bin/env python3
"""Freeze uncommitted sources and train benchmark-specific PGO for both worker models.

This is an explicitly separate recipe from the committed-source 26-case panel.
It trains and evaluates the selected workload; it makes no generalization claim.
No branch/index/commit is created or modified. Guest artifacts come from the input.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'experiments/support/runner')]
from performance_host import exclusive, topology
from performance.quick_perf_driver import check_features
from t6_build import source_files, validate_recorded_build_environment
from txplane_build_cache.components import crate_inputs

# Cargo loads all workspace manifests. Keep the same source scope as pgo_panel,
# with the root Cargo configuration, but copy current bytes including new files.
CONFIGURATION_PATHS = ('txplane.toml', 'scripts/configure.py', 'scripts/txplane-build.py',
                       'scripts/txplane_config', 'scripts/build-toolchains.json',
                       'scripts/build_tools/native_build_policy.py')
SOURCE_PATHS = CONFIGURATION_PATHS + ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo',
                'chain', 'vm', 'common', 'kernel/kernel_abi',
                'sdk-and-tools/Cargo.toml', 'sdk-and-tools/Cargo.lock', 'sdk-and-tools/.cargo',
                'sdk-and-tools/crates', 'sdk-and-tools/tools/source', 'sdk-and-tools/tools/scripts',
                'scripts/build_tools/txplane-compile-id.py', 'scripts/build_tools/write-txplane-provenance.sh',
                'scripts/txplane-module-reuse.mk',
                'contract-examples/txplane_t9_serial_callback/contracts')
MANIFEST = 'chain/txplane-chain/Cargo.toml'
SCHEMA = 'txplane.parallel-multi-input-pgo.v2'


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def capture(command, cwd=ROOT):
    return subprocess.check_output(list(map(str, command)), cwd=cwd, text=True).strip()


def inventory(path):
    # Configuration preparation writes generated projections under target/config.
    # Compare frozen source bytes, using the same exclusions as source_files().
    return {p.relative_to(path).as_posix(): sha(p) for p in sorted(path.rglob('*'))
            if p.is_file() and not set(p.relative_to(path).parts) & {'target', '__pycache__'}}


def build_inputs(root, paths):
    inputs = crate_inputs(root, MANIFEST, paths)
    # These external build.rs/resolver inputs are outside Cargo's crate closure.
    inputs.update({name: paths[name] for name in paths
                   if any(name == prefix or name.startswith(prefix + '/')
                          for prefix in CONFIGURATION_PATHS)})
    return inputs


def current_inputs():
    return build_inputs(ROOT, source_files(ROOT, lazy=True))


def freeze(source):
    paths = source_files(ROOT, lazy=True)
    selected = {name: paths[name] for name in paths
                if any(name == prefix or name.startswith(prefix + '/') for prefix in SOURCE_PATHS)}
    source.mkdir()
    before = current_inputs()
    selected.update(before)
    for name, digest in selected.items():
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
        require(sha(target) == digest, 'source changed during freeze: ' + name)
    require(current_inputs() == before, 'live source changed while freezing')
    require(build_inputs(source, selected) == before, 'snapshot omits a build input')
    return {'kind': 'uncommitted-working-tree-snapshot', 'path': str(source),
            'base_commit': capture(['git', 'rev-parse', 'HEAD']),
            'git_status': capture(['git', 'status', '--short']),
            'build_inputs': before, 'files': inventory(source)}


def run(command, folder, *, cwd, environment, timeout=3600, native=False):
    folder.mkdir(parents=True, exist_ok=True)
    save(folder / 'command.json', {'command': list(map(str, command)), 'cwd': str(cwd),
                                  'environment_overrides': environment})
    started = time.monotonic_ns()
    if native:
        from execution_protocol import execution_environment
        child_environment = execution_environment() | environment
    else:
        child_environment = os.environ | environment
    with (folder / 'stdout.log').open('w') as stdout, (folder / 'stderr.log').open('w') as stderr:
        with subprocess.Popen(list(map(str, command)), cwd=cwd, env=child_environment,
                              stdout=stdout, stderr=stderr, start_new_session=True) as process:
            try:
                code = process.wait(timeout=timeout)
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise
    save(folder / 'exit.json', {'returncode': code, 'wall_ns': time.monotonic_ns() - started})
    require(code == 0, 'command failed; see ' + str(folder))


def build(source, target, folder, backend, target_triple, flags, offline):
    command = ['cargo', 'build', '--locked', '--release', '--manifest-path', source / 'Cargo.toml',
               '--target-dir', target, '--target', target_triple, '-p', 'txplane-chain',
               '--no-default-features', '--features', backend + '-only',
               '--bin', 'txplane-parallel-bench', '--message-format=json-render-diagnostics']
    if offline:
        command.append('--offline')
    # Use the frozen tree's maintained entry: it selects the explicit backend
    # recipe and prepares ABI/VM/runtime configuration before Cargo freshness.
    # The wrapper inherits the environment privately; command.json records only
    # our explicit PGO overrides, never a copy of the full process environment.
    command = [sys.executable, '-B', source / 'scripts/txplane-build.py', 'run', *command]
    environment = {'CARGO_ENCODED_RUSTFLAGS': '\x1f'.join(flags),
                   'CARGO_PROFILE_RELEASE_LTO': 'true', 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1'}
    print('Building', backend, folder.name, flush=True)
    run(command, folder, cwd=source, environment=environment)
    features, executable = {}, None
    for line in (folder / 'stdout.log').read_text().splitlines():
        item = json.loads(line)
        if item.get('reason') != 'compiler-artifact':
            continue
        name = item['target']['name']
        if name in ('txplane_chain', 'riscv32_vm', 'txplane_abi'):
            features[name] = item['features']
        if name == 'txplane-parallel-bench' and item.get('executable'):
            executable = Path(item['executable'])
    require(executable is not None, 'Cargo executable identity missing')
    check_features(features, memory_backend=backend)
    binary = folder / 'txplane-parallel-bench'
    shutil.copy2(executable, binary)
    return binary, features


def verify_result(path, backend, model, count, workers):
    result = json.loads(path.read_text())
    summary, manifest = result['summary'], result['manifest']
    require(summary['status'] == 'PASS' and summary['committed'] == count and summary['rejected'] == 0,
            'training transaction counts/status differ')
    require(summary['receipt_match'] and summary['state_match'], 'training semantic mismatch')
    require(manifest['worker_model'] == model, 'training used wrong worker model')
    require(not manifest['diagnostic_build'], 'training must not change diagnostic semantics')
    require(all(rate == 0 for rate in manifest['conflicts']['rates'].values()), 'nonzero actual conflict rate')
    if model == 'processes':
        pids = manifest['worker_pids']
        require(len(pids) == workers and len(set(pids)) == workers and manifest['coordinator_pid'] not in pids,
                'training did not use separate worker processes')
    return {'summary': summary, 'manifest': manifest, 'result_sha256': sha(path)}


def verify_worker_backend_pids(log, pids):
    observed = set()
    for line in log.read_text().splitlines():
        if line.startswith('TXPLANE_MEMORY_BACKEND '):
            fields = dict(word.split('=', 1) for word in line.split()[1:] if '=' in word)
            if fields.get('pid', '').isdigit():
                observed.add(int(fields['pid']))
    missing = set(pids) - observed
    require(not missing, f'worker processes have no actual-backend evidence: {sorted(missing)}')
    return sorted(set(pids))



def training_inputs(paths):
    """Validate fixed weights before any build; retain every supplied input."""
    inputs = []
    for original in paths:
        original = Path(original).resolve()
        frozen = json.loads(original.read_text())
        config = frozen['manifest']['config']
        require(config['conflict_rate'] == 0 and not config['shared_gas'],
                'training requires zero-conflict inputs with independent Gas')
        require(all(rate == 0 for rate in frozen['manifest']['conflicts']['rates'].values()),
                'actual training resource conflicts are nonzero')
        count = len(frozen['ordered_transactions'])
        require(count > 0 and count == config['count'], 'training input count differs')
        workload = config['workload']
        require(re.fullmatch(r'[a-z][a-z0-9-]+', workload), 'invalid training workload name')
        inputs.append(dict(original=str(original), sha256=sha(original), workload=workload, count=count))
    require(inputs and len({i['workload'] for i in inputs}) == len(inputs),
            'training workloads must be distinct')
    require(len({i['count'] for i in inputs}) == 1, 'training workloads require equal transaction weights')
    return inputs

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, action='append', required=True,
                        help='repeat for a frozen, equally weighted multi-workload training recipe')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--memory-backend', choices=('software-mmu', 'host-mmu', 'both'), default='both')
    parser.add_argument('--llvm-profdata', type=Path, required=True)
    parser.add_argument('--training-cores', type=int, default=4)
    parser.add_argument('--training-cpus', help='comma-separated physical CPU representatives for training')
    parser.add_argument('--training-rounds', type=int, default=1)
    parser.add_argument('--offline', action='store_true')
    args = parser.parse_args()
    validate_recorded_build_environment()
    require(args.training_cores > 0 and args.training_rounds > 0, 'training counts must be positive')
    out = args.output.resolve()
    require(not out.exists(), 'output must be new; failed evidence is never overwritten')
    rustc, cargo = capture(['rustc', '-vV']), capture(['cargo', '-V'])
    profdata = args.llvm_profdata.resolve()
    llvm_version = capture([profdata, '--version'])
    rust_llvm = re.search(r'LLVM version: (\d+)\.', rustc)
    tool_llvm = re.search(r'(?:LLVM version|version)\s+(\d+)\.', llvm_version)
    require(rust_llvm and tool_llvm and rust_llvm.group(1) == tool_llvm.group(1), 'LLVM major version mismatch')
    target = re.search(r'^host: (.+)$', rustc, re.MULTILINE).group(1)
    physical = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        t = topology(cpu)
        require(t['cpu_package_id'] is not None and t['cpu_core_id'] is not None, 'CPU topology missing')
        physical.setdefault((t['cpu_package_id'], t['cpu_core_id']), cpu)
    cpus = list(physical.values())[:args.training_cores]
    if args.training_cpus is not None:
        cpus = list(map(int, args.training_cpus.split(',')))
        require(len(set(cpus)) == len(cpus) and set(cpus) <= set(physical.values()),
                'training CPUs must be distinct available physical-core representatives')
    require(len(cpus) == args.training_cores, 'insufficient physical cores')
    inputs = training_inputs(args.input)
    count = inputs[0]['count']
    backends = ['software-mmu', 'host-mmu'] if args.memory_backend == 'both' else [args.memory_backend]
    out.mkdir(parents=True)
    save(out / 'status.json', {'status': 'FREEZING'})
    try:
        with exclusive():
            source = out / 'source'
            frozen_source = freeze(source)
            source_manifest = out / 'source.json'
            save(source_manifest, frozen_source)
            for index, item in enumerate(inputs):
                path = out / ('input.json' if len(inputs) == 1 else f'inputs/{index:02}-{item["workload"]}.json')
                path.parent.mkdir(exist_ok=True)
                shutil.copy2(item['original'], path)
                require(sha(path) == item['sha256'] == sha(item['original']), 'training input changed while freezing')
                item['frozen'] = str(path)
            input_path = Path(inputs[0]['frozen'])
            protocol = {'schema': SCHEMA, 'source_manifest': str(source_manifest),
                        'source_manifest_sha256': sha(source_manifest),
                        'input': str(input_path), 'input_sha256': sha(input_path),
                        'training_inputs': inputs,
                        'weighting': 'equal transaction counts per workload and equal rounds per worker model',
                        'rustc': rustc, 'cargo': cargo, 'target': target,
                        'llvm_profdata': str(profdata), 'llvm_profdata_sha256': sha(profdata),
                        'llvm_profdata_version': llvm_version,
                        'backends': backends, 'worker_models': ['threads', 'processes'],
                        'training_cores': cpus, 'training_rounds': args.training_rounds,
                        'training_transactions_per_run': count,
                        'training_scope': 'separate frozen training inputs; no PGO benefit claim without a PGO-off pair',
                        'script_sha256': sha(Path(__file__))}
            save(out / 'protocol.json', protocol)
            remap = ['--remap-path-prefix', str(source) + '=/txplane-process-pgo-source']
            for backend in backends:
                root = out / backend
                raw = root / 'profiles'
                raw.mkdir(parents=True)
                instrument_flags = remap + ['-C', 'profile-generate=' + str(raw)]
                instrumented, _ = build(source, out / 'cargo-instrumented', root / 'instrumented',
                                        backend, target, instrument_flags, args.offline)
                training = []
                for repeat in range(args.training_rounds):
                    for item in inputs:
                        for model in ('threads', 'processes'):
                            name = f'{item["workload"]}-{model}-r{repeat+1:02}'
                            folder = root / 'training' / name
                            result_path = folder / 'result.json'
                            command = ['taskset', '-c', ','.join(map(str, cpus)), instrumented, 'run',
                                       '--input', item['frozen'], '--output', result_path, '--mode', 'parallel',
                                       '--worker-model', model, '--workers', str(args.training_cores),
                                       '--memory-backend', backend, '--cpus', ','.join(map(str, cpus)),
                                       '--thermal-state', 'warm', '--window-size', '64', '--ledger-shards', '64']
                            print('Training', backend, name, flush=True)
                            run(command, folder, cwd=source,
                                environment={'LLVM_PROFILE_FILE': str(raw / (name + '-%p-%m.profraw')),
                                             'TXPLANE_VM_QUIET': '1', 'TXPLANE_REPORT_MEMORY_BACKEND': '1'}, timeout=900, native=True)
                            evidence = verify_result(result_path, backend, model, count, args.training_cores)
                            files = sorted(raw.glob(name + '-*.profraw'))
                            expected = args.training_cores + 1 if model == 'processes' else 1
                            require(len(files) == expected, 'missing/extra process profiles: ' + name)
                            profile_pids = {int(p.name.removeprefix(name + '-').split('-', 1)[0]) for p in files}
                            expected_pids = {evidence['manifest']['coordinator_pid']}
                            if model == 'processes': expected_pids.update(evidence['manifest']['worker_pids'])
                            require(profile_pids == expected_pids, 'PGO raw profiles do not bind every parent/worker PID')
                            backend_evidence = capture([sys.executable, ROOT / 'vm/scripts/check-memory-backend-evidence.py',
                                                        '--backend', backend, folder / 'stderr.log'])
                            backend_evidence = json.loads(backend_evidence)
                            if model == 'processes':
                                backend_evidence['execution_worker_pids'] = verify_worker_backend_pids(
                                    folder / 'stderr.log', evidence['manifest']['worker_pids'])
                            save(folder / 'backend.json', backend_evidence)
                            save(folder / 'summary.json', evidence)
                            training.append({'model': model, 'round': repeat+1,
                                             'workload': item['workload'], 'input_sha256': item['sha256'],
                                             'transaction_count': count,
                                             'profile_pids': sorted(profile_pids),
                                             'summary_sha256': sha(folder / 'summary.json'),
                                             'raw': {p.name: sha(p) for p in files}})
                profile = root / 'merged.profdata'
                run([profdata, 'merge', '-o', profile, *sorted(raw.glob('*.profraw'))],
                    root / 'merge', cwd=source, environment={})
                require(inventory(source) == frozen_source['files'], 'frozen source changed during training')
                require(current_inputs() == frozen_source['build_inputs'], 'live build inputs changed; freeze again')
                use_flags = remap + ['-C', 'profile-use=' + str(profile),
                                    '-C', 'llvm-args=-pgo-warn-missing-function']
                binary, features = build(source, out / 'cargo-pgo', root / 'pgo-use', backend,
                                         target, use_flags, args.offline)
                build_log = (root / 'pgo-use/stderr.log').read_text()
                require('hash mismatch' not in build_log.lower(), 'PGO function hash mismatch')
                destination = root / 'bin/txplane-parallel-bench'
                destination.parent.mkdir()
                shutil.copy2(binary, destination)
                require(inventory(source) == frozen_source['files'], 'frozen source changed during PGO build')
                require(current_inputs() == frozen_source['build_inputs'], 'live build inputs changed during PGO build')
                manifest = {'schema': SCHEMA, 'status': 'PASS', 'mode': 'release', 'memory_backend': backend,
                            'head': frozen_source['base_commit'], 'source_kind': frozen_source['kind'],
                            'source_manifest': str(source_manifest), 'source_manifest_sha256': sha(source_manifest),
                            'source_inputs': frozen_source['build_inputs'], 'rustc': rustc, 'cargo': cargo,
                            'resolved_features': features,
                            'binaries': {'txplane-parallel-bench': {'path': str(destination), 'sha256': sha(destination)}},
                            'vm_pgo': {'enabled': True, 'recipe': SCHEMA, 'profile': str(profile),
                                       'profile_sha256': sha(profile), 'rustflags': use_flags,
                                       'training': training, 'instrumented_sha256': sha(instrumented),
                                       'protocol': str(out / 'protocol.json'),
                                       'protocol_sha256': sha(out / 'protocol.json')},
                            'missing_profile_warnings': build_log.count('no profile data available')}
                save(root / 'manifest.json', manifest)
                print('PASS', destination, flush=True)
            save(out / 'status.json', {'status': 'PASS', 'backends': backends})
    except BaseException as error:
        save(out / 'status.json', {'status': 'FAILED', 'error': str(error)})
        raise


if __name__ == '__main__':
    main()
