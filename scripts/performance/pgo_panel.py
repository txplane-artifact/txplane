#!/usr/bin/env python3
"""Build, train and compare branch-pinned PGO runners on the real 26-case panel.

Examples and measurement limitations: scripts/performance/pgo.md#panel-training.
Only this entry point's explicit PGO build accepts compiler overrides; ordinary
quick-perf build admission remains unchanged.
"""
import argparse
from copy import deepcopy
import csv
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'experiments/support/runner')]
from execution_protocol import execution_environment, probe_capabilities
from performance_host import exclusive, snapshot, topology, check_snapshot
from performance.quick_perf_driver import check_features, check_unobserved_sequence, check_quiet_timing_output
from performance.perf_record_paths import performance_output
from t6_build import source_files
from txplane_build_cache.components import crate_inputs, tomllib
from configured_build import environment as configured_environment, options as configured_options

spec = importlib.util.spec_from_file_location('pgo_quick', ROOT / 'scripts/quick-perf.py')
quick = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quick)

# Freeze this selection before seeing timings. None of the six new cases train
# the held-out profile. The remaining 21 cases are the generalization panel.
TRAIN_FIVE = ('minimal', 'compute-10000', 'memory-4-sequential-read',
              'd1-separate-c8-b4', 'market-swap-series-8')
BACKENDS = ('software-mmu', 'host-mmu')
SOURCE_PATHS = ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'chain', 'vm', 'common',
                'sdk-and-tools/Cargo.toml', 'sdk-and-tools/Cargo.lock', 'sdk-and-tools/.cargo',
                'sdk-and-tools/crates', 'sdk-and-tools/tools/source', 'sdk-and-tools/tools/scripts',
                'scripts/txplane-module-reuse.mk',
                'contract-examples/txplane_t9_serial_callback/contracts')


def require(value, message):
    if not value:
        raise ValueError(message)


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def capture(argv, cwd=ROOT):
    return subprocess.check_output(list(map(str, argv)), cwd=cwd, text=True).strip()


def inventory(directory):
    return {p.relative_to(directory).as_posix(): sha(p) for p in sorted(directory.rglob('*')) if p.is_file()}



def source_inventory(directory):
    """Generated configuration is build output, not frozen source."""
    directory = Path(directory)
    result = {}
    for base, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in ('target', '.txplane-cache', '__pycache__', '.git'))
        for name in sorted(files):
            path = Path(base) / name
            result[path.relative_to(directory).as_posix()] = sha(path)
    return result


def configured_inputs(root, inputs):
    """Bind semantic build projections; worker/cache choices do not recompile."""
    configuration = configured_options(root, {})
    if not configuration:
        return inputs
    digest = hashlib.sha256(json.dumps(configuration, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return dict(inputs, **{'@txplane-configuration': digest})


def snapshot_paths(commit):
    tracked = set(capture(['git', 'ls-tree', '-r', '--name-only', commit]).splitlines())
    paths = list(SOURCE_PATHS)
    # A comparison may freeze a revision that predates the build_tools directory.
    helper_dir = 'scripts/build_tools' if 'scripts/build_tools/txplane-compile-id.py' in tracked else 'scripts'
    paths.extend(f'{helper_dir}/{name}' for name in ('txplane-compile-id.py', 'write-txplane-provenance.sh'))
    # Compare branches using the ABI facade present at the requested revision.
    facades = [path for path in ('kernel/kernel_abi', 'kernel/txplane-kernel-abi', 'kernel/rbpf_abi')
               if path + '/Cargo.toml' in tracked]
    require(len(facades) == 1, 'expected one kernel ABI facade in the source revision')
    paths.extend(facades)
    # E09 uses the same production VM profile from this exact source path.
    # Freeze its frontend before training so later profile-use builds never
    # modify the sealed training tree or silently change Cargo package paths.
    if 'kernel/gkostd/Cargo.toml' in tracked:
        # The ABI now depends on gkostd. Its parent workspace also supplies
        # the toolchain, lock and Cargo configuration used in the live build.
        paths.extend(['kernel/gkostd', 'kernel/Cargo.toml', 'kernel/Cargo.lock',
                      'kernel/rust-toolchain.toml', 'kernel/.cargo/config.toml'])
    for optional in ('experiments/e09-application/adapter', 'experiments/support/transaction-driver'):
        if any(name.startswith(optional + '/') for name in tracked):
            paths.append(optional)
    if any(name.startswith('.cargo/') for name in tracked):
        paths.append('.cargo')
    if 'txplane.toml' in tracked:
        config = tomllib.loads(capture(['git', 'show', commit + ':txplane.toml']))
        manifest = config['toolchain']['manifest']
        require(not Path(manifest).is_absolute() and '..' not in Path(manifest).parts
                and manifest in tracked, 'controlled toolchain manifest missing from committed source')
        paths += ['txplane.toml', 'scripts/configure.py', 'scripts/txplane-build.py',
                  'scripts/txplane_config', manifest]
    paths.extend(path for path in ('scripts/native_build_policy.py', 'scripts/build_tools/native_build_policy.py')
                 if path in tracked)
    return list(dict.fromkeys(paths))


def freeze_source(ref, destination):
    """Compile committed source, including path dependencies, never dirty files."""
    commit = capture(['git', 'rev-parse', ref + '^{commit}'])
    blob = subprocess.check_output(['git', 'archive', commit, *snapshot_paths(commit)], cwd=ROOT)
    destination.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
        for item in archive.getmembers():
            require((item.isfile() or item.isdir()) and not Path(item.name).is_absolute()
                    and '..' not in Path(item.name).parts, 'unsafe source archive member')
        archive.extractall(destination)  # Members validated above; supports Python 3.11.
    # Freeze the original archive as well as extracted build inputs.
    destination.with_suffix('.tar').write_bytes(blob)
    helper = destination / 'scripts/build_tools/txplane-compile-id.py'
    if not helper.is_file():
        helper = destination / 'scripts/txplane-compile-id.py'
    return {'ref': ref, 'commit': commit, 'path': str(destination),
            'archive_sha256': sha(destination.with_suffix('.tar')), 'files': source_inventory(destination),
            'depend_compile_id': capture(['python3', helper, 'id'], cwd=destination)}


def freeze_request(request, directory):
    result = deepcopy(request)
    artifacts = directory / 'artifacts'
    artifacts.mkdir(parents=True, exist_ok=True)

    def copy(path, digest):
        source = Path(path)
        require(sha(source) == digest, f'artifact changed: {source}')
        target = artifacts / (digest + source.suffix)
        if not target.exists():
            shutil.copy2(source, target)
        require(sha(target) == digest, 'frozen artifact differs')
        return str(target)

    for key in ('kernel', 'bpa'):
        result[key] = copy(result[key], result[key + '_sha256'])

    def visit(value):
        if isinstance(value, dict):
            if 'path' in value and 'sha256' in value:
                value['path'] = copy(value['path'], value['sha256'])
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(result)
    return result


def check_artifacts(request):
    for key in ('kernel', 'bpa'):
        require(sha(request[key]) == request[key + '_sha256'], 'Kernel/BPA changed')

    def visit(value):
        if isinstance(value, dict):
            if 'path' in value and 'sha256' in value:
                require(sha(value['path']) == value['sha256'], 'module input changed')
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(request)


def check_build_environment(environment=None):
    for key in os.environ if environment is None else environment:
        require(not (key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC', 'RUSTC_WRAPPER',
                             'RUSTC_WORKSPACE_WRAPPER', 'RUSTUP_TOOLCHAIN', 'LLVM_PROFILE_FILE')
                     or key.startswith(('CARGO_PROFILE_', 'CARGO_TARGET_'))
                     or (key.startswith('CARGO_BUILD_') and key != 'CARGO_BUILD_JOBS')),
                'unset compiler/build override: ' + key)


def check_live_host_inputs(candidate):
    """Allow documentation/packaging edits, never dirty production build inputs."""
    manifest = 'chain/txplane-chain/Cargo.toml'
    expected = configured_inputs(Path(candidate['path']), crate_inputs(Path(candidate['path']), manifest, candidate['files']))
    actual = configured_inputs(ROOT, crate_inputs(ROOT, manifest, source_files(ROOT, lazy=True)))
    require(actual == expected, 'live preflight Host/VM inputs differ from candidate commit')


def initialize(args, out):
    require(not out.exists(), 'output must be a new directory')
    check_build_environment()
    require(args.cpu in os.sched_getaffinity(0), 'CPU unavailable')
    out.mkdir(parents=True)
    write(out / 'status.json', {'status': 'PREPARING'})
    sources = {key: freeze_source(ref, out / 'sources' / key)
               for key, ref in (('reference', args.reference), ('candidate', args.candidate))}
    check_live_host_inputs(sources['candidate'])
    require(sources['candidate']['depend_compile_id'] == capture(['python3', ROOT / 'scripts/build_tools/txplane-compile-id.py', 'id']),
            'live preflight dependency identity differs from frozen candidate')
    rust = capture(['rustc', '-vV'])
    host = next(line[6:] for line in rust.splitlines() if line.startswith('host: '))
    llvm_major = next(line.split(': ')[1].split('.')[0] for line in rust.splitlines()
                      if line.startswith('LLVM version: '))
    tool = args.llvm_profdata or shutil.which('llvm-profdata-' + llvm_major)
    require(tool and Path(tool).is_file(), 'matching llvm-profdata missing')
    tool = str(Path(tool).resolve())
    tool_version = capture([tool, '--version'])
    require(f'version {llvm_major}.' in tool_version, 'LLVM major differs from rustc')
    protocol = {'schema': 'txplane.panel-pgo.v1', 'sources': sources,
                'script_sha256': sha(__file__), 'cpu': args.cpu, 'backends': list(BACKENDS) if args.memory_backend == 'both' else [args.memory_backend],
                'rounds_per_run': args.rounds, 'training_rounds': args.training_rounds,
                'train_five': list(TRAIN_FIVE), 'target_cpu': args.target_cpu,
                'rustc': rust, 'cargo': capture(['cargo', '-V']), 'target': host,
                'llvm_profdata': tool, 'llvm_profdata_version': tool_version, 'llvm_profdata_sha256': sha(tool),
                'sampling': {'calls': 8, 'warm_calls': [4, 5, 6, 7, 8],
                             'tps': '5e9 / (call8.service_end_ns - call4.service_start_ns)',
                             'aggregation': 'median of ref-1+ref-2 / pgo-1+pgo-2; ratio of medians'},
                'options': {'opt_level': 3, 'lto': True, 'codegen_units': 1, 'panic': 'unwind',
                            'observers': False, 'guest_changes': False}}
    write(out / 'protocol.json', protocol)
    preflight = args.preflight
    if preflight is None:
        preflight = out / 'preflight'
        argv = [sys.executable, '-B', str(ROOT / 'scripts/quick-perf.py'),
                '--no-vm-pgo', '--memory-backend', args.memory_backend, '--cpu', str(args.cpu), '--repetitions', '1', '--output', str(preflight)]
        with (out / 'preflight.log').open('w') as log:
            subprocess.run(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)
    for backend in protocol['backends']:
        base = preflight / backend if (preflight / backend / 'summary.json').exists() else preflight
        report = read(base / 'summary.json')
        require(report['status'] == 'PASS' and not report['source_changed_during_measurement'], 'preflight failed or source changed')
        require(report['source_commit'] == sources['candidate']['commit'], 'preflight must belong to candidate commit')
        check_live_host_inputs(sources['candidate'])
        require(report['memory_backend'] == backend and report['cpu'] == args.cpu, 'preflight backend/CPU differs')
        require([c['id'] for c in report['cases']] == [c['id'] for c in quick.cases()], 'preflight must cover exactly 26 cases')
        from performance.quick_perf_compare import case_evidence
        for case in report['cases']:
            case_evidence(base, report, case, quick)
            folder = out / backend / 'inputs' / case['id']
            folder.mkdir(parents=True)
            for name in ('sequence.json', 'request.json'):
                shutil.copy2(base / 'raw' / case['id'] / 'repeat-01' / name, folder / ('preflight-' + name))
            request = freeze_request(read(folder / 'preflight-request.json'), out / backend / 'inputs')
            write(folder / 'request.json', request)
            write(folder / 'expected.json', quick.comparable_business(case, read(folder / 'preflight-sequence.json')))
            shutil.copytree(base / 'raw' / case['id'] / 'diagnostic', folder / 'diagnostic')
        shutil.copy2(base / 'summary.json', out / backend / 'preflight-summary.json')
        write(out / backend / 'inputs.sha256.json', inventory(out / backend / 'inputs'))
    write(out / 'status.json', {'status': 'PREPARED'})
    return protocol


def verify_sources(out, protocol):
    for record in protocol['sources'].values():
        require(source_inventory(Path(record['path'])) == record['files'], 'frozen build source changed')
        require(sha(Path(record['path']).with_suffix('.tar')) == record['archive_sha256'], 'source archive changed')
    require(capture(['rustc', '-vV']) == protocol['rustc'], 'compiler changed')


def build_binary(out, protocol, backend, variant, profile=None):
    role = 'reference' if variant == 'reference' else 'candidate'
    frozen = protocol['sources'][role]
    # Use one absolute source path for every arm, avoiding layout changes caused
    # by Cargo package paths / symbol identities in separately located trees.
    source = out / 'build-source'
    active_manifest = out / 'active-source.json'
    previous = read(active_manifest) if active_manifest.exists() else {}
    require(not source.exists() or source_inventory(source) == previous, 'active build source changed')
    for name in previous.keys() - frozen['files'].keys():
        (source / name).unlink()
    for name in frozen['files']:
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(Path(frozen['path']) / name, target)
    require(source_inventory(source) == frozen['files'], 'active source differs from branch snapshot')
    write(active_manifest, frozen['files'])
    folder = out / backend / 'builds' / variant
    require(not folder.exists(), 'build already exists; preserve its evidence')
    folder.mkdir(parents=True)
    flags = ['--remap-path-prefix', str(source) + '=/txplane-pgo-source']
    if protocol['target_cpu']:
        flags += ['-C', 'target-cpu=' + protocol['target_cpu']]
    if variant == 'instrumented':
        flags += ['-C', 'profile-generate=' + str(out / backend / 'unused-profiles')]
    elif profile is not None:
        require(profile.is_file(), 'profile missing')
        flags += ['-C', 'profile-use=' + str(profile), '-C', 'llvm-args=-pgo-warn-missing-function']
    environment = os.environ | {'CARGO_ENCODED_RUSTFLAGS': '\x1f'.join(flags),
                                'CARGO_PROFILE_RELEASE_LTO': 'true', 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1'}
    command = ['cargo', 'build', '--offline', '--locked', '--release', '--target', protocol['target'],
               '--target-dir', str(out / 'cargo-cache'), '-p', 'txplane-chain', '--no-default-features',
               '--features', backend + '-only', '--bin', 'txplane-contract-runner', '--message-format=json-render-diagnostics']
    environment = configured_environment(source, command, environment)
    from build_tools.native_build_policy import effective_flags_environment
    record = {'configuration': configured_options(source, {}), 'variant': variant, 'source_ref': protocol['sources'][role]['ref'],
              'source_commit': protocol['sources'][role]['commit'], 'command': command, 'cwd': str(source),
              'rustflags': flags, 'effective_rustflags_environment': effective_flags_environment(environment), 'profile_sha256': sha(profile) if profile else None}
    if protocol['target_cpu']:
        record['cpu_cfg'] = capture(['rustc', '--print', 'cfg', '--target', protocol['target'],
                                     '-C', 'target-cpu='+protocol['target_cpu']])
    write(folder / 'command.json', record)
    print(f'Build {backend} {variant} ({record["source_ref"]})', flush=True)
    started = time.monotonic()
    with (folder / 'cargo-messages.jsonl').open('w') as messages, (folder / 'build.log').open('w') as log:
        proc = subprocess.run(command, cwd=source, env=environment, stdout=messages, stderr=log)
    require(proc.returncode == 0, 'build failed; see ' + str(folder / 'build.log'))
    features, executable = {}, None
    for line in (folder / 'cargo-messages.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item.get('reason') != 'compiler-artifact':
            continue
        name = item['target']['name']
        if name in ('txplane_chain', 'riscv32_vm', 'txplane_abi'):
            features[name] = item['features']
        if name == 'txplane-contract-runner' and item.get('executable'):
            executable = item['executable']
    check_features(features, memory_backend=backend)
    require(executable, 'missing Cargo executable evidence')
    binary = folder / 'driver'
    shutil.copy2(executable, binary)
    record.update(driver_sha256=sha(binary), resolved_features=features,
                  build_seconds=time.monotonic() - started, bytes=binary.stat().st_size,
                  capabilities={m: probe_capabilities(binary, m, instrumented=False, memory_backend=backend)
                                for m in ('t6', 'workload')})
    # Capability probes of the sampling build must never enter either profile.
    write(folder / 'build.json', record)
    require(source_inventory(source) == frozen['files'], 'source changed during build')
    verify_sources(out, protocol)
    return binary


def execute(out, protocol, backend, case, binary, folder, *, raw_profile=None):
    folder.mkdir(parents=True)
    request = read(out / backend / 'inputs' / case['id'] / 'request.json')
    check_artifacts(request)
    write(folder / 'request.json', request)
    mode = 't6' if case['batch'] == 't6' else 'workload'
    command = ['taskset', '--cpu-list', str(protocol['cpu']), str(binary), '--' + mode + '-sequence',
               str(folder / 'request.json'), str(folder / 'sequence.json')]
    environment = execution_environment()
    if raw_profile:
        environment['LLVM_PROFILE_FILE'] = str(raw_profile)
    write(folder / 'command.json', {'argv': command, 'driver_sha256': sha(binary),
                                  'LLVM_PROFILE_FILE': str(raw_profile) if raw_profile else None})
    before = snapshot(protocol['cpu'])
    with (folder / 'stdout.log').open('w') as stdout, (folder / 'stderr.log').open('w') as stderr:
        result = subprocess.run(command, cwd=ROOT, env=environment, stdout=stdout, stderr=stderr, timeout=180)
    write(folder / 'host.json', {'before': before, 'after': snapshot(protocol['cpu'])})
    require(result.returncode == 0, 'execution failed: ' + str(folder))
    check_quiet_timing_output(folder)
    value = read(folder / 'sequence.json')
    check_unobserved_sequence(value)
    from workload_protocol import validate_sequence as workload_validate
    from measurement import validate_sequence as t6_validate
    if mode == 't6':
        t6_validate(value, roles=['deploy'] + ['measure'] * 8, driver_sha256=sha(binary),
                    entry_id=request['entry_id'], request=request)
    else:
        workload_validate(value, request, sha(binary))
    require(value['configuration']['engine'] == request['execution']['configuration']['engine'], 'engine differs')
    require(quick.comparable_business(case, value) == read(out / backend / 'inputs' / case['id'] / 'expected.json'),
            'business/state/Gas/instruction mismatch: ' + str(folder))
    return {'case': case['id'], 'process_instance_id': value['process_instance_id'],
            **quick.sequence_statistics(value)}


def build_and_train(out):
    check_build_environment()
    protocol = read(out / 'protocol.json')
    require(read(out / 'status.json')['status'] == 'PREPARED', 'expected PREPARED state')
    verify_sources(out, protocol)
    write(out / 'status.json', {'status': 'BUILDING'})
    with exclusive():
        for backend in protocol['backends']:
            build_binary(out, protocol, backend, 'reference')
            binary = build_binary(out, protocol, backend, 'instrumented')
            for track in ('self', 'heldout'):
                raw = out / backend / 'training' / track / 'raw'
                raw.mkdir(parents=True)
                selected = [c for c in quick.cases() if track == 'self' or c['id'] in TRAIN_FIVE]
                for repeat in range(protocol['training_rounds']):
                    for case in selected:
                        folder = raw.parent / 'runs' / case['id'] / f'repeat-{repeat+1:02}'
                        execute(out, protocol, backend, case, binary, folder,
                                raw_profile=raw / f'{case["id"]}-{repeat+1}-%p.profraw')
                files = sorted(raw.glob('*.profraw'))
                require(len(files) == len(selected) * protocol['training_rounds'], 'incomplete training profiles')
                require(all(p.stat().st_size > 0 for p in files), 'empty raw profile')
                require(sha(protocol['llvm_profdata']) == protocol['llvm_profdata_sha256'], 'LLVM tool changed')
                profile = raw.parent / 'merged.profdata'
                argv = [protocol['llvm_profdata'], 'merge', '-o', str(profile), *map(str, files)]
                with (raw.parent / 'merge.log').open('w') as log:
                    subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, check=True)
                write(raw.parent / 'profile.json', {'track': track, 'training_cases': [c['id'] for c in selected],
                      'training_rounds': protocol['training_rounds'], 'raw_files': inventory(raw),
                      'merge_command': argv, 'merged_sha256': sha(profile), 'instrumented_sha256': sha(binary)})
                build_binary(out, protocol, backend, 'pgo-' + track, profile)
    write(out / 'status.json', {'status': 'BUILT'})


def write_csv(path, rows):
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(key for row in rows for key in row)))
        writer.writeheader()
        writer.writerows(rows)


def check_training(out, protocol, backend):
    for track in ('self', 'heldout'):
        folder = out / backend / 'training' / track
        identity = read(folder / 'profile.json')
        expected = [c['id'] for c in quick.cases() if track == 'self' or c['id'] in TRAIN_FIVE]
        require(identity['training_cases'] == expected
                and identity['training_rounds'] == protocol['training_rounds'], 'training set changed')
        require(identity['raw_files'] == inventory(folder / 'raw')
                and len(identity['raw_files']) == len(expected) * protocol['training_rounds'], 'raw profiles changed')
        require(sha(folder / 'merged.profdata') == identity['merged_sha256']
                == read(out / backend / 'builds' / ('pgo-' + track) / 'build.json')['profile_sha256'],
                'merged/build profile differs')
        require(identity['instrumented_sha256'] == sha(out / backend / 'builds/instrumented/driver'),
                'sampling binary changed')


def test(out):
    protocol = read(out / 'protocol.json')
    require(read(out / 'status.json')['status'] == 'BUILT', 'expected BUILT state')
    verify_sources(out, protocol)
    write(out / 'status.json', {'status': 'TESTING'})
    # Two independent passes per binary, three fresh processes per case/pass.
    # ABBA controls order; both reference passes run the identical binary.
    order = (('ref-1', 'reference'), ('pgo-1', 'pgo-self'), ('heldout-1', 'pgo-heldout'),
             ('heldout-2', 'pgo-heldout'), ('pgo-2', 'pgo-self'), ('ref-2', 'reference'))
    with exclusive():
        for backend in protocol['backends']:
            check_training(out, protocol, backend)
            topo = topology(protocol['cpu'])
            write(out / backend / 'environment.json', {'topology': topo, 'before': snapshot(protocol['cpu'])})
            seen = set()
            # Unscored full-panel warmup of each production binary.
            for variant in ('reference', 'pgo-self', 'pgo-heldout'):
                binary = out / backend / 'builds' / variant / 'driver'
                require(sha(binary) == read(binary.parent / 'build.json')['driver_sha256'], 'binary changed')
                for case in quick.cases():
                    execute(out, protocol, backend, case, binary, out / backend / 'warmup' / variant / case['id'])
            for run, variant in order:
                binary = out / backend / 'builds' / variant / 'driver'
                records = []
                for repeat in range(protocol['rounds_per_run']):
                    cases = quick.cases()
                    cases = cases[repeat % len(cases):] + cases[:repeat % len(cases)]
                    for case in cases:
                        check_snapshot(topo, snapshot(protocol['cpu']))
                        folder = out / backend / 'runs' / run / 'raw' / case['id'] / f'repeat-{repeat+1:02}'
                        row = execute(out, protocol, backend, case, binary, folder)
                        require(row['process_instance_id'] not in seen, 'reused process')
                        seen.add(row['process_instance_id'])
                        records.append({'run': run, 'variant': variant, 'repetition': repeat, **row})
                        check_snapshot(topo, snapshot(protocol['cpu']))
                    print(f'{backend} {run}: round {repeat+1}/{protocol["rounds_per_run"]}, 26/26 PASS', flush=True)
                write_csv(out / backend / 'runs' / run / 'sequences.csv', records)
            write(out / backend / 'environment-after.json', snapshot(protocol['cpu']))
    write(out / 'status.json', {'status': 'MEASURED'})
    report(out)


def comparison(a, b):
    require(a and b and all(v > 0 for v in a + b), 'invalid TPS samples')
    ref, pgo = statistics.median(a), statistics.median(b)
    return {'reference_tps': ref, 'pgo_tps': pgo, 'change_percent': (pgo / ref - 1) * 100}


def aggregate(rows):
    return {'reference_tps_median': statistics.median(r['reference_tps'] for r in rows),
            'pgo_tps_median': statistics.median(r['pgo_tps'] for r in rows),
            'change_percent_median': statistics.median(r['change_percent'] for r in rows),
            'improved': sum(r['change_percent'] > 0 for r in rows), 'cases': len(rows)}


def report(out):
    protocol = read(out / 'protocol.json')
    require(read(out / 'status.json')['status'] in ('MEASURED', 'PASS'), 'measurement is incomplete')
    write(out / 'status.json', {'status': 'VERIFYING'})
    text = ['# PGO measurements across 26 scenarios', '',
            f'Reference: `{protocol["sources"]["reference"]["ref"]}` / `{protocol["sources"]["reference"]["commit"]}`; '
            f'PGO: `{protocol["sources"]["candidate"]["ref"]}` / `{protocol["sources"]["candidate"]["commit"]}`.', '',
            f'Pinned to CPU {protocol["cpu"]}. Eight calls per round: call 1 is cold, calls 2–3 are warm-up. '
            f'Warm TPS = five successful calls divided by the service interval from call 4 through call 8, including gaps. '
            f'Reference combines ref-1 and ref-2. PGO combines pgo-1 and pgo-2. Each uses the median of {2*protocol["rounds_per_run"]} rounds.', '',
            'Release build: opt-level=3, LTO=true, codegen-units=1, panic=unwind, explicit Host target; '
            'workload observers excluded from the timed build. ' + (f'target-cpu={protocol["target_cpu"]}.' if protocol['target_cpu'] else 'target-cpu=native was not set.'), '',
            'Self-training uses all 26 scenarios. Holdout training uses only these five: ' + ', '.join(TRAIN_FIVE) + '. '
            'The five training scenarios were frozen before testing and exclude the six new cases. The tracks use independent profiles. Instrumented training time is excluded.', '']
    if protocol['sources']['reference']['commit'] == protocol['sources']['candidate']['commit']:
        text += ['The branches point to the same commit and use identical compiled source. Timing differences exclude source changes.', '']
    combined = {}
    for backend in protocol['backends']:
        check_training(out, protocol, backend)
        require(inventory(out / backend / 'inputs') == read(out / backend / 'inputs.sha256.json'),
                'frozen inputs/oracle/diagnostic evidence changed')
        records, seen = [], set()
        expected_count = 26 * protocol['rounds_per_run']
        for run in ('ref-1', 'pgo-1', 'heldout-1', 'heldout-2', 'pgo-2', 'ref-2'):
            csv_path = out / backend / 'runs' / run / 'sequences.csv'
            with csv_path.open() as stream:
                listed = list(csv.DictReader(stream))
            require(len(listed) == expected_count, 'missing/extra samples')
            require({(r['case'], int(r['repetition'])) for r in listed} ==
                    {(c['id'], i) for c in quick.cases() for i in range(protocol['rounds_per_run'])}, 'duplicate/missing case repetition')
            for row in listed:
                expected_variant = 'reference' if run.startswith('ref-') else 'pgo-heldout' if run.startswith('heldout-') else 'pgo-self'
                require(row['run'] == run and row['variant'] == expected_variant, 'run/binary variant label differs')
                folder = csv_path.parent / 'raw' / row['case'] / f'repeat-{int(row["repetition"])+1:02}'
                request, value, command = (read(folder / name) for name in ('request.json', 'sequence.json', 'command.json'))
                frozen = out / backend / 'inputs' / row['case']
                require(request == read(frozen / 'request.json'), 'request changed')
                check_artifacts(request)
                binary = out / backend / 'builds' / row['variant'] / 'driver'
                require(sha(binary) == read(binary.parent / 'build.json')['driver_sha256'] == command['driver_sha256'], 'binary differs')
                case = next(c for c in quick.cases() if c['id'] == row['case'])
                check_unobserved_sequence(value)
                from workload_protocol import validate_sequence as wvalidate
                from measurement import validate_sequence as tvalidate
                if case['batch'] == 't6':
                    tvalidate(value, roles=['deploy']+['measure']*8, driver_sha256=sha(binary), entry_id=request['entry_id'], request=request)
                else:
                    wvalidate(value, request, sha(binary))
                require(quick.comparable_business(case, value) == read(frozen / 'expected.json'), 'semantic mismatch')
                stats = quick.sequence_statistics(value)
                require(all(float(row[key]) == number for key, number in stats.items()), 'CSV differs from raw timing')
                require(row['process_instance_id'] == value['process_instance_id'] and row['process_instance_id'] not in seen, 'duplicate process')
                require(command['argv'][:3] == ['taskset', '--cpu-list', str(protocol['cpu'])] and command['LLVM_PROFILE_FILE'] is None, 'invalid timed command')
                seen.add(row['process_instance_id'])
                records.append({**row, **stats})
        self_rows, held_rows, drift = [], [], []
        for case in quick.cases():
            get = lambda names: [r['warm_tps'] for r in records if r['case'] == case['id'] and r['run'] in names]
            ref = get(('ref-1', 'ref-2'))
            self_rows.append({'case': case['id'], **comparison(ref, get(('pgo-1', 'pgo-2')))})
            held_rows.append({'case': case['id'], 'trained': case['id'] in TRAIN_FIVE,
                              **comparison(ref, get(('heldout-1', 'heldout-2')))})
            drift.append({'case': case['id'], **comparison(get(('ref-1',)), get(('ref-2',)))})
        only_heldout = [r for r in held_rows if not r['trained']]
        summary = {'self': aggregate(self_rows), 'five_training_all26': aggregate(held_rows),
                   'untrained21': aggregate(only_heldout), 'drift': aggregate(drift)}
        summary.update(original20=aggregate(self_rows[:20]), added6=aggregate(self_rows[20:]))
        combined[backend] = {'status': 'PASS', 'processes': len(records), 'summary': summary,
                             'self': self_rows, 'heldout': held_rows, 'drift': drift}
        write_csv(out / backend / 'comparison.csv', self_rows)
        write_csv(out / backend / 'heldout.csv', held_rows)
        write_csv(out / backend / 'drift.csv', drift)
        text += ['## ' + backend, '', '| Scenario | Reference TPS | PGO TPS | Change |', '| --- | ---: | ---: | ---: |']
        for row in sorted(self_rows, key=lambda r: r['change_percent'], reverse=True):
            text.append(f'| {row["case"]} | {row["reference_tps"]:.1f} | **{row["pgo_tps"]:.1f}** | {row["change_percent"]:+.2f}% |')
        for key, label in (('self', 'All scenarios'), ('original20', 'Original 20 (remeasured)'), ('added6', 'Six new scenarios'),
                           ('five_training_all26', 'All 26 evaluated after five-scenario training'), ('untrained21', '21 held-out scenarios')):
            item = summary[key]
            ratio = (item['pgo_tps_median'] / item['reference_tps_median'] - 1) * 100
            text += ['', f'{label}: median scenario TPS {item["reference_tps_median"]:.1f} → {item["pgo_tps_median"]:.1f}; '
                     f'ratio of medians {ratio:+.2f}%; median per-scenario change {item["change_percent_median"]:+.2f}%; '
                     f'{item["improved"]}/{item["cases"]} improved.']
        worst = min(drift, key=lambda r: r['change_percent'])
        text += ['', f'Drift for the same reference executable (ref-2/ref-1): median change {summary["drift"]["change_percent_median"]:+.2f}%; '
                 f'worst {worst["case"]} {worst["change_percent"]:+.2f}%; largest absolute drift '
                 f'{max(abs(r["change_percent"]) for r in drift):.2f}%.', '',
                 '| Scenario | TPS after five-scenario training | Change | Used for training |', '| --- | ---: | ---: | --- |']
        for row in held_rows:
            text.append(f'| {row["case"]} | {row["pgo_tps"]:.1f} | {row["change_percent"]:+.2f}% | {"yes" if row["trained"] else "no"} |')
        text += ['', 'Raw sequences: `' + str(out / backend / 'runs') + '/*/sequences.csv`; '
                 'See each run\'s `raw/` for receipts, requests, commands and host state.', '']
    text += ['## Interpretation and limits', '',
             'This single-threaded serial survey includes gaps between calls. It does not measure concurrent saturation or p95/p99 acceptance. '
             'Self-training estimates an upper bound using the evaluation panel itself. Use the 21 held-out scenarios to assess generalization. '
             'Changes near A/A drift indicate direction only. All slow samples are retained. This report does not automatically adopt a candidate.', '',
             'When branch source differs, the comparison includes source changes as well as PGO. Exact commits appear above. '
             'Each backend uses its own production loop. Compare PGO within each backend separately. '
             'Coin full transaction throughput is recorded as warm_transaction_tps in sequences.csv. This table uses service windows.', '',
             'Build commands and resolved features: `<backend>/builds/*/{command,build}.json`. '
             'Frozen source and tools: `protocol.json`, `sources/*.tar`. Training samples and merge commands: `<backend>/training/`.', '']
    write(out / 'comparison.json', combined)
    (out / 'REPORT.md').write_text('\n'.join(text))
    write(out / 'status.json', {'status': 'PASS', 'backends': protocol['backends'], 'report': str(out / 'REPORT.md')})
    print('PASS ' + str(out / 'REPORT.md'), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'build', 'test', 'report', 'run'))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--preflight', type=Path)
    parser.add_argument('--reference', default='HEAD')
    parser.add_argument('--candidate', default='HEAD')
    parser.add_argument('--memory-backend', choices=(*BACKENDS, 'both'), default='both')
    parser.add_argument('--cpu', type=int, default=16)
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--training-rounds', type=int, default=3)
    parser.add_argument('--target-cpu', help='optional, applied equally to both branches; default generic')
    parser.add_argument('--llvm-profdata')
    args = parser.parse_args()
    if args.action in ('build', 'test', 'report') and args.output is None:
        parser.error('--output is required for build/test/report')
    require(args.rounds > 0 and args.training_rounds > 0, 'round counts must be positive')
    out = args.output or performance_output(ROOT, 'panel-pgo-26')
    out = (ROOT / out).resolve() if not out.is_absolute() else out.resolve()
    if args.preflight:
        args.preflight = (ROOT / args.preflight).resolve()
    print(str(out), flush=True)
    created_here = not out.exists()
    try:
        if args.action in ('prepare', 'run'):
            initialize(args, out)
        if args.action in ('build', 'run'):
            build_and_train(out)
        if args.action in ('test', 'run'):
            test(out)
        if args.action == 'report':
            report(out)
    except Exception as error:
        if (created_here or args.action not in ('prepare', 'run')) and out.exists() and (out / 'protocol.json').exists():
            prior = read(out / 'status.json') if (out / 'status.json').exists() else None
            write(out / 'status.json', {'status': 'FAILED', 'action': args.action,
                                      'previous': prior, 'error': str(error)})
        raise


if __name__ == '__main__':
    main()
