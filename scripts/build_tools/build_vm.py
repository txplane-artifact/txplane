#!/usr/bin/env python3
"""Ordinary Host VM build, with default-on, identity-checked LLVM PGO.

Release PGO is the default; --no-vm-pgo selects an unprofiled build. Training
uses pgo_panel.py / pgo_refine.py; this entry never silently trains, scans for
profiles, or falls back after a failed check.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from performance import pgo_panel as p
from performance_host import exclusive
from performance.quick_perf_driver import check_features
from t6_build import source_files
from txplane_build_cache.components import crate_inputs

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = 'chain/txplane-chain/Cargo.toml'
BINS = ('txplane-node', 'txplane-contract-runner', 'txplane-ledger-loadgen', 'txplane-parallel-bench')
PGO_VARIANTS = ('pgo-self', 'pgo-heldout', 'generic-balanced', 'generic-hot',
                'native-balanced', 'native-five', 'native-hot')


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument('--memory-backend', choices=p.BACKENDS, default='software-mmu')
    mode = result.add_mutually_exclusive_group()
    mode.add_argument('--release', action='store_true', dest='release', help='release build (default)')
    mode.add_argument('--debug', action='store_false', dest='release', help='debug build; requires --no-vm-pgo')
    result.set_defaults(release=True, vm_pgo=True)
    result.add_argument('--offline', action='store_true', help='use only cached Cargo dependencies')
    result.add_argument('--bin', action='append', choices=BINS, dest='bins')
    result.add_argument('--output', type=Path, help='new artifact directory; relative paths use repository root')
    pgo = result.add_mutually_exclusive_group()
    pgo.add_argument('--vm-pgo', action='store_true', dest='vm_pgo', help='enable PGO (default)')
    pgo.add_argument('--no-vm-pgo', action='store_false', dest='vm_pgo', help='explicitly disable PGO')
    result.add_argument('--pgo-build', type=Path,
                        help='validated PGO build (default: target/vm-pgo/panel/<backend>/builds/pgo-self)')
    result.add_argument('--dry-run', action='store_true', help='validate inputs and print the build plan only')
    return result


def cpu_cfg(target, cpu):
    return p.capture(['rustc', '--print', 'cfg', '--target', target, '-C', 'target-cpu='+cpu])


def current_inputs(root=ROOT):
    return p.configured_inputs(root, crate_inputs(root, MANIFEST, source_files(root, lazy=True)))


def validate_profile(build, backend, root=ROOT):
    build = build.resolve()
    p.require(build.name in PGO_VARIANTS and build.parent.name == 'builds',
              'select an actual PGO build; reference/instrumented builds are not usable profiles')
    p.require(build.parent.parent.name == backend, 'PGO memory backend differs')
    experiment = build.parents[2]
    protocol = p.read(experiment/'protocol.json')
    p.require(backend in protocol['backends'], 'backend absent from training protocol')
    record = p.read(build/'build.json')
    p.require(record['variant'] == build.name, 'PGO build label differs')
    p.require(not record.get('instrumented', False), 'instrumented binary cannot be a PGO-use build')
    p.require(p.sha(build/'driver') == record['driver_sha256'], 'PGO training build binary changed')
    check_features(record['resolved_features'], memory_backend=backend)
    p.require(p.capture(['rustc', '-vV']) == protocol['rustc'], 'rustc differs; retrain PGO')
    p.require(p.capture(['cargo', '-V']) == protocol['cargo'], 'Cargo differs; retrain PGO')
    p.require('host: '+protocol['target'] in protocol['rustc'].splitlines(), 'training target is not Host')
    source = Path(record['cwd']).resolve()
    declared = protocol['sources']['candidate']['files']
    p.require(p.source_inventory(source) == declared, 'frozen training source changed')
    # Load the running checkout's configuration adapter before inspecting a
    # second checkout. Its default root is bound at Python import time.
    search_path = sys.path.copy()
    try:
        live = current_inputs(root)
        expected = p.configured_inputs(source, crate_inputs(source, MANIFEST, declared))
        training_config = p.configured_options(source, {})
    finally:
        # configured_build adds the inspected snapshot's scripts to sys.path.
        sys.path[:] = search_path
    p.require(live == expected,
              'current Host/VM source differs from training; retrain on this master (docs alone are allowed)')
    p.require(record.get('configuration', {}) == training_config,
              'training configuration differs; retrain PGO')
    flags = record['rustflags']
    profiles = [x.removeprefix('profile-use=') for x in flags if x.startswith('profile-use=')]
    cpus = [x.removeprefix('target-cpu=') for x in flags if x.startswith('target-cpu=')]
    p.require(len(profiles) == 1 and len(cpus) <= 1, 'missing or ambiguous PGO flags')
    profile = Path(profiles[0])
    p.require(profile.is_absolute() and profile.is_file(), 'profile missing; do not move training directories')
    digest = p.sha(profile)
    p.require(digest == record['profile_sha256'], 'profile checksum differs')
    allowed = ['--remap-path-prefix', str(source)+'=/txplane-pgo-source']
    if cpus:
        allowed += ['-C', 'target-cpu='+cpus[0]]
        p.require(record.get('cpu_cfg') == cpu_cfg(protocol['target'], cpus[0]),
                  'target CPU identity missing or different; retrain with the migrated scripts')
    allowed += ['-C', 'profile-use='+str(profile), '-C', 'llvm-args=-pgo-warn-missing-function']
    p.require(flags == allowed, 'unrecognized training compiler flags')
    return {'enabled': True, 'build': str(build), 'variant': build.name,
            'experiment': str(experiment), 'source': str(source), 'target': protocol['target'],
            'profile': str(profile), 'profile_sha256': digest, 'rustflags': flags,
            'inputs': expected, 'cpu_cfg': record.get('cpu_cfg'),
            'build_record_sha256': p.sha(build/'build.json'),
            'protocol_sha256': p.sha(experiment/'protocol.json')}


def select_profile(build, backend, root=ROOT):
    """Resolve one declared/default source, then validate the actual training identity."""
    build = root/(build or Path('target/vm-pgo/panel')/backend/'builds/pgo-self')
    p.require((build/'build.json').is_file(),
              'PGO is enabled by default but the training build is missing: '+str(build)+
              '; train with scripts/performance/pgo_panel.py, select --pgo-build DIR, or explicitly use --no-vm-pgo')
    return validate_profile(build, backend, root)


def build_plan(args, root=ROOT):
    p.check_build_environment()
    p.require(args.vm_pgo or args.pgo_build is None, '--pgo-build conflicts with --no-vm-pgo')
    p.require(not args.vm_pgo or args.release,
              'PGO requires release mode; use --no-vm-pgo --debug for a debug build')
    bins = list(dict.fromkeys(args.bins or ['txplane-node', 'txplane-contract-runner']))
    profile = {'enabled': False}
    if args.vm_pgo:
        profile = select_profile(args.pgo_build, args.memory_backend, root)
    mode = 'release' if args.release else 'debug'
    output = (root/args.output).resolve() if args.output else root/'target/vm-builds'/(
        time.strftime('%Y%m%dT%H%M%S')+'-'+str(time.time_ns())+'-'+args.memory_backend)
    source = Path(profile['source']) if args.vm_pgo else root
    flags = profile.get('rustflags', [])
    inputs = current_inputs(root)
    rustc = p.capture(['rustc', '-vV'])
    cargo = p.capture(['cargo', '-V'])
    # Isolate PGO/off and each backend. Frozen artifacts are never taken from a
    # mutable Cargo target; only the successful result is copied to output/bin.
    key = hashlib.sha256(json.dumps([args.memory_backend, mode, flags,
        profile.get('profile_sha256'), inputs, rustc, cargo], sort_keys=True).encode()).hexdigest()[:20]
    target_dir = root/'target/vm-build-cache'/key
    command = ['cargo', 'build', '--locked', '--manifest-path', str(source/'Cargo.toml'),
               '--target-dir', str(target_dir), '-p', 'txplane-chain', '--no-default-features',
               '--features', args.memory_backend+'-only', '--message-format=json-render-diagnostics']
    if args.offline: command.append('--offline')
    if args.release: command.append('--release')
    if args.vm_pgo: command += ['--target', profile['target']]
    for name in bins: command += ['--bin', name]
    overrides = {}
    if args.vm_pgo:
        overrides = {'CARGO_ENCODED_RUSTFLAGS': '\x1f'.join(flags),
                     'CARGO_PROFILE_RELEASE_LTO': 'true', 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1'}
    return {'schema': 'txplane.vm-build.v1', 'memory_backend': args.memory_backend,
            'mode': mode, 'bins': bins, 'output': str(output), 'cwd': str(source),
            'command': command, 'environment_overrides': overrides, 'vm_pgo': profile,
            'source_inputs': inputs, 'rustc': rustc, 'cargo': cargo,
            'head': p.capture(['git', 'rev-parse', 'HEAD'], cwd=root)}


def run_build(args):
    # Same lock as training/refinement: no concurrent mutation of their build-source.
    with exclusive():
        plan = build_plan(args)
        if args.dry_run:
            print(json.dumps(plan, ensure_ascii=False, indent=2)); return plan
        output = Path(plan['output'])
        output.mkdir(parents=True, exist_ok=False)
        p.write(output/'plan.json', plan)
        p.write(output/'status.json', {'status': 'BUILDING'})
        print('Build '+args.memory_backend+' '+plan['mode']+'; PGO='+('on' if args.vm_pgo else 'off'), flush=True)
        print('Build log: '+str(output/'build.log'), flush=True)
        try:
            environment = p.configured_environment(Path(plan['cwd']), plan['command'],
                                                   os.environ | plan['environment_overrides'])
            from build_tools.native_build_policy import effective_flags_environment
            plan['effective_rustflags_environment'] = effective_flags_environment(environment)
            p.write(output/'plan.json', plan)
            with (output/'cargo.jsonl').open('w') as messages, (output/'build.log').open('w') as log:
                process = subprocess.run(plan['command'], cwd=plan['cwd'],
                                         env=environment, stdout=messages, stderr=log)
            p.require(process.returncode == 0, 'Cargo failed; see '+str(output/'build.log'))
            features, binaries = {}, {}
            for line in (output/'cargo.jsonl').read_text().splitlines():
                item = json.loads(line)
                if item.get('reason') != 'compiler-artifact': continue
                name = item['target']['name']
                if name in ('txplane_chain', 'riscv32_vm', 'txplane_abi'): features[name] = item['features']
                if name in plan['bins'] and item.get('executable'): binaries[name] = item['executable']
            check_features(features, memory_backend=args.memory_backend)
            p.require(set(binaries) == set(plan['bins']), 'Cargo executable evidence missing')
            p.require(current_inputs() == plan['source_inputs'], 'source changed during build')
            if args.vm_pgo:
                p.require(validate_profile(Path(plan['vm_pgo']['build']), args.memory_backend) == plan['vm_pgo'],
                          'training identity changed during build')
            log = (output/'build.log').read_text()
            p.require(not args.vm_pgo or 'hash mismatch' not in log.lower(), 'profile hash mismatch; retrain PGO')
            (output/'bin').mkdir()
            hashes = {}
            for name, path in binaries.items():
                destination = output/'bin'/name
                shutil.copy2(path, destination)
                hashes[name] = {'path': str(destination), 'sha256': p.sha(destination)}
            manifest = plan | {'status': 'PASS', 'binaries': hashes, 'resolved_features': features,
                               'missing_profile_warnings': log.count('no profile data available')}
            p.write(output/'manifest.json', manifest)
            p.write(output/'status.json', {'status': 'PASS'})
            print('PASS VM build; PGO='+('on' if args.vm_pgo else 'off'))
            print(output/'manifest.json')
            return manifest
        except BaseException as error:
            p.write(output/'status.json', {'status': 'FAILED', 'error': str(error)})
            raise


if __name__ == '__main__':
    try:
        run_build(parser().parse_args())
    except (ValueError, OSError, KeyError) as error:
        print('build-vm: '+str(error), file=sys.stderr)
        sys.exit(2)
