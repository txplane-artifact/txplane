"""quick-perf adapter: dependency identities, not manual branch/version tags."""
import importlib.util
import os
from pathlib import Path
import subprocess

from build_storage import artifact_cache, cache_key, source_layout, tool_identity
from t6_scan import sha
from txplane_build_cache.components import Components, preflight, validate_environment

TIMING_SOURCES = ('scripts/performance/quick_perf_driver.py', 'scripts/build_tools/native_link_layout.py',
                  'scripts/build_tools/native_build_policy.py')

CONTRACTS = ('txplane_t7_call_router', 'txplane_t7_entryprobe', 'txplane_trust_group', 'txplane_foundation_acceptance',
             'txplane_fib_entry', 'txplane_fib_entry1', 'txplane_t8_function_kcall', 'txplane_t8_governance',
             'txplane_perf_sensitive', 'txplane_perf_market', 'txplane_t7_entryprobe_v2',
             'txplane_t8_security_kernel_upgrade', 'txplane_perf_business', 'txplane_perf_counter', 'txplane_perf_steady')


def build_sources(root):
    from t6_build import source_files
    from txplane_build_cache.components import crate_inputs
    inventory = source_files(root, lazy=True)
    files = {}
    for manifest in ('chain/txplane-chain/Cargo.toml', 'kernel/Cargo.toml',
                     'sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml'):
        files.update(crate_inputs(root, manifest, inventory))
    from txplane_build_cache.components import compile_inputs
    files.update(compile_inputs(root))
    prefixes = tuple('contract-examples/' + n + '/' for n in CONTRACTS)
    for name in inventory:
        if name.endswith('.md') or Path(name).name.startswith('test_'):
            continue
        if (name.startswith(prefixes) or name.startswith(('experiments/support/runner/', 'experiments/workloads/',
                'experiments/profiles/', 'kernel/scripts/', 'scripts/txplane_build_cache/',
                'sdk-and-tools/crates/abi-deps/0x1/'))
                or name in {'kernel/Makefile', 'scripts/performance/quick_perf_build.py', *TIMING_SOURCES,
                            'scripts/build-toolchains.json', 'scripts/build_tools/check-build-toolchains.py',
                            'scripts/build_tools/build-file-digests.py', 'scripts/build_tools/build_vm.py',
                            'chain/txplane-chain/scripts/build-policy-fixtures.sh'}):
            if '/tests/' not in name:
                files[name] = inventory[name]
    return dict(sorted(files.items()))


def bundle_identity(root, source, report, backend):
    # Sealed bundles contain plans/validation evidence too. Their identity can
    # change independently of the component binaries they reference.
    from txplane_config.integration import component_inputs
    return cache_key('quick-perf-bundle-v2', source, tool_identity(report),
                     {'memory_backend': backend, 'checkout': str(root.resolve()), 'profile': 'quick',
                      'configuration': component_inputs(root, 'chain', {'features': [backend + '-only']})},
                     source_layout(root, source))


def prepare_timing(context, *, no_build, rebuild, backend):
    from performance.quick_perf_driver import prepare_driver, host_build
    key, inputs = context.identity('chain-timing', ['chain/txplane-chain/Cargo.toml'], host_build(backend), extra=TIMING_SOURCES)
    folder = context.store / 'chain-timing' / key
    validated_record = None
    def validate(path):
        nonlocal validated_record
        import json
        from t6_scan import require
        require(not any(p.is_symlink() for p in path.rglob('*')), 'CACHE_INVALID: timing symlink')
        expected = json.loads((path / 'sealed-files.json').read_text())
        actual = {p.relative_to(path).as_posix(): sha(p.read_bytes()) for p in path.rglob('*')
                  if p.is_file() and p.name != 'sealed-files.json'}
        require(expected == actual, 'CACHE_INVALID: timing inventory')
        require(json.loads((path / 'inputs.json').read_text()) == inputs, 'CACHE_INVALID: timing inputs')
        validated_record = prepare_driver(path, key, no_build=True, memory_backend=backend)
    if rebuild:
        import time
        folder = context.store.parent.parent / 'build/chain-timing' / (key + '-' + str(time.time_ns()))
        record = prepare_driver(folder, key, no_build=False, memory_backend=backend)
        record['component_cache'] = {'build_key': key, 'hit': False, 'policy': 'source'}
        return record
    with artifact_cache(folder, validate, recover_corrupt=False) as (stage, hit):
        if not hit:
            from t6_scan import encoded, require
            require(not no_build, 'production timing driver missing; rerun without --no-build')
            record = prepare_driver(stage, key, no_build=False, memory_backend=backend)
            require(context.identity('chain-timing', ['chain/txplane-chain/Cargo.toml'], host_build(backend), extra=TIMING_SOURCES) == (key, inputs),
                    'timing inputs changed during build')
            (stage / 'inputs.json').write_bytes(encoded(inputs))
            (stage / 'sealed-files.json').write_bytes(encoded({p.relative_to(stage).as_posix(): sha(p.read_bytes())
                for p in stage.rglob('*') if p.is_file()}))
        else:
            # artifact_cache already ran the complete validator under this key lock.
            record = validated_record
        relative = Path(record['path']).relative_to(stage)
    record['path'] = str(folder / relative)
    record['component_cache'] = {'build_key': key, 'hit': hit}
    return record


def prepare_pgo_timing(backend, *, build=None, rebuild=False):
    """Admit the current-source PGO artifact through the ordinary survey entry.

    Training already produced a frozen, profile-use runner. Reuse those exact
    bytes unless --rebuild is requested; never use the instrumented trainer.
    This does not reuse its measured results, requests, or business oracle.
    """
    from build_tools import build_vm as vm
    from performance.quick_perf_driver import host_build, probe_capabilities
    from build_tools.native_build_policy import native_policy
    from build_tools.native_link_layout import build_evidence
    from performance_host import exclusive
    from t6_scan import read

    rebuilt = None
    if rebuild:
        arguments = ['--release', '--vm-pgo', '--memory-backend', backend,
                     '--bin', 'txplane-contract-runner']
        if build is not None:
            arguments += ['--pgo-build', str(build)]
        rebuilt = vm.run_build(vm.parser().parse_args(arguments))
    with exclusive():
        profile = vm.select_profile(build, backend)
        record = read(Path(profile['build'])/'build.json')
        binary = Path(profile['build'])/'driver'
        if rebuilt is not None:
            vm.p.require(rebuilt['vm_pgo'] == profile, 'PGO identity changed during rebuild')
            binary = Path(rebuilt['binaries']['txplane-contract-runner']['path'])
            record = {**record, 'driver_sha256': rebuilt['binaries']['txplane-contract-runner']['sha256'],
                      'resolved_features': rebuilt['resolved_features'], 'command': rebuilt['command'],
                      'effective_rustflags_environment': rebuilt['effective_rustflags_environment']}
        vm.p.require(vm.p.sha(binary) == record['driver_sha256'], 'PGO timing binary changed')
        capabilities = {mode: probe_capabilities(binary, mode, instrumented=False, memory_backend=backend)
                        for mode in ('t6', 'workload')}
        vm.p.require(capabilities == read(Path(profile['build'])/'build.json')['capabilities'],
                     'PGO timing capabilities differ from the admitted build')
        return {'schema': 'txplane.quick-perf.pgo-driver.v1', 'path': str(binary),
                'source_commit': record['source_commit'], 'host_build': host_build(backend),
                'memory_backend': backend, 'driver_sha256': record['driver_sha256'],
                'resolved_features': record['resolved_features'], 'capabilities': capabilities,
                'command': record['command'], 'vm_pgo': profile,
                'effective_rustflags_environment': record['effective_rustflags_environment'],
                'native_build_policy': native_policy(),
                'native_link_layout': build_evidence(binary, native_policy()),
                'component_cache': {'hit': rebuilt is None, 'policy': 'validated-pgo-build',
                                    'profile_sha256': profile['profile_sha256']}}


def validate_pgo_timing(record):
    """Recheck profile/source admission after the measured run, outside timing."""
    profile = record.get('vm_pgo', {})
    if profile.get('enabled'):
        from build_tools import build_vm as vm
        vm.p.require(vm.validate_profile(Path(profile['build']), record['memory_backend']) == profile,
                     'PGO identity changed during survey')
        vm.p.require(vm.p.sha(Path(record['path'])) == record['driver_sha256'],
                     'PGO timing binary changed during survey')
