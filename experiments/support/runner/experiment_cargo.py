"""Locked Cargo inputs for experiment setup, including Guest build-std."""
import json
import os
from pathlib import Path
import subprocess


W_SMOKE = 'experiments/e01-functional/adapter'
W_SMOKE_GUEST = 'experiments/workloads/w-smoke-v1'
E08 = (W_SMOKE, W_SMOKE_GUEST, 'experiments/e08-consistency/crossover/adapter',
       'experiments/workloads/w-backend-crossover-v1')
CORE = ('.', 'kernel', 'sdk-and-tools', 'sdk-and-tools/tools/source/gen_contract_meta',
        'sdk-and-tools/tools/source/rust_bpa_pack')
DRIVER = 'experiments/support/transaction-driver'
CONTROL = ('experiments/support/control-path', DRIVER)
TRANSACTIONS = (DRIVER, 'experiments/workloads/w-transaction-v2', 'experiments/workloads/w-transaction-writer')
WORKSPACES = {
    'E01': (W_SMOKE, W_SMOKE_GUEST),
    'E02': ('experiments/e02-authorization/driver', 'experiments/e02-authorization/workload',
            'experiments/workloads/w-ingress-writer'),
    'E03': (), 'E04': CONTROL + TRANSACTIONS, 'E05': TRANSACTIONS + ('experiments/workloads/w-callback-settlement',),
    'E06': TRANSACTIONS,
    'E07-G1': (), 'E07-G2': (), 'E07-G3': CONTROL, 'E07-G4': CONTROL,
    'E07-G5': (), 'E07-G6': (), 'E07-G7': (DRIVER,),
    'E08': E08 + CONTROL, 'E09': ('experiments/e09-application/adapter', 'experiments/e09-application/contracts',
        'experiments/workloads/w-app-counter-v1', 'experiments/workloads/w-app-coin-v1',
        'experiments/workloads/w-app-transfer-v1'),
    'E10': (),
}
PLACEMENT = ('t7_entryprobe_v2', 't7_reentry_pair', 't9_serial_callback', 'coin_acceptance', 't8_function_kcall')
EXAMPLES = {
    'E04': PLACEMENT + ('trust_group',),
    'E05': PLACEMENT + ('fib_entry', 't8_governance'),
    'E06': ('frame_reuse_p2', 'perf_business', 'perf_sensitive', 't7_call_router', 't7_entryprobe'),
    'E07-G1': ('private_reset',), 'E07-G2': ('ipc_object', 't9_serial_callback'),
    'E07-G3': PLACEMENT, 'E07-G4': PLACEMENT,
    'E07-G5': ('frame_reuse', 'frame_reuse_p2', 'frame_reuse_p3', 'frame_reuse_p4', 'frame_reuse_p5_controls', 'perf_sensitive'),
    'E07-G6': ('perf_sensitive',), 'E07-G7': ('execution_lifecycle', 'execution_organization', 'perf_sensitive', 'private_reset'),
    'E08': PLACEMENT + ('ipc_object', 'private_reset', 'perf_sensitive'),
    'E09': ('perf_sensitive', 'perf_business', 'fib_entry1', 't7_object_effect_probe'),
    'E10': ('perf_sensitive', 'fib_entry1', 't7_object_effect_probe'),
}


def read_toml(path):
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    return tomllib.loads(path.read_text())


def stable_manifests(root):
    inventory = json.loads((root/'scripts/stable-build-workspaces.json').read_text())
    paths = [(root/row['manifest']).resolve() for row in inventory['workspaces']]
    if any(not p.is_relative_to(root.resolve()) or p.name != 'Cargo.toml' for p in paths):
        raise ValueError('Invalid workspace path in stable-build-workspaces.json')
    return paths


def discover(directory, patterns):
    """Include standalone workspaces even if someone deleted their lock."""
    for pattern in patterns:
        for path in directory.glob(pattern):
            if (path.with_name('Cargo.lock').is_file() or 'workspace' in read_toml(path)):
                yield path.resolve()


def manifests(root):
    """Installer and full offline audit inventory. Skip archived source trees."""
    paths = set(stable_manifests(root))
    patterns = ('contract-examples/*/Cargo.toml', 'contract-examples/*/*/Cargo.toml',
                'contract-examples/*/modules/*/Cargo.toml', 'experiments/workloads/*/Cargo.toml',
                'experiments/support/*/Cargo.toml', 'experiments/e*/*/Cargo.toml',
                'experiments/e*/crossover/*/Cargo.toml',
                'sdk-and-tools/crates/system-bpa/coin-service/Cargo.toml')
    paths.update(discover(root, patterns))
    for path in paths:
        if not path.is_relative_to(root.resolve()):
            raise ValueError(f'Workspace resolves outside the repository: {path}')
        if not path.is_file() or not path.with_name('Cargo.lock').is_file():
            raise ValueError(f'Missing required workspace manifest or lockfile: {path}')
    return sorted(paths)


def target_manifests(root, target, strict):
    projects = {'foundation_acceptance', *EXAMPLES.get(target, ())}
    paths = {(root/workspace/'Cargo.toml').resolve() for workspace in (*CORE, *WORKSPACES[target],
             'sdk-and-tools/crates/system-bpa/coin-service')}
    if target == 'E09':
        from performance.quick_perf_build import CONTRACTS
        projects.update(name.removeprefix('txplane_') for name in CONTRACTS)
    for name in projects:
        directory = root/'contract-examples'/('txplane_' + name)
        paths.add(directory/'Cargo.toml')
        paths.update(discover(directory, ('*/Cargo.toml', 'modules/*/Cargo.toml')))
    if strict:
        paths.update(stable_manifests(root))
    if any(not path.resolve().is_relative_to(root.resolve()) for path in paths):
        raise ValueError(f'{target}: Cargo workspace outside checkout')
    return paths


class MissingTargetSources(ValueError):
    """Cargo declared a target whose source file is absent."""


def require_target_sources(metadata, manifest):
    # Cargo metadata accepts an explicit [[test]] even when its .rs file is missing.
    members = set(metadata['workspace_members'])
    missing = sorted({target['src_path'] for package in metadata['packages'] if package['id'] in members
                      for target in package['targets'] if not Path(target['src_path']).is_file()})
    if missing:
        raise MissingTargetSources(f"{manifest}: missing Cargo target source: {', '.join(missing)}")


def locked_metadata(manifest, *, fetch=False, cargo=('cargo',), env=None, all_features=True):
    manifest = Path(manifest).resolve()
    lock = manifest.with_name('Cargo.lock')
    for source in (manifest, lock):
        if not source.is_file():
            raise ValueError(f'missing {source}')
    original = lock.read_bytes()
    env = dict(os.environ if env is None else env, RUSTUP_AUTO_INSTALL='0')
    args = ['metadata', '--offline', '--locked', '--format-version', '1', '--manifest-path', str(manifest)]
    if all_features:
        args.append('--all-features')
    def run(arguments):
        return subprocess.run([*cargo, *arguments], cwd=manifest.parent, env=env, text=True,
                              stdout=subprocess.PIPE if arguments[0] == 'metadata' else subprocess.DEVNULL, stderr=subprocess.PIPE)
    result = run(args)
    cache_miss = ('--offline was specified' in result.stderr or
                  'offline mode' in result.stderr and any(s in result.stderr for s in
                  ('no matching package', 'failed to select a version')))
    fetched = False
    if result.returncode and fetch and cache_miss and env.get('CARGO_NET_OFFLINE','').lower() != 'true':
        result = run(['fetch', '--locked', '--manifest-path', str(manifest)])
        if result.returncode == 0:
            fetched = True
            result = run(args)
    if result.returncode:
        raise ValueError(f'{manifest}: locked offline resolution failed: {result.stderr.strip()}')
    if lock.read_bytes() != original:
        raise ValueError(f'Cargo.lock changed during dependency check: {lock}')
    metadata = json.loads(result.stdout)
    workspace = Path(metadata['workspace_root']).resolve()
    if workspace != manifest.parent.resolve():
        raise ValueError(f'{manifest}: Cargo selected a different workspace lock: {workspace}')
    require_target_sources(metadata, manifest)
    return 'fetched and verified offline' if fetched else 'verified offline'


def standard_libraries(root):
    baseline = json.loads((root/'scripts/build-toolchains.json').read_text())
    return (read_toml(root/baseline['kernel']['config'])['toolchain']['channel'], baseline['metadata']['toolchain'])


def check_standard_library(channel, *, fetch=False):
    rustup = ['rustup', 'run', channel]
    sysroot = subprocess.run([*rustup, 'rustc', '--print', 'sysroot'], text=True, capture_output=True)
    if sysroot.returncode:
        raise ValueError(sysroot.stderr.strip() or f'missing Rust toolchain {channel}')
    path = Path(sysroot.stdout.strip())/'lib/rustlib/src/rust/library/Cargo.toml'
    return locked_metadata(path, cargo=[*rustup, 'cargo'], fetch=fetch, all_features=False,
                           env=dict(os.environ, RUSTC_BOOTSTRAP='1'))
