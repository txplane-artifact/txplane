#!/usr/bin/env python3
"""Prepare pinned TxPlane tools, offline dependencies and environment reports.

Usage: bash scripts/install-env.sh [--dry-run | --check | --system-only]
Example: bash scripts/install-env.sh --with-perf --smoke
Installer tests: python3 -B scripts/tests/test_install_env.py (no apt, downloads or product runs).
The installer prepares native Software/Host VM, Kernel/SDK, quick-performance and active
experiment workspaces. External engines, frozen result packages, data mounts and PMU access remain separate prerequisites. E10 host control can be provisioned by an administrator.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))
from experiment_cargo import manifests, standard_libraries
from environment.toolchain_assets import asset_ref

PACKAGES = ['build-essential', 'git', 'curl', 'ca-certificates', 'python3',
            'python3-venv', 'python3-pip', 'binutils', 'binutils-riscv64-unknown-elf',
            'util-linux', 'ripgrep', 'procps', 'file', 'tar', 'gzip', 'xz-utils',
            'unzip', 'perl', 'fonts-noto-cjk']
STORAGE_PACKAGES = ['squashfs-tools', 'e2fsprogs', 'rsync', 'zstd', 'jq']
COMMANDS = ['git', 'curl', 'cc', 'c++', 'make', 'ar', 'ld', 'readelf', 'nm',
            'taskset', 'flock', 'rg', 'ps', 'file', 'tar', 'gzip', 'xz', 'unzip',
            'riscv64-unknown-elf-as', 'riscv64-unknown-elf-ld']
MUSL_INSTALLER = 'sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh'
ASSET_CATALOG = 'sdk-and-tools/prebuilt-tools/toolchain-notices.json'
VENV_PATHS = ['target/quick-perf-venv', 'experiments/.venv']
PYTHON_CONSTRAINTS = 'scripts/toolchain-python-constraints.txt'
EXPERIMENT_REQUIREMENTS = 'experiments/requirements.txt'
RUSTUP_INIT = 'https://static.rust-lang.org/rustup/archive/1.28.2/x86_64-unknown-linux-gnu/rustup-init'
RUSTUP_INIT_SHA256 = '20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c'
ENV_FILE = 'target/txplane-env.sh'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def load_toml(path):
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    return tomllib.loads(path.read_text())


def toolchains(root):
    """Merge component targets/components by pinned channel; reject floating toolchains."""
    baseline = json.loads((root / 'scripts/build-toolchains.json').read_text())
    configs = {root / baseline[role]['config'] for role in ('host', 'kernel', 'sdk')}
    configs.update((root / 'contract-examples').glob('*/rust-toolchain.toml'))
    configs.add(root / 'sdk-and-tools/reference-build/rust-toolchain.toml')
    result = {}
    for config in sorted(configs):
        t = load_toml(config)['toolchain']; channel = t['channel']
        require(channel not in ('stable', 'beta', 'nightly'), f'Floating toolchain is not allowed: {config}')
        item = result.setdefault(channel, {'components': set(), 'targets': set()})
        item['components'].update(t.get('components', []))
        item['targets'].update(t.get('targets', []))
    host = load_toml(root / baseline['host']['config'])['toolchain']['channel']
    result[host]['targets'].add('riscv32im-unknown-none-elf')
    # E09/E10 PGO requires profdata from the host compiler's LLVM major.
    result[host]['components'].add('llvm-tools-preview')
    # R13 has its own pinned formatting channel, independent of the VM compiler.
    from r13_production import RUSTFMT_TOOLCHAIN
    result.setdefault(RUSTFMT_TOOLCHAIN, {'components': set(), 'targets': set()})['components'].add('rustfmt')
    return result


def perf_packages(os_release, kernel, available):
    if os_release.get('ID') == 'debian':
        return ['linux-perf']
    if os_release.get('ID') == 'ubuntu':
        matching = 'linux-tools-' + kernel
        require(available(matching), f'Package source lacks {matching}; ask an administrator to install matching-kernel perf, or omit --with-perf.')
        return ['linux-tools-common', matching]
    raise RuntimeError('--with-perf automatically supports upstream Ubuntu/Debian distributions only.')


def report_result(status, mode, checks, error=None):
    return {'schema': 1, 'status': status, 'mode': mode,
            'scope': 'native TxPlane S/H, Kernel/SDK, T1-T10, quick-perf and active experiment dependencies',
            'functional_tests': 'NOT_RUN', 'checks': checks, 'error': error}


class Installer:
    def __init__(self, args, root=ROOT):
        self.args, self.root = args, root.resolve()
        self.env = os.environ.copy()
        self.prefix = (args.install_prefix or Path.home() / 'opt').expanduser().absolute()
        if args.install_prefix is None and self.prefix.is_symlink() and not self.prefix.is_dir():
            self.prefix = Path.home() / '.local/share/txplane/toolchains'
        if args.install_prefix is not None:
            # Keep the project channel and downloaded crates out of the user's default homes.
            self.env.setdefault('RUSTUP_HOME', str(self.prefix / 'rustup'))
            self.env.setdefault('CARGO_HOME', str(self.prefix / 'cargo'))
        self.musl = Path(self.env.get('RISCV_TOOLCHAIN', self.prefix / 'riscv32g-musl-new')).expanduser().absolute()
        self.env['RISCV_TOOLCHAIN'] = str(self.musl)
        self.env['TXPLANE_MUSL_NO_SUDO'] = '1'
        cargo_bin = Path(self.env.get('CARGO_HOME', Path.home() / '.cargo')) / 'bin'
        candidates = [str(cargo_bin), str(Path.home()/'.cargo/bin'), *self.env.get('PATH', os.defpath).split(os.pathsep)]
        self.env['PATH'] = os.pathsep.join(dict.fromkeys(candidates))
        self.env['PYTHONDONTWRITEBYTECODE'] = '1'
        self.checks = {}
        self.folder = None
        self.log = None

    def run(self, argv, cwd=None, extra=None, capture=False):
        argv = list(map(str, argv))
        print('+ ' + shlex.join(argv), flush=True)
        env = self.env | (extra or {})
        if self.log:
            self.log.write('\n+ ' + shlex.join(argv) + '\n'); self.log.flush()
        result = subprocess.run(argv, cwd=cwd or self.root, env=env, text=True,
                                stdout=subprocess.PIPE if capture else self.log,
                                stderr=subprocess.PIPE if capture else subprocess.STDOUT)
        if capture and self.log:
            self.log.write(result.stdout + result.stderr); self.log.flush()
        require(result.returncode == 0, f'Command failed ({result.returncode}): {shlex.join(argv)}' +
                (f'\n{result.stderr.strip()}' if capture else f'; see {self.folder}/install.log'))
        return result.stdout.strip() if capture else ''

    def validate(self):
        require(platform.system() == 'Linux' and platform.machine() == 'x86_64', 'This installer supports Linux x86-64 only.')
        require(sys.version_info >= (3, 10), 'Python 3.10+ is required; install a supported Python first.')
        if self.args.system_only:
            return
        require(os.geteuid() != 0, 'Run as a regular user for Rust/venvs; administrators use --system-only.')
        for name in ('rust-toolchain.toml', 'scripts/build-toolchains.json', ASSET_CATALOG,
                     PYTHON_CONSTRAINTS, MUSL_INSTALLER, 'scripts/environment/toolchain_assets.py', 'scripts/environment/install_musl_toolchain.py'):
            require((self.root / name).is_file(), f'Incomplete source tree: missing {name}')
        # These overrides can select different tools for preflight and the installed build. Fail early rather than
        # rewriting them. Avoid importing this module before tomli is installed on a fresh Python 3.10 system.
        source = (self.root / 'scripts/build_tools/check-build-toolchains.py').read_text()
        import ast
        overrides = []
        for node in ast.parse(source).body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'OVERRIDES' for t in node.targets):
                overrides = ast.literal_eval(node.value)
        extra = ('CARGO_TARGET_DIR', 'SDK_ROOT', 'PROFILE', 'FEATURES', 'ABI_SUITE',
                 'GEN_CONTRACT_META_RUSTC', 'GEN_CONTRACT_META_CARGO', 'MAKEFLAGS',
                 'RISCV32_AS', 'RISCV32_LD', 'CC', 'CXX', 'AR', 'LD', 'CARGOFLAGS',
                 'CARGO_FLAGS', 'OBJCOPY', 'STRIP', 'TXPLANE_BUILD_TOOL_ID', 'SOURCE_DATE_EPOCH')
        for key in (*overrides, *extra):
            require(not self.env.get(key), f'Unset {key}, then rerun the installer.')
        for key in self.env:
            require(not (key.startswith(('CARGO_PROFILE_', 'CARGO_TARGET_')) or
                         (key.startswith('CARGO_BUILD_') and key != 'CARGO_BUILD_JOBS')),
                    f'Unset {key}; this override changes the pinned quick-performance build.')

    def privilege(self):
        if os.geteuid() == 0:
            return []
        require(shutil.which('sudo'), 'sudo is unavailable; ask an administrator to run bash scripts/install-env.sh --system-only.')
        # sudo reads the password from the terminal. Keep it out of logs and leave sudoers intact.
        result = subprocess.run(['sudo', '-v'])
        require(result.returncode == 0,
                'The current user has no sudo permission. Ask an administrator to run --system-only, then rerun as a regular user.')
        return ['sudo']

    def system(self):
        require(shutil.which('apt-get') and shutil.which('dpkg-query'), 'Automatic system installation requires Ubuntu/Debian (apt-get).')
        packages = PACKAGES + (STORAGE_PACKAGES if self.args.with_storage_tools else [])
        if self.args.with_e10_host_control:
            packages += ['irqbalance', 'sudo']
        # When installing perf explicitly, check the kernel package too. A failed install cannot establish profiling
        # readiness.
        prefix = None
        if self.args.with_perf:
            prefix = self.privilege()
            self.run([*prefix, 'apt-get', 'update'])
            os_release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
            os_release = {k: v.strip('"') for k, v in os_release.items()}
            def available(package):
                r = subprocess.run(['apt-cache', 'show', package], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return r.returncode == 0
            packages += perf_packages(os_release, platform.release(), available)
        missing = []
        for package in packages:
            r = subprocess.run(['dpkg-query', '-W', '-f=${Status}', package], text=True, capture_output=True)
            if r.returncode or r.stdout != 'install ok installed':
                missing.append(package)
        if missing:
            if prefix is None:
                prefix = self.privilege()
            if not self.args.with_perf:
                self.run([*prefix, 'apt-get', 'update'])
            self.run([*prefix, 'apt-get', 'install', '-y', *packages])
        if self.args.with_e10_host_control:
            user = os.environ.get('SUDO_USER') if os.geteuid() == 0 else pwd.getpwuid(os.getuid()).pw_name
            require(user and user != 'root', 'Run the E10 administrator step via sudo from the experiment account.')
            self.run([*(prefix if prefix is not None else self.privilege()), '/usr/bin/python3', '-IB',
                      self.root / 'scripts/environment/install_e10_host.py', user])
            self.checks['e10_guardian_user'] = user
            self.check_host_control(user if os.geteuid() == 0 else None)
        self.checks['system_packages'] = packages

    def check_host_control(self, user=None):
        from e10_host_access import command
        caller = ['/usr/sbin/runuser', '-u', user, '--'] if user else []
        report = json.loads(self.run([*caller, *command('preflight')], capture=True))
        self.checks['e10_host_control'] = dict(status='PASS', core_points=report['host']['points'])

    def python(self):
        for relative in VENV_PATHS:
            path = self.root / relative
            if not (path / 'bin/python').exists():
                require(not path.exists() or not any(path.iterdir()), f'Refusing to overwrite a damaged/nonempty virtual environment: {path}; inspect and move it first.')
                self.run([sys.executable, '-m', 'venv', path])
            self.run([path / 'bin/python', '-m', 'pip', 'install',
                      '-c', self.root / PYTHON_CONSTRAINTS,
                      '-r', self.root / 'scripts/performance/quick-perf-requirements.txt',
                      '-r', self.root / EXPERIMENT_REQUIREMENTS])
            self.run([path / 'bin/python', '-m', 'pip', 'check'])

    def python_modules(self):
        # Borrow only the venv's TOML parser. External tests and installations use that venv's interpreter.
        python = self.root / VENV_PATHS[0] / 'bin/python'
        require(python.is_file(), 'Missing quick-performance virtual environment; run normal installation first.')
        paths = json.loads(self.run([python, '-c', 'import site,json; print(json.dumps(site.getsitepackages()))'], capture=True))
        sys.path.extend(paths)
        self.env['PATH'] = str(python.parent) + os.pathsep + self.env['PATH']
        for relative in VENV_PATHS:
            p = self.root / relative / 'bin/python'
            self.run([p, '-c', 'import numpy,six,importlib,sys; from matplotlib.backends.backend_agg import FigureCanvasAgg; '
                      'importlib.import_module("tomllib" if sys.version_info >= (3,11) else "tomli")'])
            self.run([p, '-m', 'pip', 'check'])
            self.run([p, '-c', """
from importlib.metadata import version
from pathlib import Path
import sys
from packaging.requirements import Requirement
for filename in sys.argv[1:]:
    for line in Path(filename).read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        requirement = Requirement(line)
        if not requirement.marker or requirement.marker.evaluate():
            actual = version(requirement.name)
            if actual not in requirement.specifier:
                sys.exit(f'{requirement}: installed {actual}')
""", self.root / PYTHON_CONSTRAINTS, self.root / EXPERIMENT_REQUIREMENTS])

    def rust(self):
        if not shutil.which('rustup', path=self.env['PATH']):
            path = self.folder / 'rustup-init'
            self.run(['curl', '--proto', '=https', '--proto-redir', '=https', '--tlsv1.2', '-fsSL', RUSTUP_INIT, '-o', path])
            require(hashlib.sha256(path.read_bytes()).hexdigest() == RUSTUP_INIT_SHA256,
                    'rustup-init SHA-256 mismatch')
            path.chmod(0o700)
            self.run([path, '-y', '--no-modify-path', '--profile', 'minimal', '--default-toolchain', 'none'])
        for channel, item in toolchains(self.root).items():
            argv = ['rustup', 'toolchain', 'install', channel, '--profile', 'minimal', '--no-self-update']
            for component in sorted(item['components']):
                argv += ['--component', component]
            for target in sorted(item['targets']):
                argv += ['--target', target]
            self.run(argv)
        baseline = json.loads((self.root / 'scripts/build-toolchains.json').read_text())
        existing = self.prefix / 'stage1'
        if existing.exists() and not self.args.replace_stage1:
            require((existing / 'bin/rustc').is_file() and (existing / 'bin/cargo').is_file()
                    and any((existing / 'lib').glob('librustc_driver-*.so')),
                    f'{existing} is incomplete. Inspect it and use --replace-stage1 only when replacement is intended.')
        argv = ['bash', self.root / 'sdk-and-tools/tools/scripts/install_stage1_toolchain.sh',
                '--channel', baseline['metadata']['toolchain'], '--install-parent', self.prefix,
                '--manifest', self.root / 'scripts/build-toolchains.json']
        if self.args.replace_stage1:
            argv.append('--force')
        self.run(argv)

    def environment(self, write=False):
        baseline = json.loads((self.root / 'scripts/build-toolchains.json').read_text())
        channel = load_toml(self.root / baseline['kernel']['config'])['toolchain']['channel']
        sysroot = Path(self.run(['rustup', 'run', channel, 'rustc', '--print', 'sysroot'], capture=True))
        version = self.run(['rustup', 'run', channel, 'rustc', '-vV'], capture=True)
        host = next(line.split(': ', 1)[1] for line in version.splitlines() if line.startswith('host: '))
        llvm = sysroot / 'lib/rustlib' / host / 'bin'
        cargo = Path(self.env.get('CARGO_HOME', Path.home() / '.cargo')) / 'bin'
        # An existing rustup may supply proxies outside the selected Cargo registry.
        proxies = [Path(binary).parent for name in ('rustup', 'cargo', 'rustc')
                   if (binary := shutil.which(name, path=self.env['PATH']))]
        paths = list(dict.fromkeys([self.root / VENV_PATHS[0] / 'bin', cargo, *proxies, llvm, self.musl / 'bin']))
        self.env['PATH'] = os.pathsep.join(map(str, paths)) + os.pathsep + self.env['PATH']
        if write:
            content = '# Generated TxPlane build/test environment; rerun the installer after moving the checkout.\n'
            content += 'export PATH=' + shlex.quote(os.pathsep.join(map(str, paths))) + ':"$PATH"\n'
            for key in ('RISCV_TOOLCHAIN', 'CARGO_HOME', 'RUSTUP_HOME', 'TXPLANE_CLOC_BIN'):
                if key in self.env:
                    content += 'export ' + key + '=' + shlex.quote(self.env[key]) + '\n'
            content += 'export TXPLANE_EXPERIMENT_PYTHON=' + shlex.quote(str(self.root / VENV_PATHS[1] / 'bin/python')) + '\n'
            with tempfile.NamedTemporaryFile('w', dir=(self.root / ENV_FILE).parent, delete=False) as stream:
                stream.write(content)
            os.replace(stream.name, self.root / ENV_FILE)

    def fetch(self):
        env = {'CARGO_NET_OFFLINE': 'false'}
        seen = set()
        fetched, source_errors = [], []
        for path in manifests(self.root):
            actual = Path(self.run(['cargo', 'locate-project', '--workspace', '--message-format', 'plain',
                                    '--manifest-path', path], cwd=path.parent, capture=True)).resolve()
            require(actual.is_relative_to(self.root), f'Workspace points outside source tree: {actual}')
            if actual in seen:
                continue
            seen.add(actual)
            lock = actual.with_name('Cargo.lock')
            before = lock.read_bytes()
            try:
                self.run(['cargo', 'fetch', '--locked', '--manifest-path', actual],
                         cwd=actual.parent, extra=env, capture=True)
            except RuntimeError as error:
                # Installing software cannot repair a stale example lockfile. Prepare other dependencies and report
                # failure at the end.
                if 'lock file' not in str(error) or '--locked' not in str(error):
                    raise
                source_errors.append({'manifest': str(actual.relative_to(self.root)), 'error': str(error)})
                print(f'SOURCE_BLOCKED: {actual.relative_to(self.root)}; preserve the lock and continue other dependencies.', flush=True)
            else:
                fetched.append(str(actual.relative_to(self.root)))
            require(lock.read_bytes() == before, f'Dependency fetch changed the lock: {lock}')
        self.checks['workspace_source_errors'] = source_errors
        self.standard_dependencies(fetch=True)
        self.checks['prefetched_workspaces'] = sorted(fetched)

    def standard_dependencies(self, fetch=False):
        # The product Cargo.lock omits -Z build-std dependencies. Handle each Guest compiler separately.
        for channel in standard_libraries(self.root):
            sysroot = Path(self.run(['rustup', 'run', channel, 'rustc', '--print', 'sysroot'], capture=True))
            manifest = sysroot / 'lib/rustlib/src/rust/library/Cargo.toml'
            require(manifest.is_file(), f'{channel} is missing complete rust-src')
            lock = manifest.with_name('Cargo.lock'); before = lock.read_bytes()
            action = ['fetch'] if fetch else ['metadata', '--offline', '--format-version', '1']
            self.run(['rustup', 'run', channel, 'cargo', *action, '--locked', '--manifest-path', manifest],
                     cwd=manifest.parent, extra={'CARGO_NET_OFFLINE': 'false' if fetch else 'true',
                                                'RUSTC_BOOTSTRAP': '1'}, capture=not fetch)
            require(lock.read_bytes() == before, f'Standard-library lock changed: {lock}')
        self.checks['guest_standard_library_dependencies'] = 'fetched' if fetch else 'offline PASS'

    def host_tools(self):
        for name in ('gen_contract_meta', 'rust_bpa_pack'):
            directory = self.root / 'sdk-and-tools/tools/source' / name
            self.run(['python3', '-B', self.root / 'scripts/txplane-build.py', 'run', 'cargo',
                      'build', '--offline', '--locked', '--release'], cwd=directory)
        self.checks['host_tools'] = 'built from repository source; no global CLI replacement'

    def verify_components(self):
        for channel, required in toolchains(self.root).items():
            components = self.run(['rustup', 'component', 'list', '--toolchain', channel, '--installed'], capture=True).splitlines()
            components = {line.split()[0] for line in components if line.strip()}
            targets = set(self.run(['rustup', 'target', 'list', '--toolchain', channel, '--installed'], capture=True).split())
            for name in required['components']:
                canonical = name.removesuffix('-preview')
                require(any(c == canonical or c.startswith(canonical + '-') for c in components),
                        f'{channel} is missing component {name}; run normal installation.')
            require(required['targets'] <= targets,
                    f'{channel} is missing targets: {sorted(required["targets"] - targets)}; run normal installation.')
        self.checks['rust_components_and_targets'] = 'PASS'

    def verify(self):
        self.run(['sh', self.root / MUSL_INSTALLER, 'check'])
        required = COMMANDS + ['rustup', 'cargo', 'rustc', 'llvm-nm', 'llvm-objdump', 'llvm-strip', 'llvm-size']
        if self.args.with_storage_tools:
            required += ['mksquashfs', 'unsquashfs', 'mkfs.ext4', 'rsync', 'zstd', 'jq']
        missing = [c for c in required if not shutil.which(c, path=self.env['PATH'])]
        require(not missing, 'Missing tools: ' + ', '.join(missing))
        self.verify_components()
        if self.args.check and self.args.with_e10_host_control:
            self.check_host_control()
        if self.args.with_perf:
            self.run(['perf', '--version'])
            self.checks['perf'] = 'binary available; PMU access requires separate permission, no sysctl changes'
        python = self.root / VENV_PATHS[0] / 'bin/python'
        self.run([python, '-B', self.root / 'scripts/build_tools/check-build-toolchains.py', '--output', self.folder / 'toolchains.json'],
                 extra={'TXPLANE_STRICT_SOURCE': '1'})
        self.run([python, '-B', self.root / 'common/txplane_abi/tests/stable_release.py'])
        self.checks['stable_abi'] = 'PASS'
        self.run([python, '-B', self.root / 'scripts/acceptance/check-stable-lockfiles.py', '--output', self.folder / 'stable-lockfiles.json'])
        require(not self.checks.get('workspace_source_errors'),
                'System/tools are prepared, but some workspace Cargo.lock files do not match source. '
                'See workspace_source_errors in summary.json; correct the source/lock mismatch and retry. The installer does not rewrite locks.')
        for path in manifests(self.root):
            self.run(['cargo', 'metadata', '--offline', '--locked', '--format-version', '1', '--manifest-path', path],
                     cwd=path.parent, extra={'CARGO_NET_OFFLINE': 'true'}, capture=True)
        self.standard_dependencies()
        self.checks['offline_dependencies'] = 'PASS'
        from r13_production import resolve_cloc
        cloc = self.env.get('TXPLANE_CLOC_BIN')
        if self.args.check and not cloc:
            cache = Path(self.env.get('XDG_CACHE_HOME') or Path.home()/'.cache')/'txplane/r13/cloc-2.04'
            cloc = str(cache) if cache.is_file() else shutil.which('cloc', path=self.env['PATH'])
            require(cloc, 'Missing pinned cloc 2.04; run the installer or set TXPLANE_CLOC_BIN.')
        self.env['TXPLANE_CLOC_BIN'] = str(resolve_cloc(cloc))
        self.checks['production_sloc_cloc'] = self.env['TXPLANE_CLOC_BIN']
        self.run([python, '-B', self.root / 'scripts/quick-perf.py', '--list'])

    def execute(self):
        self.validate()
        mode = 'check' if self.args.check else 'system-only' if self.args.system_only else 'install'
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        if self.args.system_only:
            # Leave creation of the repository target/ to the regular user. A root-owned directory would prevent
            # venv creation.
            self.folder = Path(tempfile.mkdtemp(prefix='txplane-env-system-'))
        else:
            self.folder = self.root / 'target/environment-setup' / (stamp + '-' + str(os.getpid()))
            self.folder.mkdir(parents=True, exist_ok=False)
        self.env['MPLCONFIGDIR'] = str(self.folder / 'matplotlib-cache')
        self.env['PIP_DISABLE_PIP_VERSION_CHECK'] = '1'
        print(f'Logs and check results: {self.folder}', flush=True)
        with (self.folder / 'install.log').open('w') as log:
            self.log = log
            try:
                if not self.args.check and not self.args.skip_system:
                    self.system()
                if self.args.system_only:
                    result = report_result('SYSTEM_READY', mode, self.checks)
                else:
                    if not self.args.check:
                        self.run(['sh', self.root / MUSL_INSTALLER, 'ensure'])
                        self.python()
                    self.python_modules()
                    if not self.args.check:
                        self.rust()
                    self.environment(write=False)
                    if not self.args.check:
                        self.fetch()
                    self.verify()
                    if not self.args.check:
                        self.host_tools()
                        self.environment(write=True)
                    result = report_result('ENV_READY', mode, self.checks)
                    if self.args.smoke:
                        self.run([self.root / VENV_PATHS[0] / 'bin/python', '-B', self.root / 'scripts/quick-perf.py',
                                  '--memory-backend', 'both', '--case', 'fib-10', '--repetitions', '1',
                                  '--output', self.folder / 'fib-smoke'])
                        result['functional_tests'] = 'Fib-10 S/H smoke only; full T1-T10 not run'
            except (RuntimeError, OSError, ValueError, KeyError, ImportError, KeyboardInterrupt) as error:
                result = report_result('FAIL', mode, self.checks, str(error))
                print(str(error), file=sys.stderr)
            (self.folder / 'summary.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
        print(f"{result['status']}:{self.folder / 'summary.json'}")
        if result['status'] == 'ENV_READY':
            if (self.root / ENV_FILE).is_file():
                print('The experiment runner loads this environment. For direct tool commands: source ' + shlex.quote(str(self.root / ENV_FILE)))
            print('Environment checks passed; full product functional acceptance has not been executed.')
        return 1 if result['status'] == 'FAIL' else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--dry-run', action='store_true', help='show the installation plan without creating files or using the network')
    mode.add_argument('--check', action='store_true', help='check environment/offline dependencies and write a report; do not install or compile')
    mode.add_argument('--system-only', action='store_true', help='administrator mode: prepare system packages only')
    parser.add_argument('--install-prefix', type=Path, help='user stage1/musl prefix; an explicit prefix isolates Cargo/rustup by default')
    parser.add_argument('--skip-system', action='store_true', help='system packages are prepared; do not invoke apt/sudo')
    parser.add_argument('--with-e10-host-control', action='store_true',
                        help='install irqbalance and the E10 guardian for this user; with --check, verify existing access')
    parser.add_argument('--with-perf', action='store_true', help='install/check matching-kernel perf; do not change PMU permissions')
    parser.add_argument('--with-storage-tools', action='store_true', help='install archive/image utilities; do not create or mount data storage')
    parser.add_argument('--replace-stage1', action='store_true', help='explicitly allow replacing stage1 in this prefix with the pinned version')
    parser.add_argument('--smoke', action='store_true', help='after environment readiness, run one uninstrumented Software/Host Fib-10 smoke')
    args = parser.parse_args(argv)
    if args.with_e10_host_control and args.skip_system and not args.check:
        parser.error('--with-e10-host-control requires the administrator installation step or --check')
    if args.system_only and (args.skip_system or args.smoke or args.replace_stage1 or args.install_prefix):
        parser.error('--system-only cannot be combined with --skip-system/--smoke/--replace-stage1/--install-prefix')
    if args.check and (args.smoke or args.replace_stage1):
        parser.error('--check cannot execute --smoke or --replace-stage1')
    if args.dry_run:
        preview = Installer(args)
        print('Source: ', ROOT)
        print('System packages: ', ' '.join(PACKAGES + (STORAGE_PACKAGES if args.with_storage_tools else [])))
        print('Mode: ', 'skip system installation' if args.skip_system else 'use sudo for system packages as needed')
        if args.with_e10_host_control:
            print('E10 host: install irqbalance and a versioned guardian with per-user sudo access.')
        print('User installation: stage1 ->', preview.prefix / 'stage1', '; musl ->', preview.musl)
        if not args.system_only:
            try:
                source_ref = asset_ref(json.loads((ROOT / 'sdk-and-tools/prebuilt-tools/asset-batch.json').read_text()))
            except (OSError, ValueError) as error:
                parser.exit(1, f'Cannot read the toolchain asset source: {error}\n')
            print(f'Toolchain source: {source_ref}. Bundled, staged and cached files must match {ASSET_CATALOG}.')
        print('User environment: two Python venvs; Rust channels/components/targets come from rust-toolchain.toml.')
        print('Dependencies: registered test/contract/experiment locks; online cargo fetch --locked; prepare Guest standard-library dependencies.')
        print('Finalize: build two in-tree Host tools; check tool digests/offline locks/plot dependencies; write target/txplane-env.sh.')
        print('Optional: perf=' + str(args.with_perf) + '; replace existing stage1=' + str(args.replace_stage1)
              + '; Fib-10 Software/Host smoke=' + str(args.smoke))
        return 0
    try:
        return Installer(args).execute()
    except (RuntimeError, OSError) as error:
        print(f'Installation prerequisite check failed: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
