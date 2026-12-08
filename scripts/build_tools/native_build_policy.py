"""Fixed, target-scoped native layout policy; no Guest/Kernel configuration knob.

Apply only to an identified Cargo compilation leaf. Global caller flags are
moved according to Cargo precedence into the host target, so Cargo subprocesses
building RV32 cannot inherit the native LLVM alignment option.
"""
import hashlib
import os
from pathlib import Path
import platform
import re
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

HOST_TARGET = 'x86_64-unknown-linux-gnu'
HOST_RUSTFLAGS = 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS'
FLAGS = ('-Cllvm-args=-align-all-functions=6', '-Clink-arg=-Wl,-z,separate-code')
COMPILATIONS = {'build', 'b', 'check', 'c', 'test', 't', 'bench', 'run', 'r', 'rustc', 'clippy', 'doc', 'rustdoc'}


def native_policy():
    return dict(schema='txplane.native-build-policy.v1', target=HOST_TARGET,
                rustflags=list(FLAGS), function_alignment=64, page_alignment=4096)


def supported_host():
    return platform.system() == 'Linux' and platform.machine() == 'x86_64'


def source_identity(root):
    root = Path(root)
    path = root / 'scripts/build_tools/native_build_policy.py'
    integration = root / 'scripts/txplane_config/integration.py'
    if not path.is_file() and integration.is_file() and 'from native_build_policy import' in integration.read_text():
        path = root / 'scripts/native_build_policy.py'
    if not path.is_file():
        if integration.is_file() and 'native_build_policy' in integration.read_text():
            raise ValueError('native build policy is missing from source snapshot')
        return None  # An immutable pre-policy source keeps its original recipe.
    return dict(policy=native_policy(), source=path.relative_to(root).as_posix(),
                source_sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def _merge(left, right):
    result = dict(left)
    for key, value in right.items():
        old = result.get(key)
        if isinstance(old, dict) and isinstance(value, dict):
            result[key] = _merge(old, value)
        elif isinstance(old, list) and isinstance(value, list):
            result[key] = old + value
        else:
            result[key] = value
    return result


def _configuration(args, env, cwd):
    """Inspect Cargo's actual cwd ancestry; --manifest-path does not select it."""
    files = []
    cargo_home = Path(env.get('CARGO_HOME', str(Path.home() / '.cargo')))
    for folder in [cargo_home, *(p / '.cargo' for p in reversed((cwd, *cwd.parents)))]:
        path = folder / 'config'
        if not path.is_file():
            path = folder / 'config.toml'
        if path.is_file() and path.resolve() not in files:
            files.append(path.resolve())
    config = {}
    for path in files:
        data = tomllib.loads(path.read_text())
        if 'include' in data:
            raise ValueError('native build policy requires explicit Cargo config without include indirection')
        config = _merge(config, data)
    cli = {}
    iterator = iter(args)
    for arg in iterator:
        value = next(iterator, None) if arg == '--config' else arg.split('=', 1)[1] if arg.startswith('--config=') else None
        if arg == '--config' and value is None:
            raise ValueError('missing Cargo --config value')
        if value is None:
            continue
        if '=' in value:
            data = tomllib.loads(value)
        else:
            path = Path(value)
            data = tomllib.loads((path if path.is_absolute() else cwd / path).read_text())
        if 'include' in data:
            raise ValueError('native build policy requires explicit Cargo config without include indirection')
        cli = _merge(cli, data)
    return config, cli



def _build_value(config, cli, env, key, variable, default):
    """Cargo joins config arrays, including the command-line override layer."""
    file_build = config.get('build', {})
    cli_build = cli.get('build', {})
    values = [part[key] for part in (file_build, cli_build) if key in part]
    if variable in env:
        # Cargo's special string-or-list environment decoding is not a plain
        # scalar overwrite. Refuse ambiguous array/environment mixtures rather
        # than silently dropping a configured target or compiler option.
        if any(isinstance(value, list) for value in values):
            raise ValueError('native policy cannot safely combine ' + variable + ' with Cargo config arrays')
        merged = _merge(config, {'build': {key: env[variable]}})
    else:
        merged = config
    return _merge(merged, cli).get('build', {}).get(key, default)


def _tokens(value):
    if isinstance(value, str):
        return value.split()  # Cargo RUSTFLAGS is whitespace-separated, not shell quoting.
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    raise ValueError('Cargo rustflags must be a string or string array')


def _compose(flags):
    if any(not v or any(c.isspace() for c in v) or '\x1f' in v or '\0' in v for v in flags):
        raise ValueError('native target rustflags cannot safely represent empty/whitespace-containing encoded arguments')
    codegen = []
    index = 0
    while index < len(flags):
        arg = flags[index]
        if arg in ('-C', '--codegen'):
            index += 1
            if index >= len(flags):
                raise ValueError('missing rustc codegen argument')
            codegen.append(flags[index])
        elif arg.startswith('-C'):
            codegen.append(arg[2:])
        elif arg.startswith('--codegen='):
            codegen.append(arg.split('=', 1)[1])
        index += 1
    for arg in codegen:
        if arg.startswith('llvm-args=') and 'align-all-functions' in arg:
            if not re.fullmatch(r'llvm-args=--?align-all-functions=6', arg):
                raise ValueError('native function alignment conflicts with fixed -align-all-functions=6')
        if arg.startswith(('link-arg=', 'link-args=')) and 'noseparate-code' in arg:
            raise ValueError('native linker flags conflict with fixed -z separate-code')
    result = list(flags)
    for flag in FLAGS:
        if flag[2:] not in codegen:
            result.append(flag)
    return result


def prepare_environment(command, environment, *, root, cwd=None):
    env = dict(environment)
    args = [str(v) for v in command]
    if not supported_host() or not args or Path(args[0]).name != 'cargo':
        return env
    before, _, tail = '\0'.join(args[1:]).partition('\0--\0')
    cargo_args = before.split('\0') if before else []
    if cargo_args and cargo_args[-1] == '--':
        cargo_args.pop()
    action = next((a for a in cargo_args if a in COMPILATIONS), None)
    if action is None:
        return env
    if source_identity(root) is None:
        return env
    cwd = Path(cwd or root).resolve()
    targets = []
    iterator = iter(cargo_args)
    for arg in iterator:
        if arg == '--target':
            value = next(iterator, None)
            if value is None:
                raise ValueError('missing Cargo --target value')
            targets.append(value)
        elif arg.startswith('--target='):
            targets.append(arg.split('=', 1)[1])
    if targets and HOST_TARGET not in targets:
        return env
    config, cli = _configuration(cargo_args, env, cwd)
    if not targets:
        selected = _build_value(config, cli, env, 'target', 'CARGO_BUILD_TARGET', HOST_TARGET)
        targets = [selected] if isinstance(selected, str) else selected
    if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
        raise ValueError('unsupported Cargo target selection')
    # Custom JSON targets are deliberately not treated as the native host.
    if HOST_TARGET not in targets:
        return env
    if len(set(targets)) != 1:
        raise ValueError('native policy cannot safely convert flags for mixed Cargo targets')
    merged = _merge(config, cli)
    for key in merged.get('env', {}):
        if key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_TARGET', HOST_RUSTFLAGS):
            raise ValueError('Cargo [env] compiler overrides are ambiguous for native policy: ' + key)
    # cfg() tables and CLI target flags would remain active after clearing a
    # global override; do not accidentally reactivate previously masked flags.
    if any(name.startswith('cfg(') and table.get('rustflags') for name, table in merged.get('target', {}).items()):
        raise ValueError('native policy requires explicit host-target rustflags instead of cfg() rustflags')
    if cli.get('target', {}).get(HOST_TARGET, {}).get('rustflags') is not None:
        raise ValueError('Cargo --config target rustflags override native policy; use the host target environment')
    configured_target = config.get('target', {}).get(HOST_TARGET, {}).get('rustflags', [])
    if 'CARGO_ENCODED_RUSTFLAGS' in env:
        value = env['CARGO_ENCODED_RUSTFLAGS']
        flags = value.split('\x1f') if value else []
    elif 'RUSTFLAGS' in env:
        flags = env['RUSTFLAGS'].split()
    elif HOST_RUSTFLAGS in env:
        flags = env[HOST_RUSTFLAGS].split()
    elif configured_target:
        # Migrating arbitrary config-array flags can duplicate linker inputs
        # under Cargo's array merge rules. Keep the supported conversion exact.
        raise ValueError('move configured host rustflags into ' + HOST_RUSTFLAGS + ' before applying native policy')
    else:
        flags = _tokens(_build_value(config, cli, env, 'rustflags', 'CARGO_BUILD_RUSTFLAGS', []))
    if configured_target:
        raise ValueError('native policy cannot safely replace Cargo config host rustflags; use ' + HOST_RUSTFLAGS)
    if action == 'rustc' and tail:
        _compose(tail.split('\0'))  # Reject trailing conflicting compiler arguments too.
    env[HOST_RUSTFLAGS] = ' '.join(_compose(flags))
    # Cargo's higher-precedence global values have been preserved in the host
    # target. They must not mask it or carry native alignment into RV32 children.
    env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    env.pop('RUSTFLAGS', None)
    return env


def effective_flags_environment(environment):
    """Record actual compiler flag sources without exposing unrelated env values."""
    return {key: value for key, value in sorted(environment.items())
            if key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_RUSTFLAGS')
            or key.startswith('CARGO_TARGET_') and key.endswith('_RUSTFLAGS')}
