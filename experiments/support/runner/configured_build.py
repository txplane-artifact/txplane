"""Prepare current-source builds; immutable historical revisions keep their own entry."""
from functools import lru_cache
import importlib.util
from pathlib import Path
import os
import sys


@lru_cache(maxsize=1)
def _cargo_source_selector():
    # The worker can already have imported a historical checkout's txplane_config.
    # Load only the maintained file-list recipe. Each call still scans its own tree.
    definition = Path(__file__).resolve().parents[3] / 'scripts/txplane_config/compiler_sources.py'
    spec = importlib.util.spec_from_file_location('txplane_compiler_sources', definition)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.cargo_source_files


def cargo_source_files(root):
    return _cargo_source_selector()(root)


def check_linker_selection():
    # The normal toolchain preflight verifies the kit against the release hashes.
    # Reject unusable or cwd-dependent paths before creating any build products.
    value = os.environ.get('RISCV_TOOLCHAIN')
    if not value:
        return
    linker = Path(value) / 'bin/riscv32-linux-musl-gcc'
    if not linker.is_absolute() or not linker.is_file() or not os.access(linker, os.X_OK):
        raise ValueError(f'RISCV_TOOLCHAIN must select an installed absolute RV32 musl prefix: {value}')


def compiler_options(recorded):
    from compile_policy import effective_options
    return effective_options(recorded)


def environment(root, command, env, *, cwd=None):
    root = Path(root).resolve()
    if not command or Path(str(command[0])).name not in ('cargo', 'make'):
        return env
    linker_bin = Path(env.get('RISCV_TOOLCHAIN', '/opt/riscv32g-musl-new')) / 'bin'
    if (linker_bin / 'riscv32-linux-musl-gcc').is_file():
        path = env.get('PATH', os.defpath).split(os.pathsep)
        env = dict(env, PATH=os.pathsep.join([str(linker_bin), *(p for p in path if p != str(linker_bin))]))
    if not (root / 'scripts/configure.py').is_file():
        # Historical revision comparisons can deliberately build pre-ENG-003
        # sources. A current configuration without its generator is corrupt.
        if (root / 'txplane.toml').exists():
            raise ValueError('configuration generator missing from source snapshot')
        return env
    sys.path.insert(0, str(root / 'scripts'))
    from txplane_config.integration import build_environment
    return build_environment(command, env, root=root, prepare=True, script_recipe=True, cwd=cwd or root)


def compilation_files(files, *, root=None):
    # Raw node configuration belongs in run provenance, not compiler identity.
    # Build options below bind every build-relevant semantic projection.
    excluded = {'txplane.toml', 'txplane.local.toml'}
    root = Path(root) if root is not None else Path(__file__).resolve().parents[3]
    for variable in ('TXPLANE_CONFIG', 'TXPLANE_LOCAL_CONFIG'):
        if os.environ.get(variable):
            path = Path(os.environ[variable]).resolve()
            if path.is_relative_to(root):
                excluded.add(path.relative_to(root).as_posix())
    return {name:value for name,value in files.items() if name not in excluded}


def options(root, base):
    root = Path(root).resolve()
    if not (root / 'scripts/configure.py').is_file():
        if (root / 'txplane.toml').exists():
            raise ValueError('configuration generator missing from source snapshot')
        return compiler_options(base)
    sys.path.insert(0, str(root / 'scripts'))
    from txplane_config import generator_identity
    from txplane_config.integration import project
    resolved = project(root)
    policy_path = root / 'scripts/build_tools/native_build_policy.py'
    native = {}
    integration_path = root / 'scripts/txplane_config/integration.py'
    if policy_path.is_file() or (integration_path.is_file() and 'native_build_policy' in integration_path.read_text()):
        from build_tools.native_build_policy import source_identity
        native['native_build_policy'] = source_identity(root)
    return compiler_options(dict(base, configuration=dict(generator=generator_identity(root), **native,
        projections={name: resolved['projections'][name] for name in ('abi', 'sdk', 'vm', 'kernel')})))


def recipe_matches(recorded, base):
    return isinstance(recorded, dict) and {k: v for k, v in recorded.items() if k != 'configuration'} == base


def configured_profile(choices, field="experiments.default_profile"):
    """Resolve a missing CLI profile; explicit recipes retain their own choices."""
    root = Path(__file__).resolve().parents[3]
    sys.path.insert(0, str(root / "scripts"))
    from txplane_config.integration import project
    value = project(root)["values"]
    for key in field.split("."):
        value = value[key]
    from experiment_profile import protocol_profile, public_profile
    for name in (public_profile(value), protocol_profile(value)):
        if name in choices:
            return name
    raise ValueError(f"{field}={value!r} is not supported by this entry; choose --profile from {tuple(choices)}")
