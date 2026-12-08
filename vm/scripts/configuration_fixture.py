"""Seed the real configuration boundary in small disposable gate repositories."""
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[2]


def seed(root):
    for name in ('txplane.toml', 'scripts/configure.py', 'scripts/txplane-build.py',
                 'experiments/support/runner/workspace_paths.py', 'scripts/build-toolchains.json', 'scripts/build_tools/native_build_policy.py', 'common/txplane_abi/build.rs', 'common/txplane_abi/src/protocol/stable_v1/mod.rs'):
        destination = root / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, destination)
    shutil.copytree(ROOT / 'scripts/txplane_config', root / 'scripts/txplane_config',
                    ignore=shutil.ignore_patterns('__pycache__'))
