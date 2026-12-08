"""Repository inputs read by the Cargo configuration bridge."""
from pathlib import Path


def generator_files(root):
    folder = Path(root) / "scripts/txplane_config"
    modules = {folder / name for name in ("__init__.py", "schema.py", "integration.py", "build.rs")}
    return [folder.parent / "configure.py", folder.parent / "txplane-build.py",
            *sorted(modules.union(folder.glob("*.py"), folder.glob("*.rs")))]


def cargo_source_files(root):
    return [*generator_files(root), Path(root) / "common/txplane_abi/src/protocol/stable_v1/mod.rs"]
