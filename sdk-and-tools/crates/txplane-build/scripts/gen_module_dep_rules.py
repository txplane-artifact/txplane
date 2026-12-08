#!/usr/bin/env python3

from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Generate GNU make dependency rules from explicit self metadata."
        )
    )
    parser.add_argument(
        "--workspace-root",
        required=True,
        help="Workspace directory containing module subdirectories.",
    )
    parser.add_argument(
        "--modules",
        nargs="+",
        required=True,
        help="Module names to include in the generated rules.",
    )
    return parser.parse_args()


def parse_dependency_table(manifest_path: Path) -> dict[str, str]:
    """Read real TOML; only classify edges needed for Make build ordering.

    Address validity, module stems and publication rules remain owned by
    txplane_build::dependencies. Shared fixtures cover the accepted self-edge
    representations so this bootstrap helper cannot silently omit an edge.
    """
    try:
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"read dependency metadata in {manifest_path}: {exc}") from exc
    metadata = manifest.get("package", {}).get("metadata", {})
    if "address_map" in metadata:
        raise ValueError(
            f"legacy package.metadata.address_map is not supported in {manifest_path}; "
            "use package.metadata.txplane.dependencies instead"
        )
    dependencies = metadata.get("txplane", {}).get("dependencies", {})
    if not isinstance(dependencies, dict):
        raise ValueError(f"dependency metadata must be a table in {manifest_path}")
    return {key: dependency_address(key, value, manifest_path)
            for key, value in dependencies.items()}


def dependency_address(key: str, value: object, manifest_path: Path) -> str:
    if isinstance(value, dict):
        if value.get("self") is True:
            return "self"
        for alias in ("address", "package", "addr"):
            if alias in value:
                value = value[alias]
                break
        else:
            raise ValueError(f"dependency '{key}' needs address | package | addr, "
                             f"or self = true in {manifest_path}")
    if isinstance(value, str):
        return value
    if type(value) is int:
        return f"0x{value:x}"
    raise ValueError(f"dependency '{key}' address must be a string or integer in {manifest_path}")


def resolve_module_path(modules: list[str], dep_key: str) -> str | None:
    """Map a Cargo.toml dependency key to an entry in ``modules``.

    Supports nested module directories (e.g. ``MODULES=modules/foo`` while the
    metadata key remains ``foo``).
    """
    if dep_key in modules:
        return dep_key
    for m in modules:
        if Path(m).name == dep_key:
            return m
    return None


def load_self_dependencies(workspace_root: Path, modules: list[str]) -> dict[str, list[str]]:
    graph: dict[str, list[str]] = {}

    for module in modules:
        manifest_path = workspace_root / module / "Cargo.toml"
        if not manifest_path.is_file():
            raise ValueError(f"missing manifest for module '{module}': {manifest_path}")

        deps: list[str] = []
        for dep_name, dep_value in parse_dependency_table(manifest_path).items():
            if dep_value != "self":
                continue
            resolved = resolve_module_path(modules, dep_name)
            if resolved is None:
                raise ValueError(
                    f"module '{module}' declares internal dependency '{dep_name}', "
                    f"but it is not listed in MODULES"
                )
            deps.append(resolved)

        graph[module] = list(dict.fromkeys(deps))

    return graph


def ensure_acyclic(graph: dict[str, list[str]]) -> None:
    visiting: set[str] = set()
    visited: set[str] = set()
    stack: list[str] = []

    def visit(node: str) -> None:
        if node in visited:
            return
        if node in visiting:
            cycle_start = stack.index(node)
            cycle = stack[cycle_start:] + [node]
            raise ValueError("cycle detected in internal module dependencies: " + " -> ".join(cycle))

        visiting.add(node)
        stack.append(node)
        for dep in graph[node]:
            visit(dep)
        stack.pop()
        visiting.remove(node)
        visited.add(node)

    for module in graph:
        visit(module)


def emit_rules(graph: dict[str, list[str]]) -> str:
    lines = [
        "# Auto-generated from explicit self metadata.",
        "# Intra-package module dependencies are built before their callers.",
    ]

    for module, deps in graph.items():
        suffix = f" {' '.join(deps)}" if deps else ""
        lines.append(f"{module}:{suffix}")

    for module, deps in graph.items():
        check_deps = [f"check-{dep}" for dep in deps]
        suffix = f" {' '.join(check_deps)}" if check_deps else ""
        lines.append(f"check-{module}:{suffix}")

    return "\n".join(lines) + "\n"


def main() -> int:
    args = parse_args()
    workspace_root = Path(args.workspace_root).resolve()
    modules = args.modules

    try:
        graph = load_self_dependencies(workspace_root, modules)
        ensure_acyclic(graph)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    sys.stdout.write(emit_rules(graph))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
