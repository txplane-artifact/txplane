#!/usr/bin/env python3
"""Resolve TxPlane configuration. check/explain are read-only; generate publishes artifacts."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys

from txplane_config import ConfigError, FIELDS, ROOT, encoded, flatten, generate, resolve
from txplane_config.compiler_sources import cargo_source_files
from txplane_config.schema import DIAGNOSTIC_FEATURES


def cargo(args, result):
    selected = os.environ.get("TXPLANE_PREPARED_" + args.component.upper())
    if not selected:
        raise ConfigError("build preparation is required; use scripts/txplane-build.py cargo ... (or the maintained Make entry)")
    expected = Path(generate(result, component=args.component)).resolve()
    directory = Path(selected).resolve()
    if directory != expected:
        raise ConfigError(f"stale {args.component} projection; rerun scripts/txplane-build.py for this configuration/recipe")
    if args.component in ("vm", "kernel"):
        diagnostic = any(os.environ.get("CARGO_FEATURE_" + f.upper().replace("-", "_")) == "1"
                         for f in DIAGNOSTIC_FEATURES)
        if diagnostic != result["values"]["build"]["diagnostics"]:
            raise ConfigError("build.diagnostics differs from actual Cargo features; select a matching registered recipe")
    destination = Path(args.out_dir)
    destination.mkdir(parents=True, exist_ok=True)
    for source in directory.iterdir():
        target = destination / source.name
        if not target.is_file() or target.read_bytes() != source.read_bytes():
            shutil.copyfile(source, target)
    # The wrapper validates every raw input on every invocation, before Cargo's
    # freshness decision. Cargo sees only stable semantic component inputs.
    for path in [directory, *cargo_source_files(ROOT)]:
        print(f"cargo:rerun-if-changed={path}")
    for name in ("TXPLANE_PREPARED_" + args.component.upper(), "TXPLANE_CONFIG_PYTHON"):
        print(f"cargo:rerun-if-env-changed={name}")
    print(f"cargo:rustc-env=TXPLANE_CONFIG_COMPONENT_DIR={directory}")
    if args.component == "kernel":
        abi = generate(result, component="abi")
        print(f"cargo:rustc-link-search={abi}")
    if args.component == "vm":
        host = os.environ.get("CARGO_FEATURE_HOST_MMU") == "1"
        host_only = os.environ.get("CARGO_FEATURE_HOST_MMU_ONLY") == "1"
        software_only = os.environ.get("CARGO_FEATURE_SOFTWARE_MMU_ONLY") == "1"
        actual = "host-only" if host_only else ("dual" if host else "software-only")
        expected = result["values"]["vm"]["backend_build"]
        if (host and software_only) or actual != expected:
            raise ConfigError(f"vm.backend_build={expected}: actual Cargo features select {actual}; use the matching registered build recipe")
    if args.component == "kernel":
        selected = [name for name in ("host", "builtin", "module") if os.environ.get("CARGO_FEATURE_COIN_" + name.upper()) == "1"]
        expected = {"host-reference": "host", "kernel-builtin": "builtin", "kernel-module": "module"}[result["values"]["kernel"]["function_location"]]
        if selected != [expected]:
            raise ConfigError(f"kernel.function_location: expected coin-{expected}, actual={selected}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "explain", "generate", "cargo", "value"))
    parser.add_argument("--config", type=Path)
    parser.add_argument("--local-config", type=Path)
    parser.add_argument("--recipe", action="append", default=[])
    parser.add_argument("--set", action="append", default=[], metavar="LOCAL.FIELD=JSON")
    parser.add_argument("--component", choices=("abi", "vm", "sdk", "kernel", "runtime"))
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--field")
    parser.add_argument("--runtime-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        overrides = {}
        for item in args.set:
            name, value = item.split("=", 1)
            if name in overrides:
                raise ConfigError(f"duplicate CLI override {name}")
            overrides[name] = json.loads(value)
        recipes = os.environ.get("TXPLANE_CONFIG_RECIPES", "").split() + args.recipe
        environment = dict(os.environ)
        if args.command == "cargo":
            # Cargo owns PROFILE in build scripts; it is not Make's selector.
            environment.pop("PROFILE", None)
        result = resolve(args.config, root=environment.get("TXPLANE_CONFIG_SOURCE_ROOT"), local=args.local_config,
                         overrides=overrides, recipes=recipes, env=environment)
        if args.command == "cargo":
            if not args.component or not args.out_dir:
                raise ConfigError("cargo requires --component and --out-dir")
            cargo(args, result)
        elif args.command == "value":
            values = flatten(result["effective"])
            values.update({"derived." + key: value for key, value in result["derived"].items()})
            if args.field not in values:
                raise ConfigError("value requires a present --field")
            value = values[args.field]
            print(value if isinstance(value, str) else json.dumps(value))
        elif args.command == "check":
            print(json.dumps({"status": "PASS", "execution_identity": result["execution_identity"], "warnings": result["warnings"]}))
        elif args.command == "explain":
            value = result
            if args.runtime_only:
                value = {"chain": result["effective"]["chain"], "execution_identity": result["execution_identity"]}
            print(json.dumps(value, indent=2, sort_keys=True))
        else:
            print(generate(result, output=args.out_dir, component=args.component))
        return 0
    except (ConfigError, ValueError, OSError, RuntimeError) as error:
        print(f"CONFIG_ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
