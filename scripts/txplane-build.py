#!/usr/bin/env python3
"""TxPlane build entry: validate complete configuration before Cargo freshness.

Examples: txplane-build.py cargo check -p txplane_abi
          txplane-build.py --recipe host cargo test -p riscv32_vm --features host-mmu-only
          txplane-build.py run bash vm/scripts/e2e-txplane-stable-v1-functional.sh
"""
import argparse
import json
import os
from pathlib import Path
import shlex
import sys

from txplane_config import ConfigError
from txplane_config.integration import build_environment, prepare_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--local-config', type=Path)
    parser.add_argument('--recipe', action='append', default=[])
    parser.add_argument('--set', action='append', default=[], metavar='LOCAL.FIELD=JSON')
    parser.add_argument('command', choices=('cargo', 'make', 'run', 'env'))
    parser.add_argument('arguments', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        env = dict(os.environ)
        if args.config: env['TXPLANE_CONFIG'] = str(args.config.resolve())
        if args.local_config: env['TXPLANE_LOCAL_CONFIG'] = str(args.local_config.resolve())
        env['TXPLANE_CONFIG_RECIPES'] = ' '.join(env.get('TXPLANE_CONFIG_RECIPES', '').split() + args.recipe)
        # Maintained scripts already select a concrete Cargo feature recipe.
        # `cargo` itself remains strict against the caller's requested recipe.
        run_cargo = args.command == 'run' and args.arguments and Path(args.arguments[0]).name == 'cargo'
        if run_cargo:
            env = build_environment(args.arguments, env, script_recipe=True)
        overrides = {}
        for item in args.set:
            name, value = item.split('=', 1)
            if name in overrides: raise ConfigError('duplicate CLI override ' + name)
            overrides[name] = json.loads(value)
        # Cargo's explicit jobs flag is the registered engineering CLI override.
        if args.command == 'cargo' or run_cargo:
            arguments = iter(args.arguments if args.command == 'cargo' else args.arguments[1:])
            for arg in arguments:
                if arg == '--': break
                value = (next(arguments, '') if arg in ('-j', '--jobs') else
                         arg.split('=', 1)[1] if arg.startswith('--jobs=') else
                         arg[2:] if arg.startswith('-j') else None)
                if value is not None:
                    name = 'build.parallelism.build_jobs'
                    jobs = int(value)
                    if name in overrides and overrides[name] != jobs:
                        raise ConfigError('conflicting explicit Cargo jobs and configuration override')
                    overrides[name] = jobs
        prepared = prepare_environment(env, overrides=overrides)
        if args.command == 'env':
            if args.arguments: raise ConfigError('env does not accept command arguments')
            for key, value in sorted(prepared.items()):
                if key.startswith('TXPLANE_PREPARED_') or key in ('TXPLANE_RUNTIME_MANIFEST', 'TXPLANE_RUNTIME_MANIFEST_SHA256', 'TXPLANE_CONFIG', 'TXPLANE_LOCAL_CONFIG', 'TXPLANE_CONFIG_RECIPES', 'TXPLANE_CONFIG_CLI', 'TXPLANE_CONFIG_BUILD_JOBS', 'CARGO_BUILD_JOBS'):
                    print('export ' + key + '=' + shlex.quote(value))
            return 0
        command = args.arguments if args.command == 'run' else [args.command, *args.arguments]
        if not command: raise ConfigError('run requires an executable and its arguments')
        from build_tools.native_build_policy import prepare_environment as prepare_native
        prepared = prepare_native(command, prepared,
            root=Path(__file__).resolve().parents[1], cwd=Path.cwd())
        sequence_modes = {"--workload-sequence", "--t6-sequence", "--coin-sequence", "--domain-sequence",
                          "--private-reset-sequence", "--ipc-object-sequence", "--execution-organization-sequence",
                          "--execution-lifecycle-sequence", "--authorization-sequence", "--long-run"}
        runner_args = command[1:]
        if Path(command[0]).name == 'txplane-explain' and '--' in runner_args:
            runner_args = runner_args[runner_args.index('--') + 1:]
        if args.command == 'run' and runner_args and runner_args[0] in sequence_modes:
            sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/support/runner'))
            from execution_protocol import execution_environment
            memory_backend = prepared.get('TXPLANE_MEMORY_BACKEND')
            prepared = execution_environment(environment=prepared,
                runtime_manifest=prepared['TXPLANE_RUNTIME_MANIFEST'],
                runtime_manifest_sha256=prepared['TXPLANE_RUNTIME_MANIFEST_SHA256'])
            if memory_backend is not None:
                prepared['TXPLANE_MEMORY_BACKEND'] = memory_backend
        os.execvpe(command[0], command, prepared)
    except (ConfigError, ValueError, OSError, RuntimeError) as error:
        print(f'CONFIG_ERROR: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
