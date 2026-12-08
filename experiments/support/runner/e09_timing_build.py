"""Build E09's shared adapter with an explicitly admitted production feature graph."""
from experiment_timing import timed
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from configured_build import cargo_source_files, environment as configured_environment
from build_storage import source_identity
from e01_build import sha


def compiler_flags(environment):
    return {key: (value.split("\x1f") if key == "CARGO_ENCODED_RUSTFLAGS" else value.split())
            for key, value in environment.items()}


def compilation_sources(root):
    generators = {p.relative_to(root).as_posix() for p in cargo_source_files(root)}
    return {name: digest for name, digest in source_identity(root).items()
            if name in generators or name.endswith(('.rs', '.toml', '.lock'))
            or name.startswith(('scripts/txplane_config/', 'scripts/build_tools/native_', 'scripts/native_'))}


def compilation_recipe(root, backend, diagnostics=False):
    features = backend+'-only'+(',diagnostics,txplane-chain/foundation-e2e,txplane-chain/workload-measurement' if diagnostics else '')
    command = ['cargo', 'build', '--release', '--offline', '--locked',
               '--manifest-path', str(root/'experiments/e09-application/adapter/Cargo.toml'),
               '--target', 'x86_64-unknown-linux-gnu',
               '--target-dir', str(root/'target/e09-timing-cargo'), '--no-default-features',
               '--features', features, '--bin', 'txplane-e09', '--message-format=json-render-diagnostics']
    overrides = {'CARGO_PROFILE_RELEASE_LTO': 'true', 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1',
                 'CARGO_PROFILE_RELEASE_OPT_LEVEL': '3', 'CARGO_PROFILE_RELEASE_PANIC': 'unwind'}
    return command, overrides


def verify_current_recipe(root, record):
    """Compare effective compiler choices, not the hash of the acceptance helper."""
    from build_tools.native_build_policy import effective_flags_environment, native_policy
    command, overrides = compilation_recipe(root, record['backend'], record['diagnostics'])
    def normalize(argv):
        argv=list(argv)
        # The retained binary keeps its producer identity. Moving the consumer
        # checkout/target does not change features, target, profile or flags.
        for option in ('--manifest-path','--target-dir'):
            index=argv.index(option)+1
            argv[index]='<'+option+'>'
        return argv
    expected=compiler_flags(effective_flags_environment(configured_environment(root,command,os.environ | overrides)))
    actual=compiler_flags(record['effective_rustflags_environment'])
    flags=record['pgo_flags']
    if flags:
        matches=[(key,i) for key,tokens in actual.items() for i in range(len(tokens)) if tokens[i:i+len(flags)]==flags]
        if len(matches)!=1 or len(flags)!=2 or flags[0]!='-C':
            raise ValueError('frozen executor has ambiguous PGO flags')
        key,index=matches[0];del actual[key][index:index+len(flags)]
    if (normalize(command)!=normalize(record['command']) or overrides!=record['profile_overrides']
            or native_policy()!=record['native_build_policy']
            or {k:v for k,v in expected.items() if v}!={k:v for k,v in actual.items() if v}):
        raise ValueError('frozen executor differs from current effective compiler recipe')


@timed('Compilation and artifact verification')
def build(root, destination, backend, *, diagnostics=False, generate=False, profile=None):
    from build_tools.native_build_policy import effective_flags_environment, native_policy
    from build_tools.native_link_layout import build_evidence
    from performance.quick_perf_driver import check_features

    if sum(map(bool, (diagnostics, generate, profile))) > 1:
        raise ValueError('incompatible E09 build roles')
    destination.mkdir(parents=True)
    sources = compilation_sources(root)
    # Explicit forwarded names also register the diagnostic build recipe with
    # txplane_config; the local feature alone is not a recipe declaration.
    command,overrides = compilation_recipe(root,backend,diagnostics)
    features=command[command.index('--features')+1]
    role='reference' if diagnostics else 'generate' if generate else 'use-'+sha(profile)[:16] if profile else 'off'
    target=root/'target/e09-timing-cargo'/backend/role
    command[command.index('--target-dir')+1]=str(target)
    for key in os.environ:
        if key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC', 'RUSTC_WRAPPER',
                   'RUSTC_WORKSPACE_WRAPPER', 'CARGO_TARGET_DIR', 'RUSTUP_TOOLCHAIN') or key.startswith(('CARGO_PROFILE_', 'CARGO_TARGET_')) or (key.startswith('CARGO_BUILD_') and key != 'CARGO_BUILD_JOBS'):
            raise ValueError('external build override not admitted: ' + key)
    flags = []
    if generate:
        # Training supplies LLVM_PROFILE_FILE for every recorded process. A
        # stable fallback keeps a new run directory out of compiler identity.
        flags = ["-C", "profile-generate=" + str(root/'target/e09-timing-cargo/unused')]
    elif profile is not None:
        profile = Path(profile).resolve(strict=True)
        flags = ["-C", "profile-use=" + str(profile)]
    base_env = dict(os.environ) | overrides
    if flags:
        base_env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    environment = configured_environment(root, command, base_env)
    effective = compiler_flags(effective_flags_environment(environment))
    if flags and not any(any(tokens[i:i+len(flags)] == flags for i in range(len(tokens))) for tokens in effective.values()):
        raise ValueError('compiler configuration lost the requested LLVM PGO flags')
    started = time.monotonic()
    from component_reuse import acquire
    def produce():
        with (destination/'cargo.jsonl').open('w') as stdout, (destination/'build.log').open('w') as stderr:
            subprocess.run(command, cwd=root, env=environment, stdout=stdout, stderr=stderr, check=True, timeout=2400)
        records = [json.loads(line) for line in (destination/'cargo.jsonl').read_text().splitlines()]
        executables = [r['executable'] for r in records if r.get('reason') == 'compiler-artifact'
                       and r['target']['name'] == 'txplane-e09' and r.get('executable')]
        if len(executables) != 1:
            raise ValueError('missing compiler executable record')
        shutil.copy2(executables[0], destination/'driver')
    reuse = acquire(root, 'e09-timing', ['experiments/e09-application/adapter/Cargo.toml'],
        dict(features=features, overrides=overrides, effective=effective,
             profile_sha256=sha(profile) if profile else None),
        {n:destination/n for n in ('driver','cargo.jsonl','build.log')}, produce,
        compiler_target=target, receipt=destination/'reuse.json')
    resolved, executable = {}, None
    for line in (destination/'cargo.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item.get('reason') == 'compiler-artifact':
            name = item['target']['name']
            if name in ('txplane_chain', 'riscv32_vm', 'txplane_abi'):
                resolved[name] = item['features']
            if name == 'txplane-e09' and item.get('executable'):
                executable = item['executable']
    if not diagnostics:
        check_features(resolved, memory_backend=backend)
    elif 'foundation-e2e' not in resolved.get('txplane_chain', []) or 'workload-measurement' not in resolved.get('riscv32_vm', []):
        raise ValueError('diagnostic reference lacks observations')
    if executable is None:
        raise ValueError('missing compiler executable record')
    binary = destination/'driver'
    capability_environment = {k: v for k, v in os.environ.items() if not k.startswith('TXPLANE_')}
    capability_environment['TXPLANE_REPORT_MEMORY_BACKEND'] = '0'
    capabilities = json.loads(subprocess.check_output([str(binary), '--capabilities'], env=capability_environment, text=True))
    if (capabilities['diagnostics_compiled'] != diagnostics or not capabilities['backend_only']
            or capabilities['memory_backend'] != backend or capabilities['progress_logging']
            or capabilities['window'] != 'TransactionRunner::run_next'):
        raise ValueError('E09 timing capability mismatch')
    sections = subprocess.check_output(['readelf', '-SW', str(binary)], text=True)
    if ('__llvm_prf' in sections) != generate:
        raise ValueError('unexpected LLVM instrumentation in E09 build')
    record = dict(schema='txplane.e09.timing-build.v1', command=command, backend=backend,
                  source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
                  source_files=sources,
                  diagnostics=diagnostics, resolved_features=resolved, capabilities=capabilities,
                  sha256=sha(binary), elapsed_seconds=time.monotonic()-started,
                  rustc=subprocess.check_output(['rustc', '-Vv'], cwd=root, text=True),
                  cargo=subprocess.check_output(['cargo', '-V'], cwd=root, text=True),
                  profile_overrides=overrides, effective_rustflags_environment=effective_flags_environment(environment),
                  native_build_policy=native_policy(), native_link_layout=build_evidence(binary, native_policy()),
                  pgo=profile is not None, profile_sha256=sha(profile) if profile else None,
                  pgo_flags=flags, instrumentation_sections=generate)
    record['compiler_reuse'] = reuse
    if compilation_sources(root) != sources:
        raise ValueError('compilation sources changed during build')
    (destination/'build.json').write_text(json.dumps(record, indent=2)+'\n')
    return record
