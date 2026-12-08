"""Dependency-checked component reuse for the real ledger benchmark."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))
from build_storage import tool_identity
from t6_scan import encoded, sha
from txplane_build_cache.components import Components, preflight, validate_environment
from txplane_config.integration import build_environment


class LedgerComponents(Components):
    def identity(self, kind, manifests, options, extra=()):
        if kind == 'ledger-fib':
            # Recompute on both sides of construction, including materialized ABI
            # and runtime files omitted from the general source-only inventory.
            digest = subprocess.check_output([
                sys.executable, '-B', str(ROOT / 'scripts/build_tools/txplane-compile-id.py'),
                'module-input', str(ROOT / 'contract-examples/txplane_fib_entry/modules/fib'),
            ], cwd=ROOT, text=True).strip()
            options = options | {'module_input': digest}
        return super().identity(kind, manifests, options, extra)


def prepare(output, backend, rebuild=False):
    validate_environment()
    for name in ('RUST_BPA_PACK', 'MODULES', 'BPA_OUTPUT', 'OUT_DIR', 'ABI_DEPS_0X1',
                 'RUNTIME_OUT', 'TARGET_JSON', 'META_TOOLCHAIN', 'META_TARGET',
                 'RISCV_TOOLCHAIN_MODE', 'TXPLANE_CARGO_CONFIG'):
        if os.environ.get(name):
            raise ValueError(f'unset {name} for recorded ledger component builds')
    report = preflight(ROOT)
    context = LedgerComponents(ROOT, report, rebuild=rebuild)
    env = os.environ | {'TXPLANE_BUILD_TOOL_ID': sha(encoded(tool_identity(report)))}
    recipe = ['scripts/build_tools/ledger_benchmark_build.py']

    def acquire(kind, manifests, argv, outputs, extra=(), options=None):
        context.acquire(kind, manifests, {'argv': argv, **(options or {})}, outputs,
                        lambda: subprocess.run(argv, cwd=ROOT,
                            env=build_environment(argv, env, prepare=True, script_recipe=True), check=True),
                        extra=[*recipe, *extra])

    acquire('kernel-ledger', ['kernel/Cargo.toml'],
            ['make', '-C', 'kernel', 'ABI_SUITE=7', 'FEATURES=', 'PROFILE=release-lto', 'all', 'check-layout'],
            {'kernel.elf': ROOT / 'kernel/kernel.elf',
             'symbols.elf': ROOT / 'kernel/target/riscv32im-unknown-none-elf/release-lto/minikernel'},
            ['kernel/Makefile', 'kernel/scripts'])
    # Include packer/metadata build dependencies and the shared compile_id inputs;
    # the whole BPA gate avoids even invoking Make when nothing has changed.
    acquire('ledger-fib', ['sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml',
                          'sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml'],
            ['make', '-C', 'contract-examples/txplane_fib_entry', 'all', 'verify-bpa'],
            {'fib.bpa': ROOT / 'contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa',
             'fib.bpa.provenance.json': ROOT / 'contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa.provenance.json'},
            ['contract-examples/txplane_fib_entry', 'scripts/build_tools/txplane-compile-id.py',
             'scripts/txplane-module-reuse.mk', 'scripts/build_tools/write-txplane-provenance.sh'],
            {'toolchains': tool_identity(report)})
    features = 'riscv32-vm' + (',host-mmu' if backend == 'host-mmu' else '')
    acquire('ledger-loadgen', ['chain/txplane-chain/Cargo.toml'],
            ['cargo', 'build', '--manifest-path', 'chain/txplane-chain/Cargo.toml', '--locked',
             '--release', '--features', features, '--bin', 'txplane-ledger-loadgen'],
            {'loadgen': ROOT / 'target/release/txplane-ledger-loadgen'})
    output.write_text(json.dumps({'schema': 'txplane.ledger-build-cache.v1',
                                 'memory_backend': backend, 'components': context.records}, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--backend', choices=['software-mmu', 'host-mmu'], required=True)
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    prepare(args.output, args.backend, args.rebuild)
