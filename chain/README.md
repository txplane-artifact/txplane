# TxPlane Chain

The Chain owns deployments, object versions and ownership, configuration, fees and final atomic
commit. It consumes VM results and enforces ledger authority after transaction-local Kernel execution.
This research component uses an in-memory ledger; it provides no consensus, P2P network, mempool,
persistent recovery or production authentication. [Follow a call across the SDK, VM, Kernel and ledger](../docs/specification/README.md#who-can-write-after-a-cross-domain-call).

[Architecture and interfaces](../docs/specification/chain.md) define preflight, simulation,
configuration activation, resource reservations and failure semantics. `chain-vm-api` defines the
interfaces consumed by the Chain; `vm/ledger_interface` defines the reverse services consumed by VM.

## Reading path

Start with [build](#build) and [Fib invocation](#deploy-and-invoke-fib). Then choose the capability
you want to inspect: [rejection](#failure-and-rollback-check), [preflight/simulation](#preflight-and-simulation),
[governance](#function-binding-and-governed-activation), [parallel execution](#compare-serial-and-parallel-execution)
or the [Host backend](#use-the-host-backend-explicitly). Each advanced section states its extra build steps.

## Prerequisites

Use the [installation guide](../scripts/README.md), Linux/x86-64 and the pinned tools.
Run these commands from the repository root. Offline commands require prepared dependencies.
The examples use Stable ABI V1, Kernel release 1 and explicitly built-in Coin. Outputs stay in this
checkout. Debug timings are not performance results. For a first release Host build use
`bash scripts/build_tools/build-vm.sh --release --no-vm-pgo --offline --memory-backend software-mmu --output DIR`;
DIR must not exist. PGO otherwise defaults on and needs matching training inputs:
[PGO guide](../scripts/performance/README.md#vm-pgo-build).

<a id="component-usage-recipes"></a>

## Build

This recipe works in a Git checkout and in an unpacked source package without `.git`. Build the
matching Kernel, Fib BPA and software-only runner from the source root. Prepare the pinned tools
and all locked dependencies first, including the Guest standard-library dependencies; Make may otherwise attempt toolchain setup. Use fresh output
directories for an independent build. No prebuilt Kernel, BPA or Host runner is required.

```bash
mkdir -p target/chain-docs
make -C kernel FUNCTION_LOCATION=kernel-builtin \
  CARGO_TARGET_DIR="$PWD/target/chain-docs/kernel" \
  KERNEL_ELF="$PWD/target/chain-docs/kernel.elf" all
make -C contract-examples/txplane_fib_entry all verify-bpa
python3 -B scripts/txplane-build.py run cargo build --locked --offline -p txplane-chain --features software-mmu-only \
  --target-dir target/chain-docs/software \
  --bin txplane-contract-runner
```

## Build chain test fixtures

T7/T8 uses five SECURITY hook samples and one KCALL handler. From the repository root,
assemble them with GNU RISC-V binutils (Ubuntu package `binutils-riscv64-unknown-elf`):

```bash
bash chain/txplane-chain/scripts/build-security-hooks.sh target/chain-fixtures
bash chain/txplane-chain/scripts/build-kcall-handler.sh target/chain-fixtures
```

The [SECURITY assembly](txplane-chain/programs/security_hook/) and [KCALL assembly and linker script](txplane-chain/programs/kcall_handler/)
are the build inputs. The Cargo tests that use these six ELFs assemble them on demand. Set `TXPLANE_CHAIN_FIXTURE_DIR` to an absolute directory to test an explicit build. The separate [T7 contract-fixture tests](txplane-chain/tests/security_hook_fixtures.rs) read BPAs from the corresponding contract projects’ `out/` directories. The [T6–T8 acceptance entry](../contract-examples/README.md#acceptance-fixtures) orchestrates the fixture builds.

## Deploy and invoke Fib

Expect `requested=software-mmu actual=software-mmu ready=1`, deployment and invocation `Committed`,
`returned=37000000` (little-endian u32 55), `status=PASS` and `fallback_count=0`. Capture stdout and
stderr: backend reports use stderr. Each command creates a fresh in-memory ledger.

```bash
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/chain-docs/software/debug/txplane-contract-runner \
  --kernel target/chain-docs/kernel.elf \
  --bpa contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa \
  --module fib --function fib_boot_with_params --param 10
```

This completes the minimal example. The following sections add rejection checks, simulation,
governed activation and parallel execution independently.

## Failure and rollback check

The Fib(48) command below must reject with `UserPanic`, code `61456` (`0xF010`). Its `--expect-rejected`
flag verifies the rejected result and rollback checks, so a matching rejection exits 0. Without
that flag, the same rejected transaction exits 1. Capture the typed error, receipt status and
process exit together; a successful rejection check is not a committed invocation. Do not use
`--expect-failure-code` here: that selector accepts `SemanticError`. Failed execution may incur fees.

```bash
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/chain-docs/software/debug/txplane-contract-runner \
  --kernel target/chain-docs/kernel.elf \
  --bpa contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa \
  --module fib --function fib_boot_with_params --param 48 --expect-rejected
```

## Preflight and simulation

Build and run the [chain-usage example](txplane-chain/examples/chain-usage.rs) after the minimal
build above. It checks preflight, simulation and commit, ending in `CHAIN_USAGE_PASS`.

```bash
python3 -B scripts/txplane-build.py run cargo build --locked --offline -p txplane-chain --features software-mmu-only \
  --target-dir target/chain-docs/software --example chain-usage
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/chain-docs/software/debug/examples/chain-usage \
  target/chain-docs/kernel.elf \
  contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa
```

The excerpts below come from that example. Preflight does not run Guest code or reserve resources.
It resolves the actual deployment closure and returns static capacity contributions; dynamic consumption is `not_measured`. Explicit invalid
dependencies and payment versions are errors, not a capacity boolean.

Simulation uses a fresh factory and a copy of the current ledger, excluding the pending queue.
It must leave fees, queue, receipts and transaction deduplication unchanged. The example also tests
resource limit 1, `Rejected(ResourceExhausted)` and unavailable observations remaining `null`.
A simulation is not a promise that later versions, configuration or Gas will still permit commit.

```rust
let (transaction, preflight) = invocation(1, 10).build_with_preflight(&runner)?;
assert!(preflight.static_capacity_fits);
assert_eq!(preflight, runner.preflight_invoke(&transaction)?);
```

```rust
let simulated = runner.simulate_invoke(
    &transaction,
    TxPlaneRv32Factory::from_environment()?,
)?;
assert_eq!(runner.snapshot(), original);
assert_eq!(runner.pending_len(), 1);
assert!(runner.receipt(1).is_none());
```

## Ledger load generator

To run the ledger load generator with current-source artifacts, use
`bash chain/txplane-chain/scripts/e2e-ledger-benchmark.sh --count 1` from the source root.
The wrapper builds or verifies cached Host, Kernel and Fib artifacts when no overrides are set.
For direct guest-mode runs, set `TXPLANE_RISCV32_KERNEL` to the ELF from the Kernel build above.
Compiling the Host alone leaves the Kernel untouched. The load generator prints
`TXPLANE_LOADGEN_KERNEL sha256=...` for the bytes it installs. Compare that digest with
`sha256sum "$TXPLANE_RISCV32_KERNEL"` to check which build ran.

## FUNCTION binding and governed activation

Prepare the FUNCTION and governance BPAs, V3 guard and a genuinely distinct release-2 Kernel.
The FUNCTION requires `HCALL_COMPUTE_SHA256`; static packing does not authorize arbitrary HCALLs.
The first run probes activation at height 2; the second exercises authorized governance, rejection
and Kernel activation. Never create an upgrade by copying an ELF and changing its label.
Missing bindings, incompatible ABI and unauthorized proposals must reject without changing the
active configuration. Advance heights through activation boundaries; background preparation is
not activation. These commands create local memory ledgers, not remote nodes.

```bash
make -C contract-examples/txplane_t8_function_kcall check
make -C contract-examples/txplane_t8_governance check
make -C contract-examples/txplane_t7_entryprobe_v2/security-modules check-stable
make -C kernel FUNCTION_LOCATION=kernel-builtin FEATURES=kernel-release-v2 \
  CARGO_TARGET_DIR="$PWD/target/chain-docs/kernel-v2" \
  KERNEL_ELF="$PWD/target/chain-docs/kernel-v2.elf" all
```

```bash
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/chain-docs/software/debug/txplane-contract-runner \
  --kernel target/chain-docs/kernel.elf \
  --bpa contract-examples/txplane_t8_function_kcall/out/txplane_t8_function_kcall.bpa \
  --module function_caller --function verify_known_pair \
  --function-module contract-examples/txplane_t8_function_kcall/out/merkle_verify.txar \
  --function-kcall-id 0x830 --function-activate-height 2 \
  --probe-before-function-activation

TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/chain-docs/software/debug/txplane-contract-runner \
  --kernel target/chain-docs/kernel.elf \
  --bpa contract-examples/txplane_t8_governance/out/txplane_t8_governance.bpa \
  --module kernel_governance --function extend_function_module \
  --function-module contract-examples/txplane_t8_function_kcall/out/merkle_verify.txar \
  --function-kcall-id 100 \
  --security-module contract-examples/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_deny_stable.txar \
  --kernel-upgrade target/chain-docs/kernel-v2.elf --governance-probe
```

## Compare serial and parallel execution

The generator runs a real serial reference and freezes initial state, transaction bytes, input order,
expected results and the complete resource plan. Compare 16 inputs at conflict rates 0, 0.5 and 1,
with independent Gas, four workers and one cold round. Inspect full results, fees, object effects,
input identities and cleanup. This is a small correctness comparison, not throughput evidence.
The final command must reject zero workers before business execution.

Reservations include waiting readers and writers. Guest execution holds no ledger storage lock;
commit revalidates and atomically installs under ordered shard locks. Unrelated inputs may finish
out of order; configuration barriers and deterministic CREATE numbering still follow input order.
A batch is not globally atomic. An internal failure invalidates the Runner but does not undo other
transactions already committed. Worker-local VM and material caches persist only within one `run`.

```bash
python3 -B scripts/txplane-build.py run cargo build --locked --offline -p txplane-chain --features software-mmu-only \
  --target-dir target/chain-docs/software --bin txplane-parallel-bench
make -C contract-examples/txplane_perf_sensitive parallel-bpa
mkdir -p target/chain-docs/parallel
```

```bash
for rate in 0 0.5 1; do
  target/chain-docs/software/debug/txplane-parallel-bench generate \
    --kernel target/chain-docs/kernel.elf \
    --bpa contract-examples/txplane_perf_sensitive/out/txplane_parallel_update.bpa \
    --input "target/chain-docs/parallel/input-$rate.json" \
    --seed 42 --count 16 --conflict-rate "$rate" --hot-objects 1 \
    --version-mode ordered-version --shared-gas false
  target/chain-docs/software/debug/txplane-parallel-bench verify \
    --input "target/chain-docs/parallel/input-$rate.json" \
    --output "target/chain-docs/parallel/software-$rate.json" \
    --memory-backend software-mmu --workers 4 --window-size 64 \
    --ledger-shards 64 --thermal-state cold --rounds 1
done
```

```bash
target/chain-docs/software/debug/txplane-parallel-bench run \
  --input target/chain-docs/parallel/input-0.json \
  --output target/chain-docs/parallel/invalid.json --mode parallel --workers 0
```

## Use the Host backend explicitly

Host-MMU requires Linux/x86-64, 4 KiB pages and a matching host-only build. Expect the actual backend
to be Host and ready, with zero fallback. Unsupported platforms, initialization failures and a
software request against host-only must fail. MMU choice does not select Coin placement.
Use identical Guest bytes and input identities for both backends; timing, Gas and RSS have separate
measurement contracts. Host Coin is an explicit ablation reference, not a deployment default.
The parallel verification loop below reuses the inputs prepared in
[the serial/parallel comparison](#compare-serial-and-parallel-execution); run that preparation first.

```bash
python3 -B scripts/txplane-build.py run cargo build --locked --offline -p txplane-chain --features host-mmu-only \
  --target-dir target/chain-docs/host \
  --bin txplane-contract-runner --bin txplane-parallel-bench --example chain-usage
TXPLANE_MEMORY_BACKEND=host-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/chain-docs/host/debug/txplane-contract-runner \
  --kernel target/chain-docs/kernel.elf \
  --bpa contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa \
  --module fib --function fib_boot_with_params --param 10
TXPLANE_MEMORY_BACKEND=host-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/chain-docs/host/debug/examples/chain-usage \
  target/chain-docs/kernel.elf \
  contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa
for rate in 0 0.5 1; do
  target/chain-docs/host/debug/txplane-parallel-bench verify \
    --input "target/chain-docs/parallel/input-$rate.json" \
    --output "target/chain-docs/parallel/host-$rate.json" \
    --memory-backend host-mmu --workers 4 --window-size 64 \
    --ledger-shards 64 --thermal-state cold --rounds 1
done
```

## Verification and limitations

Use [test selection](../scripts/made_script/README.md#testing) for component, functional and full
acceptance. `chain/scripts/regression.sh` checks formatting, Clippy and default/`riscv32-vm` features;
it is not a dedicated two-MMU matrix. Keep missing artifacts and ignored or unexecuted tests visible.

Preflight does not reserve resources. Simulation does not apply queued transactions. Hot writes,
shared Gas, configuration barriers and CREATE sequencing limit parallelism. Caches retain immutable
material, never authorization from a previous transaction. Re-read authoritative object versions
and construct a fresh transaction after conflicts. See the [specification](../docs/specification/chain.md)
for exact error categories, resource limits, type registration and rebuild obligations.
