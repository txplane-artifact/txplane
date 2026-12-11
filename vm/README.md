# TxPlane VM

The TxPlane VM crates, including the [RV32 interpreter](riscv32_vm/Cargo.toml), are licensed under [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0).

The VM interprets RV32IM Kernel and USER instructions. It enforces memory access, instruction Gas,
HCALL boundaries, typed termination and resource cleanup. Kernel decides transaction-local control
and authorization; the Chain decides persistent ledger commit. A successful VM run only permits
subsequent ledger checks. [VM specification](../docs/specification/vm.md) describes the full contract. [Follow a call across the SDK, VM, Kernel and ledger](../docs/specification/README.md#who-can-write-after-a-cross-domain-call).

The supported Host is Linux/x86-64. Host-MMU additionally requires 4 KiB pages; it is not KVM and
never falls back to software after a fault. The software-only and host-only builds select one backend;
a dual `host-mmu` build defaults to software and requires an explicit Host request.

Use the [pinned environment](../scripts/README.md). Run from the checkout root.
The standalone CLI accepts matching ELF plus ABI for a single public u32→u32 entry. It does not
accept BPA packages, object bindings, cross-domain closures or SECURITY/FUNCTION configurations;
use the [Chain](../chain/README.md) for those. Static USER libraries gain no privilege.

<a id="component-usage-recipes"></a>


## Build


Prepare dependencies before offline builds. The commands build a matching Kernel, Fib ELF/ABI and a software-only standalone runner. `GEN_CONTRACT_META_NO_INSTALL=1` disables implicit compiler installation after the explicit toolchain check.

```bash
python3 -B scripts/build_tools/check-build-toolchains.py
export GEN_CONTRACT_META_NO_INSTALL=1
make -C sdk-and-tools/crates runtime-abi
make -C kernel FUNCTION_LOCATION=kernel-builtin KERNEL_ELF=../target/vm-docs/kernel.elf all check-layout
make -C contract-examples/txplane_fib_entry all verify-bpa
python3 -B scripts/txplane-build.py run cargo build --locked --offline -p riscv32_vm --no-default-features \
  --features software-mmu-only,standalone --bin runner --example vm-usage \
  --target-dir target/vm-docs/software
```


## Run a minimal contract


Expect the actual backend to be software and ready, an explicit completed Guest terminal, u32 55
and successful reclaim. Fib(48) is a Guest rejection, not Kernel failure. Missing ABI or unsupported
entry shapes must reject during assembly. Bootstrap success alone does not mean USER ran.

```bash
TXPLANE_MEMORY_BACKEND=software-mmu target/vm-docs/software/debug/runner \
  --kernel-image=target/vm-docs/kernel.elf \
  --contract=contract-examples/txplane_fib_entry/modules/fib/out/fib.so \
  --contract-abi=contract-examples/txplane_fib_entry/modules/fib/out/package.abi \
  --entry=fib_boot_with_params --arg-u32=10
```


## Embed the lifecycle


The excerpt is from [vm-usage](riscv32_vm/examples/vm-usage.rs); the complete runnable example
uses its configured matching fixture paths. An explicit constructor consumes its argument; only
`from_environment` reads the backend environment. After bootstrap, inspect actual readiness,
run to a typed terminal, reclaim and release the session. Reclaim failure forbids pooling.
A step-limit stop without a Guest terminal is a HostFault, never a committable result.
The result observer is Host-owned; Guest pointers cannot outlive their resolver or session.

```rust
let backend = MemoryBackendKind::from_environment()?;
let mut vm = BaseVMImpl::try_new_with_memory_backend(
    "embedded".into(), "0.1".into(), "VM lifecycle example".into(),
    ExecutionStrategy::ComplianceFocused, 1usize << 32, backend,
).map_err(|e| e.to_string())?;
let (_, result) = bootstrap_standalone_u32(
    &mut vm, kernel_path, contract_path, abi_path,
    "fib_boot_with_params", 10, 1_000_000_000,
)?;
let actual = vm.active_memory_backend()?;
let status = vm.run_to_exit_status(10_000_000);
vm.reclaim()?;
vm.release_reclaimed_session()?;
if !status.effects_are_committable() {
    return Err(status.to_string());
}
assert_eq!(result.returned_u32()?, 55);
```

```bash
python3 -B scripts/txplane-build.py run cargo build --locked --offline -p riscv32_vm --no-default-features \
  --features software-mmu-only,standalone --example vm-usage \
  --target-dir target/vm-docs/software
TXPLANE_MEMORY_BACKEND=software-mmu target/vm-docs/software/debug/examples/vm-usage
```


## Check matching backends


Keep identical Kernel, ELF and ABI SHA-256 values for both runs. Inspect actual backend, completion,
result, Gas and cleanup in both logs. Host initialization, publication and access failures remain
errors; a backend request is not evidence of the actual backend. Virtual address reservations
are not RSS or authorization. Diagnostic builds must not provide production timings.

```bash
python3 -B scripts/txplane-build.py run cargo build --locked --offline -p riscv32_vm --no-default-features \
  --features host-mmu-only,standalone --bin runner --example vm-usage \
  --target-dir target/vm-docs/host
sha256sum target/vm-docs/kernel.elf \
  contract-examples/txplane_fib_entry/modules/fib/out/fib.so \
  contract-examples/txplane_fib_entry/modules/fib/out/package.abi
```

```bash
TXPLANE_MEMORY_BACKEND=software-mmu target/vm-docs/software/debug/runner \
  --kernel-image=target/vm-docs/kernel.elf \
  --contract=contract-examples/txplane_fib_entry/modules/fib/out/fib.so \
  --contract-abi=contract-examples/txplane_fib_entry/modules/fib/out/package.abi \
  --entry=fib_boot_with_params --arg-u32=10 > target/vm-docs/software-run.log
TXPLANE_MEMORY_BACKEND=host-mmu target/vm-docs/host/debug/runner \
  --kernel-image=target/vm-docs/kernel.elf \
  --contract=contract-examples/txplane_fib_entry/modules/fib/out/fib.so \
  --contract-abi=contract-examples/txplane_fib_entry/modules/fib/out/package.abi \
  --entry=fib_boot_with_params --arg-u32=10 > target/vm-docs/host-run.log
```


## Verify and extend

The `standalone_cli` tests read the Kernel at `target/vm-docs/kernel.elf` and the Fib ELF and ABI from the contract member’s `out/` directory. Run the [build commands](#build) before the test command below. The VM prelink unit tests use a separate [source-built fixture set](tests/assets/README.md).

The targeted `standalone_cli` checks cover supported CLI inputs and rejection paths.
Use [test selection](../scripts/made_script/README.md#testing) for broader acceptance.
Implement `TransactionImport`, `ObjectPlane`, `EffectSink`, `TerminalSignals` and `VmReclaim` to
provide a Ledger port; the [specification](../docs/specification/vm.md) explains one-shot import,
owned effect resolution and reclaim permits. The Ed25519 HCALL uses real strict verification with
standard positive and negative vectors; see its [contract and targeted tests](../docs/specification/vm.md#ed25519-verification).
This primitive does not add sender-signature admission to the Chain. No arbitrary module HCALL
capability directory or nonzero USER arena protection is promised by this prototype.

```bash
python3 -B scripts/txplane-build.py run cargo test --locked --offline -p riscv32_vm --no-default-features \
  --features software-mmu-only,standalone --bin runner --test standalone_cli \
  --target-dir target/vm-docs/software
python3 -B scripts/acceptance/check-public-docs.py
```
