# TxPlane SDK and toolchain

The SDK supplies contract facades, entry/derive macros, ABI/layout collection, BPA packaging and
FUNCTION/SECURITY tools. Host tools do not grant ledger authority or governance approval.
Use Linux/x86-64, RV32IM, matching current SDK/metadata/packer and the
[toolchain design contract](../docs/specification/toolchain.md). [Follow a call across the SDK, VM, Kernel and ledger](../docs/specification/README.md#who-can-write-after-a-cross-domain-call).

## Canonical entries

| Path | Purpose |
| --- | --- |
| [Static USER SDK](crates/txplane-runtime/README.md) | Entries, objects, calls, encoding and events; no privilege from static linkage |
| `crates/txplane-build`, `crates/txplane-derive` | Source scans, manifests, bindings and macros |
| [Metadata collector](tools/source/gen_contract_meta/README.md) | Custom-rustc ABI/layout collection |
| [BPA packer](tools/source/rust_bpa_pack/README.md) | Single/multi-member artifact validation |
| `crates/txplane-function-sdk`, `crates/txplane-security-sdk` | Independent Kernel-domain module facades |
| [SDK builds](crates/BUILD.md) | ABI/type directory, genesis artifacts, caches and artifact reuse |
| [Security fixtures](security-modules/readme.md) | Module builds and hook tests |
| [Compiler build/install](docs/abi-toolchain-build-install-and-collect.md) | Source rebuilding, packaging and collector preparation |
| [Musl kit maintenance](docs/musl-toolchain-build-install.md) | Separate installation, source rebuild, repack and verification |
| [Third-party toolchain source](third_party/toolchains/README.md) | Fixed sources, license notices and rebuild instructions |

## Prerequisites and current object ABI

Follow the [installer](../scripts/README.md). Component locks and
[build-toolchains.json](../scripts/build-toolchains.json) select Host Rust, Guest nightly, LLVM,
custom `rustc_contract_meta`, musl tools and Python. Offline builds need all locked Cargo dependencies.
`make meta` checks the custom compiler and may install it if unavailable. The public distribution includes both toolchains under `sdk-and-tools/prebuilt-tools/`. For a source-only checkout, follow the
[asset preparation instructions](../scripts/README.md#toolchain-assets-and-dependency-preparation)
to fetch the tools and matching notices and verify their SHA-256 digests. After an
explicit environment check, `GEN_CONTRACT_META_NO_INSTALL=1` disables implicit installation.
Explicit collector overrides must set both GEN_CONTRACT_META_RUSTC and GEN_CONTRACT_META_CARGO to
matching tools from one build. Inspect interrupted atomic installer output before cleaning temporary paths.

Current CREATE is `object::create(type_id, length)` with Kernel-assigned ObjectID.
`creatable_object_types` declares local definitions; deployment gives unique final TypeIDs, accessed
through `declare_object_type!` getters. `object_type_imports` supplies external references, not write
permission. See [deployment type binding](crates/txplane-runtime/README.md#deployment-bound-object-types).
Rebuild current ELF/ABI/BPA together; target/format checking is not runtime acceptance.

<a id="component-usage-recipes"></a>


## Build the SDK, Kernel and minimal example


Run from the repository root after [installing and activating the pinned environment](../scripts/README.md). The build wrapper prepares the component configuration before invoking Cargo. The commands below generate the runtime ABI catalogue in `sdk-and-tools/crates/abi-deps/0x1/`, the Kernel, the Fib BPA and a software-only debug runner. For the complete genesis package, `make -C sdk-and-tools/crates verify-system-bpa` builds and verifies `sdk-and-tools/crates/assets/0x1.bpa`. [Genesis package and runtime checksum](crates/system-bpa/README.md)

```bash
python3 -B scripts/build_tools/check-build-toolchains.py
export GEN_CONTRACT_META_NO_INSTALL=1
make -C sdk-and-tools/crates runtime-abi
make -C kernel FUNCTION_LOCATION=kernel-builtin KERNEL_ELF=../target/toolchain-docs/kernel.elf all check-layout
make -C contract-examples/txplane_fib_entry all verify-bpa
python3 -B scripts/txplane-build.py run cargo build --locked --offline -p txplane-chain --features software-mmu-only \
  --bin txplane-contract-runner --target-dir target/toolchain-docs/software
```


## Invoke Fib


Expect actual software backend ready, committed deployment/invocation, u32 55 encoded as
`37000000`, `status=PASS` and zero fallback. Capture stderr and stdout. The Runner uses a new local
memory ledger; it is not a remote-node operation.

```bash
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/toolchain-docs/software/debug/txplane-contract-runner \
  --kernel target/toolchain-docs/kernel.elf \
  --bpa contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa \
  --module fib --function fib_boot_with_params --param 10
```


## Domain-local calls and cross-domain callbacks


The TOML excerpt declares a frozen cross-domain import; it does not turn group calls into KCALL.
The group fixture uses source-derived exports/IDs and a minimal member closure, retaining address
holes for unreferenced same-domain members. The foundation script tests actual authorization and
A1→B1→A2 callbacks. `TXPLANE_STRICT_SOURCE=0` explicitly records a development snapshot, not strict
release acceptance. The final packer test rejects a cross-domain group link.

```toml
[[package.metadata.txplane.contract_manifest.call_imports]]
import_id = 0
target_contract = "self::worker_b"
target_entry_id = 0
parameters = ["u32"]
returns = []
```

```bash
GEN_CONTRACT_META_NO_INSTALL=1 make -C contract-examples/txplane_trust_group all verify-bpa
GEN_CONTRACT_META_NO_INSTALL=1 make -C contract-examples/txplane_foundation_acceptance all verify-bpa
```

```bash
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/toolchain-docs/software/debug/txplane-contract-runner \
  --kernel target/toolchain-docs/kernel.elf \
  --bpa contract-examples/txplane_trust_group/out/txplane_trust_group.bpa \
  --module group_caller --function invoke --param 41 --repeat 2
TXPLANE_STRICT_SOURCE=0 bash vm/scripts/e2e-txplane-foundation.sh
```

```bash
python3 -B scripts/txplane-build.py run cargo test --locked --offline --manifest-path sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml rejects_cross_domain_group_import
```


## Independent FUNCTION


Use the supported SHA-256 FUNCTION export, declared request/result layout, target preflight,
real module publication and KCALL binding. The preactivation probe must exercise the declared
activation boundary. Verify actual results and rejection before binding. Format/target checks do
not establish arbitrary HCALL support, governance authority or a general FUNCTION dependency graph.

```bash
GEN_CONTRACT_META_NO_INSTALL=1 make -C contract-examples/txplane_t8_function_kcall check
python3 -B scripts/txplane-build.py run cargo run --locked --offline --manifest-path sdk-and-tools/Cargo.toml \
  -p txplane-kernel-module --bin txplane-security-pack -- verify-function \
  contract-examples/txplane_t8_function_kcall/out/merkle_verify.txar
python3 -B scripts/txplane-build.py run cargo run --locked --offline --manifest-path sdk-and-tools/Cargo.toml \
  -p txplane-kernel-module --bin txplane-security-pack -- verify-function \
  contract-examples/txplane_t8_function_kcall/out/merkle_verify.txar --target-profile stable-v1
```

```bash
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/toolchain-docs/software/debug/txplane-contract-runner \
  --kernel target/toolchain-docs/kernel.elf \
  --bpa contract-examples/txplane_t8_function_kcall/out/txplane_t8_function_kcall.bpa \
  --module function_caller --function verify_known_pair \
  --function-module contract-examples/txplane_t8_function_kcall/out/merkle_verify.txar \
  --function-kcall-id 0x830 --probe-before-function-activation
```


## V3 CALL_ENTER SECURITY


Build typed modules, validate against the final Kernel, and execute allow/deny before business entry.
The advanced router case allows root but denies cross-domain CALL_ENTER with code 78 after activation;
its preactivation call should commit. Missing/invalid configuration and malformed decisions fail closed.
A module cannot expand intrinsic authority. V4 borrowed providers require their own ABI/Profile
facts and binding, not a changed version label.

```bash
GEN_CONTRACT_META_NO_INSTALL=1 make -C contract-examples/txplane_t7_entryprobe_v2 check
make -C contract-examples/txplane_t7_entryprobe_v2/security-modules check-execution
python3 -B scripts/txplane-build.py run cargo run --locked --offline --manifest-path sdk-and-tools/Cargo.toml \
  -p txplane-kernel-module --bin txplane-security-pack -- verify \
  contract-examples/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_allow.txar
python3 -B scripts/txplane-build.py run cargo run --locked --offline --manifest-path sdk-and-tools/Cargo.toml \
  -p txplane-kernel-module --bin txplane-security-pack -- verify \
  contract-examples/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_allow.txar \
  --target-profile stable-v1 --kernel target/toolchain-docs/kernel.elf
```

```bash
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/toolchain-docs/software/debug/txplane-contract-runner \
  --kernel target/toolchain-docs/kernel.elf \
  --bpa contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa \
  --module fib --function fib_boot_with_params --param 10 \
  --security-module contract-examples/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_allow.txar \
  --probe-before-security-activation
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/toolchain-docs/software/debug/txplane-contract-runner \
  --kernel target/toolchain-docs/kernel.elf \
  --bpa contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa \
  --module fib --function fib_boot_with_params --param 10 \
  --security-module contract-examples/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_deny.txar \
  --expect-rejected --expect-failure-code 77

GEN_CONTRACT_META_NO_INSTALL=1 make -C contract-examples/txplane_t7_call_router all verify-bpa
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/toolchain-docs/software/debug/txplane-contract-runner \
  --kernel target/toolchain-docs/kernel.elf \
  --bpa contract-examples/txplane_t7_call_router/out/txplane_t7_call_router.bpa \
  --module call_router --function call_public \
  --security-module contract-examples/txplane_t7_entryprobe_v2/security-modules/out/cross_domain_guard.txar \
  --security-hook call-enter --security-activate-height 2 \
  --probe-before-security-activation --expect-rejected --expect-failure-code 78 \
  --resource-limit 50000000
```



## Coin placement


The default Kernel built-in Coin needs Core service bindings. Independent Coin additionally needs
matching module Kernel and TXAR; Host Coin is an explicit ablation reference only. Prepare separate
Kernel ELFs and record actual placement. MMU selection does not select Coin placement, and no
missing binding falls back to another implementation. Use actual outcomes, state, fees and digests;
different instruction/Gas/timing costs must remain separately measured.

```bash
GEN_CONTRACT_META_NO_INSTALL=1 make -C contract-examples/txplane_coin_acceptance MODULES=modules/basic_probe all verify-bpa
make -C sdk-and-tools/crates/system-bpa/coin-service check
make -C kernel FUNCTION_LOCATION=kernel-module KERNEL_ELF=../target/toolchain-docs/kernel-module.elf all check-layout
make -C kernel FUNCTION_LOCATION=host-reference KERNEL_ELF=../target/toolchain-docs/kernel-host.elf all check-layout
```

```bash
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/toolchain-docs/software/debug/txplane-contract-runner \
  --kernel target/toolchain-docs/kernel.elf \
  --bpa contract-examples/txplane_coin_acceptance/out/txplane_coin_acceptance.bpa \
  --module basic_probe --function basic_coin_probe --caller 0 --resource-limit 50000000 --basic-coin
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/toolchain-docs/software/debug/txplane-contract-runner \
  --kernel target/toolchain-docs/kernel-module.elf \
  --bpa contract-examples/txplane_coin_acceptance/out/txplane_coin_acceptance.bpa \
  --module basic_probe --function basic_coin_probe --caller 0 --resource-limit 50000000 --basic-coin \
  --coin-function-module sdk-and-tools/crates/system-bpa/coin-service/target/coin-function.txar
TXPLANE_MEMORY_BACKEND=software-mmu TXPLANE_REPORT_MEMORY_BACKEND=1 \
target/toolchain-docs/software/debug/txplane-contract-runner \
  --kernel target/toolchain-docs/kernel-host.elf \
  --bpa contract-examples/txplane_coin_acceptance/out/txplane_coin_acceptance.bpa \
  --module basic_probe --function basic_coin_probe --caller 0 --resource-limit 50000000 --basic-coin
```


## Bounded values and events


The fragment uses separate scratch for a 12-byte request header, 16 topic bytes and 12 payload bytes.
Reserve/check actual compact size before emission; single-event, event-count and cumulative-byte
budgets are independent. Nested live calls need separate scratch. Objects returned by VIEW retain
Kernel-enforced lifetime/rights; decoding representation adds no authority.

See [runtime](crates/txplane-runtime/README.md) for complete APIs and supported/unsupported services.
Regulatory Coin, general dynamic-field/share/freeze and arbitrary module graphs are not promised.
Transaction Gas applies to USER and privileged modules; USER instruction_budget metadata is not
an independent resettable limit.

```rust
let paid = Paid { account: 7, amount: 42 };
let mut scratch = [0u8; 40];
let size = txplane_runtime::event::compact_size(&paid)?;
budget.reserve(size)?;
txplane_runtime::event::emit_compact(&paid, &mut scratch)?;
```


## Musl link kit: install and rebuild

The [environment installer](../scripts/README.md) installs the fixed RV32 link kit for
ordinary SDK builds. It includes the linker, assembler, inspection tools and musl/atomic libraries;
it is not a general C/C++ development kit. Use the [musl maintenance guide](docs/musl-toolchain-build-install.md)
for a separate installation, source rebuild, repack and reinstallation check. Compiler rebuilding
is covered by the [stage1 guide](docs/abi-toolchain-build-install-and-collect.md).

## Verification and licensing


Use [component regression](crates/BUILD.md), [test selection](../scripts/made_script/README.md#testing)
and each project's native handoff. A built artifact or static target check does not establish actual
loader consumption, permission correctness, full acceptance or science. Preserve exact errors and
unexecuted combinations. Follow [third-party notices](../README.md#licenses-and-third-party-notices) and fixed toolchain
license/source obligations when redistributing original or rebuilt tools.
