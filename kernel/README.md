# TxPlane Kernel

The Kernel is RV32IM guest firmware (Cargo package `minikernel`). It mediates calls, entry admission,
Frames, Slots, object Grants, policy hooks and transaction effect material. VM enforces memory and
instruction boundaries; the Chain validates and atomically commits ledger effects. Kernel provides
no filesystem, network, consensus or persistent ledger. [Follow a call across the SDK, VM, Kernel and ledger](../docs/specification/README.md#who-can-write-after-a-cross-domain-call).

See the [Kernel specification](../docs/specification/kernel.md), [address layout](docs/kernel-address-space-layouts.md),
[domain type authority](docs/type-authority.md) and [Grant revocation](docs/grant-revocation.md).
Source entry points are `src/boot`, `src/softtrap`, `src/syscall`, `src/grant.rs`, `src/object_table.rs`,
`src/hook.rs` and `src/hcall`. Shared wire definitions come from `common/txplane_abi` through `kernel_abi`.

Prepare the [pinned environment](../scripts/README.md) first. Run commands from the repository
root. Make writes ignored build outputs; do not commit generated ELF or target directories. Production
builds use one layout and one `kernel.elf`. The current machine compatibility ID is 7; module ABI,
protocol family, Profile version and Kernel release are separate identities.

<a id="component-usage-recipes"></a>

## Build and inspect

The pinned nightly supplies `rust-src` and LLVM tools. `check-layout`, `check-suite` and `check-release`
verify the selected artifact; they do not prove loader consumption or business execution.
Coin defaults to `kernel-builtin` in both Make and Cargo. Make normally overwrites `kernel/kernel.elf`;
use separate target and ELF paths for simultaneously retained variants.

```bash
rustup toolchain install nightly-2025-11-25 --component rust-src,llvm-tools-preview --target riscv32im-unknown-none-elf
make -C kernel all check-layout
```

```bash
make -C kernel all check-layout check-suite check-release
sha256sum kernel/kernel.elf
```

## Run a real transaction

Follow the [Chain build](../chain/README.md#build) and [Fib invocation](../chain/README.md#deploy-and-invoke-fib)
for the complete source-to-execution procedure. To inspect the Kernel built above, set the runner's
`--kernel` argument to `kernel/kernel.elf`. The Chain recipe otherwise uses its separate
`target/chain-docs/kernel.elf` output.

Expect committed deployment and invocation, little-endian u32 55, `status=PASS`,
actual software backend ready and zero fallback. Capture stderr as well as stdout.
The Runner creates an in-memory ledger; it does not operate a remote chain.

## Cross-domain authorization and callbacks

The foundation scripts rebuild matching source inputs and exercise the real authorization and
A1→B1→A2 callback path. A callback to the same Domain has a new Frame and cannot inherit the
ancestor's private bytes or arbitrary Grants. Same-domain direct calls create no cross-domain Frame.
Use separate result directories per backend. These checks are not a full performance campaign.

```bash
TXPLANE_FOUNDATION_RESULTS="$PWD/target/foundation-e2e-software" \
  TXPLANE_MEMORY_BACKEND=software-mmu bash vm/scripts/e2e-txplane-foundation.sh
```

```bash
TXPLANE_FOUNDATION_RESULTS="$PWD/target/foundation-e2e-host" \
  TXPLANE_MEMORY_BACKEND=host-mmu bash vm/scripts/e2e-txplane-foundation.sh
```

## Built-in Coin and an explicit FUNCTION

Basic Coin defaults to the Kernel built-in service. An independent FUNCTION needs a matching
module Kernel, TXAR export and service binding. Missing modules or bindings do not select another
implementation. Host Coin is an explicit ablation reference; MMU backend choice does not select
Coin placement. USER, Kernel and module instructions all consume the transaction Gas budget.

The [SDK Coin recipe](../sdk-and-tools/README.md#coin-placement) builds separate Kernel artifacts
for each placement and invokes the same business probe. Use that procedure for a comparison;
the [Coin module guide](../sdk-and-tools/crates/system-bpa/coin-service/README.md) owns its build details.

## V3 CALL_ENTER security

The [SDK security recipe](../sdk-and-tools/README.md#v3-call_enter-security) builds the typed guards,
checks them against the final Kernel, and executes allow and deny paths. Allow must commit Fib's
result; denial must reject with semantic code 77 before the called business entry runs.

Hooks can restrict intrinsic authority but cannot waive entry visibility, invent ownership or
expand Grants. Malformed references, facts, returns and configuration fail closed. V4 borrowed
providers require matching Profile and artifact versions. See the
[hook contract](../docs/specification/kernel.md#guide-kernel-docs-security-hooks) for dispatch and
staging rules, and the [fixture map](../sdk-and-tools/security-modules/readme.md) for available guards.

## Verification and resource boundaries

`bash kernel/scripts/regression-gk.sh` runs component tests and builds the two declared Kernel
releases. `kernel/scripts/regression.sh` is empty and provides no coverage. Use the
[shared test guide](../scripts/made_script/README.md#testing) for joint acceptance.

There are 31 active Slots and 65 cumulative Frames, including root. RETURN returns a Slot but not
historical Frame or Grant quota. Object deletion does not restore cumulative object capacity.
Object handles require a current Grant; an ObjectID, address, resident page or cached image is not
authorization. Kernel stages effects after final policy; a returned handle is not a persistent commit.
Failure rolls back business effects but may still incur fees. Preserve typed errors, unknown capacity
observations, failed runs and missing artifacts instead of replacing them with PASS or zero.

Module stack and code bounds, target permissions, trusted facts and cleanup remain mandatory.
Independent FUNCTION/SECURITY execute inside the trusted Kernel boundary, not a separate sandbox.
The current contract does not provide arbitrary FUNCTION dependency graphs or production certification.
Keep applicable [MPL terms](LICENSE-MPL) and [third-party notices](../README.md#licenses-and-third-party-notices).
