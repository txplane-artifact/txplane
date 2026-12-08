# TxPlane architecture and execution boundaries

TxPlane is a research prototype. The Chain owns persistent ledger authority, the Kernel mediates
transaction-local control and object authorization, and the VM executes both Kernel and contracts.
The current protocol is [Stable ABI V1](../../common/txplane_abi/src/protocol/stable_v1/mod.rs),
with machine compatibility ID `7`. This ID, protocol families, module entry ABIs, address Profiles
and Kernel releases identify different contracts. See the [release lock](../../common/txplane_abi/releases/stable-v1/abi-lock.toml)
for the actual candidate state; a document is not a freeze or execution certificate.

## Follow one transaction

Consider the [Fib(10) example](../../chain/README.md#deploy-and-invoke-fib), whose contract has
already been deployed. The invocation requests one entry with argument `10` and returns `55`.

1. **Submit.** The Chain receives the invocation and resolves its deployment, entry, inputs and
   configuration at the execution height. The Runner owns the ledger state and transaction queue.
2. **Load.** The Chain adapter prepares a validated execution image and Profile: the selected Kernel,
   contract code, bindings and resource limits. The VM creates a transaction session and makes those
   inputs available to the Kernel. Reused code still needs a valid identity and current permissions.
3. **Admit and call.** The Kernel checks the entry and arguments, creates the root call context and
   runs applicable entry policies before transferring control to USER code. The contract executes
   as RV32 instructions in the VM; calls to Kernel services use KCALL. Kernel requests Host services
   through HCALL.
4. **Return and check effects.** Fib returns the encoded value `37000000`. The Kernel validates the
   return and gathers any object/event effects. Applicable `TX_EFFECT_CHECK` policies run before
   successful effects are staged. A child call returning does not commit a transaction.
5. **Commit or reject.** The Chain validates the execution result and staged material, completes
   session cleanup and final checks, and atomically commits accepted ledger changes. Rejected
   execution discards business effects; executed work may still incur fees.

For calls between protection domains, the Kernel creates a new **Frame** (call identity) and uses
a **Slot** (active execution space). A **Grant** gives a call scoped rights to an object; a
**MemoryView** exposes the corresponding permitted memory. Same-domain direct calls share the
protection domain and do not create a cross-domain Frame.

## System structure and implementation

![Chain, Kernel, VM and contract execution boundaries](diagrams/stable-v1-module-interactions.svg)

The Runner constructs execution inputs, configuration snapshots and preloaded material. The adapter
derives the Profile and supplies `Arc<ValidatedStableRuntimeImage>` to the VM. It checks configuration
provenance and active content at the target height even on a cache hit. An unchanged version may
share a validated image; a version rebind updates and validates its Profile.

Kernel and contracts execute as RV32 code. Contracts request Kernel operations with KCALL; Kernel
requests VM/Host services with HCALL. FUNCTION, POLICY and SECURITY modules run inside the admitted
execution boundary; they are not separate off-chain services. A static USER library gains no authority.

LedgerBridge reads staged bytes and checks Grant, Frame and dirty-set evidence. It does not commit
the ledger. After result materialization, session cleanup and final checks, the Runner performs an
atomic ledger commit. Failed business effects are discarded; executed transactions may still incur fees.

## Sources and reading order

- [Chain adapter](../../chain/txplane-chain/src/vm/backends/txplane_rv32/adapter.rs),
  [runtime identity](../../chain/txplane-chain/src/vm/backends/txplane_rv32/execution_image.rs),
  [effect bridge](../../chain/txplane-chain/src/vm/backends/txplane_rv32/ledger_bridge.rs)
  and [Runner finalization](../../chain/txplane-chain/src/chain/runner.rs).
- [Component specifications](../specification/README.md): mechanisms, interfaces, budgets and limitations.
- [Chain](../../chain/README.md), [Kernel](../../kernel/README.md), [VM](../../vm/README.md)
  and [SDK/toolchain](../../sdk-and-tools/README.md): build and execution recipes.
- [Testing](../../scripts/made_script/README.md#testing): functional and full acceptance boundaries.

Use Host, VM, Kernel, SDK and contract artifacts from matching source inputs. Never change an ABI
label to bypass identity or integrity rejection. Protocol changes require producer and consumer
verification of source digests, wire manifests and vectors. A source archive can verify the
[release assets](../../common/txplane_abi/releases/stable-v1/README.md) without an older checkout:

```sh
python3 -B common/txplane_abi/tests/stable_release.py --self-test
```

A successful build, component check, functional run and full acceptance establish different things.
Use the evidence and final summary from the declared run to describe its scope.
