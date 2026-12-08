# Component specifications

This release uses Stable ABI V1. The [release lock](../../common/txplane_abi/releases/stable-v1/abi-lock.toml)
records its acceptance state; editing documentation does not change that state.

| Component | Entry | Specification |
| --- | --- | --- |
| Chain | [Chain](../../chain/README.md) | [Execution, deployment and ledger](chain.md) |
| Kernel | [Kernel](../../kernel/README.md) | [Authorization and isolation](kernel.md) |
| VM | [VM](../../vm/README.md) | [Execution and memory backends](vm.md) |
| Toolchain | [SDK](../../sdk-and-tools/README.md) | [Metadata and contract builds](toolchain.md) |

The [Stable ABI architecture](../integration/stable-abi-v1.md) explains component interactions.
Wire layouts and validators are defined by [the shared ABI](../../common/txplane_abi/src/lib.rs).
Frame is a call-history identity, Slot is an active execution space, Domain is a protection domain,
and a member is a deployed artifact. A VM session serves one transaction. Publishing, binding,
activation and execution are distinct steps. Shared object backing does not imply additional ledger types.

## Who can write after a cross-domain call?

In the E02 successor case, the caller transfers the object to domain B. The [Kernel](kernel.md#authorization-and-object-plane-invariants) checks the active frame and the granted rights. The [VM](vm.md#control-memory-and-accounting-invariants) enforces the resulting memory permissions while B runs. B resumes with write authority, writes 42 and delivers the object. The [Chain](chain.md#preflight-simulation-and-commit) validates the staged effects before committing them. In the rejected-loan case, a read-only call after delivery ends in `UserError`; the oracle checks restoration of business state and accounts for fees separately. [Run both E02 cases and inspect their records](../../README.md#run-one-transaction).

Use [testing](../../scripts/made_script/README.md#testing) to select verification scopes and [maintenance](../maintenance.md) when changing
interfaces or paths. Component checks, functional acceptance, performance evidence and release approval
are separate results. Required commands must work from the delivered source without an internal design checkout.

The [configuration guide](toolchain.md#guide-docs-configuration) defines project inputs, overrides, component projections
and build identities. [Artifact reuse](../../sdk-and-tools/crates/BUILD.md#guide-docs-artifact-reuse) separates input applicability from output integrity.
