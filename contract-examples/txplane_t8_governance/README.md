# Governance configuration and FUNCTION activation

This project builds two independent ordinary BPAs. `kernel_governance` reads artifact/capability/
proposal objects and writes KernelDomainConfig to schedule FUNCTION, SECURITY and Kernel updates.
`function_kcall_acceptance` calls an activated FUNCTION through constant KCALL 100 and checks results/
error propagation. Governance accepts no caller-supplied artifact/KCALL/height scalar overrides:
chain-created object views and entry-slot policies determine these values.

SDK `governance::schedule(Update::FunctionModule)` performs a real configuration write and emits an
audit event, not an event-only imitation. The member must declare `event_types=[8]`, matching
`governance::EVENT_TYPE`; omission rejects EVENT and rolls back the update. A typical entry is
`extend_function_module()` with table adapter `governance::with_object_inputs`. That adapter installs
four Kernel-projected views synchronously and restores scope afterward. Failure terminates execution.
No manual C declarations, pointer conversion or duplicate dispatcher is needed. Static SDK calls use
checked internal native implementations, not extra external ABI imports.

From repository root:

```bash
make -C contract-examples/txplane_t8_function_kcall check
make -C contract-examples/txplane_t8_governance check
./scripts/regression/regression.sh \
  --bpa contract-examples/txplane_t8_governance/out/txplane_function_kcall_acceptance.bpa \
  --module function_kcall_acceptance --function verify_known_pair \
  --function-module contract-examples/txplane_t8_function_kcall/out/merkle_verify.txar \
  --function-kcall-id 100
```

The complete governance probe needs a genuinely different current Stable V1/Suite 7-compatible
upgrade ELF, plus matching SECURITY artifact. Build a distinct Kernel release as described in the
[Chain recipe](../../chain/README.md#function-binding-and-governed-activation); do not copy/relabel an ELF.

```bash
make -C contract-examples/txplane_t7_entryprobe_v2/security-modules check-stable
./scripts/regression/regression.sh \
  --contract contract-examples/txplane_t8_governance \
  --module kernel_governance --function extend_function_module \
  --function-module contract-examples/txplane_t8_function_kcall/out/merkle_verify.txar \
  --function-kcall-id 100 \
  --security-module contract-examples/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_deny_stable.txar \
  --kernel-upgrade "${KERNEL_UPGRADE_ELF:?set distinct current upgrade ELF}" \
  --governance-probe
```

The probe covers unauthorized capability, ABI incompatibility, three valid updates, persisted version
and activation barriers. Repository SDK regression builds its Kernel pair separately from the default
ELF; authoritative combined acceptance uses `vm/scripts/e2e-txplane-t6-t8.sh`.
`--governance-entry-selectable` selects its entry variant. For FUNCTION request hooks select the
same directory's `kcall_function_guard.txar` and `--security-hook kcall-request --security-kcall-id 100`.
Its borrowed-facts SECURITY ABI 4 is required; the built-in KCALL test's ABI 3 artifact is not interchangeable.
