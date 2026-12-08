# Same-domain direct call and cross-domain IPC

The three-member control fixture distinguishes two actual mechanisms:

- `trust_group_caller` and `direct_callee` share Domain 70. `direct_call` uses the deployment-frozen
  group link table and ordinary jalr to `direct_ping`. It must not allocate FrameID, switch MemoryView,
  derive a Grant or invoke CALL_ENTER.
- `ipc_callee` uses Domain 71. `ipc_call` uses its separate KCALL_CALL import, allocating a call Frame,
  switching MemoryView and invoking CALL_ENTER.

Caller GroupImportID 0 and CallImportID 0 are distinct namespaces, bound to `direct_callee`'s
GroupExportID 0 and `ipc_callee`'s EntryID 0 respectively. Build/verify from repository root with
`make -C contract-examples/txplane_t7_trust_group_pair verify-bpa`. Mechanism claims need the actual
execution checks, not only artifact verification.

Consumers: [fixture checks](../../chain/txplane-chain/tests/security_hook_fixtures.rs) inspect the
packaged artifacts; [security profile tests](../../chain/txplane-chain/tests/security_hook_profile.rs)
exercise the Chain/Kernel policy path. Use the [security-hooks selector](../../scripts/made_script/README.md#inspect-the-schedule)
to inspect the scheduled verification jobs and their prerequisites.

[Run the T6–T8 stage and locate its case verdicts](../README.md#acceptance-fixtures).
