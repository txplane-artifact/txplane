# Typed and borrowed SECURITY artifact fixtures

Ordinary contracts use txplane-runtime; independent Rust SECURITY modules use txplane-security-sdk.
The separate ordinary entry-probe fixture remains a distinct consumer. Visibility, caller sets,
bindings and configuration come from the member manifest, not function names. The tools generate
ContractManifest/EntryMetadataBundle; configuration is supplied as admitted readonly bytes.

## Ordinary entries and guards

The USER member provides public_noop, root_only_noop, caller_set_noop, guarded_value(u32) and
effect_probe(u32,u32), dispatched through txplane_domain_entry!.

| Guard | ModuleID | Hook / behavior |
| --- | --- | --- |
| decision_guard_allow | 16 | CALL_ENTER → ALLOW |
| decision_guard_deny | 17 | CALL_ENTER → DENY 77 |
| cross_domain_guard | 21 | CALL_ENTER root source u32::MAX allows; otherwise DENY 78 |
| argument_constraint_guard | 18 | CALL_ENTER inclusive min/max; exactly eight little-endian configuration bytes |
| effect_commitment_guard | 19 | TX_EFFECT_CHECK maximum event count; exactly four configuration bytes |
| kcall_request_guard | 20 | KCALL_REQUEST ID/maximum length, exactly eight configuration bytes, no candidate |

Handlers return typed::allow/deny; typed_security_module! checks canonical decision/error combinations.
Missing/truncated/trailing configuration, wrong event, bad reference/header or malformed output fails
closed without partial output. The SDK bounds-checks typed projections. kcall_abi_ref is relative
to metadata base, not an arbitrary input offset. KCALL guards are separately bound artifacts, not
automatic CALL_ENTER bindings; not every operation supplies candidate facts.

All modules use the common build.rs and origin-zero RV32IM PIC ET_DYN linker layout with no writable
PT_LOAD or dynamic relocation. DYN in the ELF header alone does not prove loadability.
`decision_guard_deny_stable` uses ModuleID 33/error 0x8303 for governance; profile-error changes the
error selection, not the invocation ABI. `kcall_function_guard` explicitly uses borrowed-function/ABI4
for FUNCTION KCALL_REQUEST and validates the 24-byte ABI descriptor, ID, lengths, configuration and
required facts, rejecting even an explicitly empty candidate fact. ABI3 and ABI4 artifacts cannot interchange.

## Build, inspect and execute

From repository root with the matching pinned tools:

```bash
make -C contract-examples/txplane_t7_entryprobe_v2 check
make -C contract-examples/txplane_t7_entryprobe_v2/security-modules check-execution
make -C contract-examples/txplane_t7_entryprobe_v2/security-modules check-stable
```

Default module output includes six typed guards plus the borrowed FUNCTION guard. The top-level
Make copies five typed guards to out/; cross_domain_guard and the borrowed guard remain in
security-modules/out/. check-stable builds/verifies the governance guard and borrowed FUNCTION guard.
Freshness uses Cargo input identity; unchanged ELF bytes are retained, and TXAR repacks only for
changed ELF/packer or missing output. Verification still runs every invocation.

check-execution drives actual RV32 guard ELFs through the existing VM instruction interface. It checks
range endpoints/u32::MAX, malformed config/offsets, KCALL facts and FUNCTION candidate rejection,
effect bounds and no output on bad header. This is component execution, not a deployed Chain transaction
or proof of binding/activation/hook dispatch. The following real-guard regression must commit for
allow and reject with code 77 for deny:

```bash
./scripts/regression/regression.sh --contract contract-examples/txplane_fib_entry \
  --module fib --function fib_boot \
  --security-module contract-examples/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_allow.txar

./scripts/regression/regression.sh --contract contract-examples/txplane_fib_entry \
  --module fib --function fib_boot \
  --security-module contract-examples/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_deny.txar \
  --expect-rejected --expect-failure-code 77
```

See [joint acceptance](../../scripts/made_script/README.md#testing) for the complete current scope.
Metadata/build checks do not exhaust all entries, caller combinations or effects.
