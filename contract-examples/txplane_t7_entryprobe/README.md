# Ordinary USER security-entry fixture

This project supplies observable entries, parameters, events and object views to Chain security-hook
acceptance. It is an independent current fixture, distinct from the typed SECURITY module project.

| EntryID | Entry | Observation |
| --- | --- | --- |
| 0 | public_noop | PUBLIC allow/deny, returns 0x7001 |
| 1 | root_only_noop | ROOT_ONLY, returns 0x7002 |
| 2 | caller_set_noop | CALLER_SET, returns 0x7003 |
| 3 | guarded_value(u32) | Parameter/range view, returns input |
| 4 | effect_probe(u32,u32) | Type-3 business event, returns 0x70E7 |
| 5 | capability_probe | Sender-provided actual object VIEW |
| 6 | grant_pair_probe(u32) | Two input slots for GrantShape denial |
| 7 | add_one(u32) | Saturating increment across a domain boundary |

[Source](modules/entryprobe/src/lib.rs) and [manifest](modules/entryprobe/Cargo.toml) own exact declarations.
`caller_set_noop` requires the combined fixture's `self::call_router` member and binding.
The effect event has topics `t7.entryprobe` and little-endian recipient/amount u32 payload.
`println!` emits a separate runtime event, so the total event count is not one business event.

From repository root:

```sh
make -C contract-examples/txplane_t7_entryprobe check
make -C contract-examples/txplane_t7_entryprobe verify-bpa
```

Output includes BPA plus member ELF/ABI/layout. [SECURITY artifacts](../../sdk-and-tools/security-modules/readme.md)
build separately and are not statically linked or removed by this project's clean target.
[Chain acceptance](../../chain/txplane-chain/tests/security_hook_profile.rs) deploys artifacts,
configures Profile/entry bindings and executes real Guest. ROOT_ONLY and KCALL_REQUEST rejection
are current paths. Use the [test guide](../../scripts/made_script/README.md#testing) for their actual
scope. A build is not an execution receipt; `make clean` removes generated output, not source inputs.

[Run the T6–T8 stage and locate its case verdicts](../README.md#acceptance-fixtures).
