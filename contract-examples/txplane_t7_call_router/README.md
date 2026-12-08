# Cross-domain call router fixture

The BPA packages CallRouter and EntryProbe but preserves their distinct protection domains.
Eight frozen Stable V1 CallImportIDs bind cross-domain calls to `self::entryprobe`; common packaging
provides atomic verifiable binding, not shared-domain authority.

Entries exercise PUBLIC, ROOT_ONLY, CALLER_SET, parameter constraints and effect calls.
`call_caller_set` carries an intentionally untrusted claimed_caller to prove payload cannot replace
Kernel caller identity. `call_public_twice` and `call_add_one` probe cache equivalence and failed-transaction behavior.
From this directory, build with `make` and verify with `make verify-bpa`.

The special nonempty-then-empty CALL branch for `call_capability(0x212)` is enabled explicitly with
`make CALL_ROUTER_ACCEPTANCE=1 verify-bpa`. It selects `call-args-acceptance` only for this member;
entry/import IDs remain unchanged. The acceptance driver selects it explicitly; custom tests must too.
CARGO_FLAGS participate in module-reuse identity, so returning to ordinary build rechecks artifacts.
Record actual BPA digest and build configuration. This is a USER fixture branch, not a Kernel branch
or a path executed by the minimal Fib example.

[Run the T6–T8 stage and locate its case verdicts](../README.md#acceptance-fixtures).
