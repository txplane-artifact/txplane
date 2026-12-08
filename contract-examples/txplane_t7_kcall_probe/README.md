# Per-operation security binding fixture

Five entries trigger EVENT, OBJECT_CREATE, DELETE, TRANSFER and LOOKUP. They verify exact KCALL-ID
binding and that DENY on one ID cannot affect an unbound handler. Extended Stable V1 services use
FUNCTION modules. Delete/transfer first create a transaction-private object for a deterministic
single-root authorization path. The consumer must register the declared object type 7.

From this directory run `make`, then `make verify-bpa`. Real security/ledger acceptance remains with
the consuming Chain tests; artifact construction alone does not establish their PASS.

Consumers: [fixture checks](../../chain/txplane-chain/tests/security_hook_fixtures.rs) inspect the
packaged artifacts; [security profile tests](../../chain/txplane-chain/tests/security_hook_profile.rs)
exercise the Chain/Kernel policy path. Use the [security-hooks selector](../../scripts/made_script/README.md#inspect-the-schedule)
to inspect the scheduled verification jobs and their prerequisites.

[Run the T6–T8 stage and locate its case verdicts](../README.md#acceptance-fixtures).
