# Object effects and atomic rejection

Entries `create_object`, `update_object`, `delete_object`, `transfer_object` and `mixed_effects`
use actual object KCALLs and Grant-derived VIEWs to test TX_EFFECT_CHECK, WriteScopeGuard,
EffectCommitmentGuard and atomic DENY rollback. Register type7 in the test chain's object catalog.

`update_object` initializes then overwrites the same transaction-private VIEW: final CREATE material
must contain only the new value. Persistent preexisting-object UPDATE requires a separate deployed
input-slot test; this fixture does not substitute for it.

From repository root, run `make -C contract-examples/txplane_t7_object_effect_probe verify-bpa`.
BPA validation alone is not the policy/rollback execution receipt.

Consumers: [fixture checks](../../chain/txplane-chain/tests/security_hook_fixtures.rs) inspect the
packaged artifacts; [security profile tests](../../chain/txplane-chain/tests/security_hook_profile.rs)
exercise the Chain/Kernel policy path. Use the [security-hooks selector](../../scripts/made_script/README.md#inspect-the-schedule)
to inspect the scheduled verification jobs and their prerequisites.

[Run the T6–T8 stage and locate its case verdicts](../README.md#acceptance-fixtures).
