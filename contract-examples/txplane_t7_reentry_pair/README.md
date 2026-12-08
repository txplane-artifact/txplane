# Cross-domain reentry fixture

`reentry_a` uses Domain 31 and `reentry_b` Domain 32. Frozen CallImports form
`A.start -> B.bounce -> A.start`; depth>1 alternates further. Tests use this topology for NoReentry,
ancestor-frame checks, rejection before candidate Frame publication and callback policy.
Both members are packed into `txplane_t7_reentry_pair.bpa` for this scene only.

From repository root, run `make -C contract-examples/txplane_t7_reentry_pair verify-bpa`.
Actual Kernel/VM policy execution is separate from successful packaging.

Consumers: [fixture checks](../../chain/txplane-chain/tests/security_hook_fixtures.rs) inspect the
packaged artifacts; [security profile tests](../../chain/txplane-chain/tests/security_hook_profile.rs)
exercise the Chain/Kernel policy path. Use the [security-hooks selector](../../scripts/made_script/README.md#inspect-the-schedule)
to inspect the scheduled verification jobs and their prerequisites.

[Run the T6–T8 stage and locate its case verdicts](../README.md#acceptance-fixtures).
