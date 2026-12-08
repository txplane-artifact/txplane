# Cross-frame object lifecycle acceptance

This independent A/B/C guest supplies semantic admission; performance uses
`txplane_execution_organization`. A receives 1,000 Coin and grants B RW access to split 250. B returns
new 250 and original 750 references. A reads both, lends the new Coin to C and transfers the original
linearly. C merges/deletes the original and returns the new Coin. A verifies 1,000, the complete UID
and private canary. The new Coin remains owned by creator B: Frame Grants carry no ownership.

Scenario 0 succeeds. Scenarios 1–6 fail after B creates, through panic, OOG, fault, invalid return
reference, reserved fields or RO write; 7–9 fail after merge through consumed UID, panic or stale View.
Scenario 10 emits declared type-15 event after CREATE/DELETE; always-enabled TX_EFFECT_CHECK
`cost_guard` rejects it.

Build all three modules with shared `module_artifacts.mk` and the runner's `prepare_guest`, packing
in A/B/C order. The Chain's `--execution-lifecycle-sequence REQUEST NEW-OUTPUT` records complete
persistent state, receipts, fees and resources. [the lifecycle runner](../../experiments/support/runner/e07_g7_lifecycle.py)
independently verifies success and failure. Zero process exit alone is insufficient. Observers belong
only to explicit diagnostic builds; the four formal strategy features reject that instrumentation.

Choose `E07-G7` in the [experiment group index](../../experiments/e07-conditional-sharing/README.md#choose-a-group)
for collection and result navigation. This fixture supplies the semantic checks within that study.
