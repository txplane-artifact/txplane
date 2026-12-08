# Effect attribution after frame-slot reuse

Independent correctness guest; root argument `3` is the only implemented scene.
The graph is A→B(write_old, entry 1), return; A→C, return; A→B(entry 0), return.
Each nonroot activation performs the original 16 private-page touches. A imports
one 4096-byte logical-RW object defined by B (local type 1), and passes its real Grant only to the first B. A has physical R, B has RW. That old
Frame increments the first word by `0x47550001` and emits `old-frame-effect`.
After the B Slot has been reused, A creates/transfers its own type 7 `G5-root-after-reuse` and
emits `root-after-reuse`.

The governance-bound `g5_lineage_guard` checks all four returned Frame rows, the
same-contract/different-entry old and later B, the ordinary UPDATE epochs
`[(1,1)]`, and the old/root event sources. The fresh-ledger BPA packs B before A;
their registered types are `0x80000000` and `0x80000001`. Configuration 1 allows;
configuration 0 rejects with 77. Invalid historical material is rejected with
79. Both configurations use the same ELF and a single final system binding.
The independent host oracle additionally checks candidate bytes, retired
physical object writes, real Slot/backing reuse, ledger atomicity and Gas/Fee.

Root no longer produces writable epochs for B's type. Only the first B actually
writes the imported word. Both backing arms retain the same four-frame topology.
Historical native policy tests use the real final input in `Depth2-N3-D2-input.hex`, taken
from the earlier P3 event-count engineering control. Its old types and three-epoch
rule are explicit historical unit-test inputs, never the current policy's runtime rule. Tests never dereference its
RV32 configuration address. Real configuration/decision checks run in RV32.

From the repository root, build the current Kernel, guest, policy and two count
drivers, then execute and independently verify all four policy/decision pairs.

```sh
runner=experiments/support/runner/e07_g5_p3.py
python3 -B "$runner" prepare --output target/Depth2-N3-D2-build
python3 -B "$runner" run --build target/Depth2-N3-D2-build --output target/Depth2-N3-D2-run
python3 -B "$runner" verify --output target/Depth2-N3-D2-run
```

Each pair repeats the same call on one ledger and Factory. Both this entry and
R06 check that deployment registers B and A and that the resulting configuration
holds across both calls. The v3 run records its build's Grant snapshot format
and budget. Archived v1/v2 runs retain their frozen P0 budget for verification.

To apply the R06 effect checks to the same four receipts, run this from the
repository root after the standalone verification.

```sh
TXPLANE_TEST_R06_G5_RUN="$PWD/target/Depth2-N3-D2-run" \
PYTHONPATH=scripts:experiments/support/runner:experiments/support/runner/tests \
python3 -B -m unittest test_e07_r06.CurrentContractTests.test_current_g5_final_denial_has_no_commit_snapshot_but_keeps_full_effect_oracle
```
