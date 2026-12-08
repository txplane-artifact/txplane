# Source scope of governed semantic addition

The table compares the actual Merkle FUNCTION addition and CALL_ENTER SECURITY binding with two
unimplemented structural counterfactuals (opcode and native Host ABI). CSV/Markdown/JSON share one
cell structure and source IDs. A structural source draft is not a new execution implementation or
performance result.

## Export and move

Use the pinned Python from repository root and a new ignored output directory. Source draft needs
no E05 raw, R13 or performance resampling. Evidence binding requires FUNC and SEC both to pass their
own frozen native oracle, retaining original failed material and identities:

```sh
python3 -B experiments/support/runner/e05_scope.py export \
  --output experiments/results/E05-rq5/rq5-source-NEW

python3 -B experiments/support/runner/e05_scope.py export \
  --run experiments/results/E05/paper/e05-paper-NEW \
  --output experiments/results/E05-rq5/rq5-evidence-NEW

python3 -B MOVED/replay/experiments/support/runner/e05_scope.py verify MOVED
```

The moved package verifies from its own replay tools without original checkout, Git or design repository.
Export writes rq5.md/csv/json, structural.json, reviewed-sources.json, source inventory/patch,
method/context, replay tools and seal. Optional e05/ and cloc are present only when actually supplied.
Each cell carries provenance; physical file lines, SLOC and functional change scope are different metrics.

SOURCE_DRAFT means source review only. EVIDENCE_BOUND means frozen execution verification and separately
recorded module/boundary/source/dirty/artifact identities match the table. Incomplete/tampered/failing
input rejects; it does not silently downgrade to success. reviewed-sources.json is a reviewed semantic
boundary lock; code changes require re-review and separately versioned updates, never automatic hash
refresh to accept new wording.

Offline verify rederives the table and checks every sealed byte. Edited CSV, removed raw, module or
source changes and swapped configuration reject even if the inventory is recomputed. The source draft
cannot invent absent runtime/measurement fields: keep NOT_SUPPLIED.

## Module counts and final current-source binding

Formal example SLOC uses cloc2.04 on E05's own frozen Merkle and SECURITY source bytes, including
fault probes, excluding whitespace/comments. Freeze the exact tool for portable recomputation.
A final --paper-base binds the approved current release source, clean full three-seed E05 and actual
FUNC/SEC receipts; it does not select an old source version for compatibility. Set the actual approved
PAPER_BASE when using that final mode:

```sh
python3 -B experiments/support/runner/e05_scope.py export \
  --paper-base FULL_PAPER_BASE_SHA \
  --run experiments/results/E05/paper/e05-final-NEW \
  --cloc /path/to/cloc-2.04 \
  --output experiments/results/E05-rq5/rq5-final-NEW
```

The structural comparison explains coupling to existing Kernel/ABI/governance/loader infrastructure.
It does not establish zero engineering cost, arbitrary semantics without Host support, faster
development, stronger security or performance. USER-callable versus Kernel-only Host extensions
have different authority and remain separate comparison scopes.

## Current method input

The RQ5 method contract is the sealed `method.json` produced by
[`e05_scope.py`](../../support/runner/e05_scope.py). Verification rejects a changed method payload
even if the delivery inventory is re-signed. This changes current exports and their frozen verifier;
it does not rewrite any archived measurement.
