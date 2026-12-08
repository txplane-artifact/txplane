# Capacity-boundary artifact fixtures

This independent contract project uses the current SDK, entry/group declarations, CallImports and
BPA format. It is not a chain capacity adapter or execution engine. Loaded-member and merged-entry
limits are 64 each. The small 8/9-member and 16/17-entry cases below are all expected to fit.

| Scenario | BPA / root | Expected members / external entries | Expected return |
| --- | --- | --- | --- |
| `members-small-8` | members_8.bpa / members_8::run | 8 / 8 | 28 plus result event |
| `members-small-9` | members_9.bpa / members_9::run | 9 / 9 | 29 plus result event |
| `entries-small-16` | entries_16.bpa / entries_8::run | 2 / 16 | 40 plus result event |
| `entries-small-17` | entries_17.bpa / entries_9::run | 2 / 17 | 40 plus result event |
| `recursive-group-hole` | group_hole.bpa / group_root::run | 4 / 2, from five BPA members | 43 plus result event |

Counts and outcomes are handoff expectations, not observed runtime loads. Every BPA should pack and
verify; never truncate an oversized invocation closure to make it pass. Other admission rules still apply.
Members roots share local domain 80 with fixed indices 0/1; maximum nesting is three. Spare entries
are real callable entries, not fabricated ABI rows.

The hole case has domain-local root[0] → worker[1] → tail[3], unreferenced unused[2], plus a
cross-domain CallImport to leaf_1. Worker/tail have group exports but zero external entries; they
still consume member capacity. Preserve indices and directory holes. Local domain 70/80 declarations
are not final runtime DomainIDs; same domain alone does not add an unreferenced member to the closure.

## Build and verify

From the repository root with prepared pinned tools and offline dependencies:

```sh
make -C contract-examples/txplane_capacity_boundaries verify-bpa
python3 -B scripts/regression/regression-capacity-contracts.py --offline --skip-build
```

Alternatively omit `--skip-build` to build and test. Module order is build → strip → metadata →
check → pack; each reused member builds once per BPA round. `handoff.json` declares roots, parameters,
members, entry totals, outcomes and events. `out/handoff-report.json` checks embedded ELF/ABI identities,
symbols, EntryIDs, indices and BPA-local dependencies. It does not resolve ledger/cross-BPA/Profile
closures, predict domain footprint or execute business code.

The regression rejects missing/extra members, omitted zero-entry members, wrong root/arguments/counts,
wrong expected rejection, absent events, duplicates, unknown fields, damaged/missing BPA and
nondeterministic reports. A negative must match both nonzero exit and the precise error.
Reports must not overwrite input/alias paths or use symlinks/hardlinks. A safe-path validation failure
writes FAIL; malformed input/unsafe output can leave an older file. Only this invocation's exit 0
permits using its successful report. See [report safety](../../sdk-and-tools/tools/source/rust_bpa_pack/README.md#report-output-safety).

## Actual Chain/VM handoff

Execution remains NOT_RUN until the consumer records current observations:

1. Record BPA/ELF/ABI digests, actual deployment PackageIDs and matching Kernel/Profile.
2. Construct each declared root call using real ledger policies, budgets and authorization.
3. Observe the complete loaded member set and merged entry table at actual construction/load stages.
   A deployment/linker failure is not expected transaction capacity rejection.
4. For all five positive cases, record terminal, return and result event. These small cases cannot
   replace actual 64/65 capacity-boundary execution.
5. Verify both group hops, the cross-domain hop, zero-entry accounting, absent unused[2] and retained index[3].
6. Separately collect cold/warm, failed-publication, replay and budget evidence where claimed.

Bind every result to scenario, current artifacts, source-input identity, Kernel/Profile, command,
exit status and raw receipt/load evidence. Artifact PASS does not sign off downstream execution.
