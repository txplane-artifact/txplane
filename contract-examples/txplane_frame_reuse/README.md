# Real Guest frame-reuse capacity workload

This RV32 project uses production metadata, BPA deployment, cross-domain KCALL, RETURN and commit.
Its three members remain separate protection domains; cross-contract calls are not static links.

| root_a::run argument | Call graph | Nonroot calls / active depth including root |
| --- | --- | --- |
| 1 / 8 / 64 | A sequentially calls B and waits for each return | 1/8/64; depth 2 |
| 3 | A→B return, A→C return, A→B return | 3; depth 2 |
| 4 | A→B→C→B, then unwind | 3; depth 4 |

Each B/C activation performs volatile operations on 16 page-aligned `G5_PRIVATE_DATA` business pages:
read template values at first/last positions, write first value `0xa5000000 ^ page_index`, read it back.
The template is `0x13579bdf`; children return a wrapping sum and A accumulates it independently.
SDK, stack and envelope pages are additional actual Slot costs, not part of those 16 business pages.

There are no business object imports or manufactured per-call Grants/policies. The capacity probe
uses one governance-bound system TX_EFFECT_CHECK allow module, retaining mandatory checks without
consuming per-frame entry-policy history. It is not an effect-attribution/denial sample.
`experiments/support/runner/e07_g5_p0.py` drives the existing workload-sequence interface. Prepare into
a fresh directory; changed artifacts/paths require explicitly registered matching budget/provenance,
not substitution for another batch. See [validation](../../experiments/e07-conditional-sharing/README.md#guide-experiments-e07-conditional-sharing-cases-lifetime-decoupling-validation).
This project supplies no retain-backing implementation, TPS result or memory-complexity conclusion.
