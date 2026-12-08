# Experiment, claim and evidence registries

experiments.toml registers current experiment/case paths. Each experiment.toml supplies defaults;
case.toml declares question, primary claim, unique variable, baseline, oracle and inputs/commands.
`./experiments/run.sh list` shows registration, not execution success. Each batch's native receipt
owns completion, scope and missing obligations: [receipt index](../CURRENT-PROTOCOL.md#evidence-layers-and-receipt-locations).

E01/E02 freeze local contract/plan and independent-oracle digests on prepare. Current validation
checks their source inputs; frozen originals retain their own bytes and no old-source compatibility
route is added. Minimal native evidence is digest checked; its original path metadata is not a public
download substitute. Use [publication inputs](../publication/README.md) for declared redraw closure.

claims/evidence/techniques/scores.yaml use JSON syntax, a YAML1.2 subset readable by Python json.
Keep schema_version1 and object roots. Claims C1/C2 are hard gates; C3 depends onC2, C4 onC1/C2,
P1-Cost onC2 and P1-Share onC1/C2; aggregate parents gain no duplicated credit. EA-case atoms differ
from shared GATE records. Source identity identifies scaffolding/provenance, not a passed mechanism.
Scores remain null/not-evaluated until actual qualified evidence, never fixture/directory existence.
Scientific cases need one primary_claim and resolvable nonempty required_evidence. Gate/background
still need independent oracle and explicit unsupported conclusions.

## Reviewer key

| Identifier | Meaning | Where to inspect it |
| --- | --- | --- |
| H0 | Engineering gate for termination, fault handling and recovery | [E01](../e01-functional/README.md) |
| C1 / C2 | Research claims about unified object authority across ledger layouts / complete mediation and one successful effect exit in a closed world | [E02](../e02-authorization/README.md) / [E04](../e04-control-security/README.md) |
| C3 / C4 | Governed evolution of semantics / deterministic composition of selected modules | [E05](../e05-composition-evolution/README.md) |
| P1-Cost / H5 | Claim about explaining costs and conditional optimizations / measurement qualification required for cost evidence | [E06](../e06-cost-breakdown/README.md) and [E07](../e07-conditional-sharing/README.md) |
| H6-S | Gate for semantic consistency across applicable execution and observation conditions | [E08](../e08-consistency/README.md) |
| R06 | Experiment protocol for the seven architecture studies | [E07 group guide](../e07-conditional-sharing/README.md#choose-a-group) |
| T9 / Suite 7 | Serial-callback acceptance stage / numeric identity of the Stable V1 ABI | [T9 fixture](../../contract-examples/txplane_t9_serial_callback/README.md) and [ABI specification](../../docs/integration/stable-abi-v1.md) |

The identifiers above name claims, checks and protocols. Use the [figure and table index](../support/plot/README.md#figure-and-table-lookup) to find a result by experiment title or panel topic.

## Final source and per-claim assertions

Set RELEASE_ID to the approved new release identifier and PAPER_BASE to the actual approved current
source identity, then initialize its immutable source binding:

```sh
./experiments/run.sh release init "$RELEASE_ID" --paper-base "$PAPER_BASE"
```

Repeated same-ID/same-source initialization is retryable. A development index may retain paper_base=null;
formal current entries must match the approved clean source. Each reported result references an
actual indexed run, exact input/acceptance file digest, selector and required value. Report kind is
formal-performance, comparison, diagnostic, reproduction or functional. Missing engineering/clock/
statistical qualification keeps a formal claim NOT_VERIFIED even when comparison data is usable.
Current application-fit/PGO studies use their own coverage/service/holdout receipts, not a retired
continuous-TPS template. Governed addition and composition separately reference their actual native
cases; they do not establish all C1–C4 obligations.

## Cost/share dependency logic

Cost requires E03/E06 and six cost-related architecture atoms (eight total); share requires E06 plus
actual authorized object transport. Cost does not absorb G2/share or inherit C1 by accident. Local
H5 obligations do not recursively require their own science-qualified parent: keep raw/local gates
separate to avoid circular eligibility. Shared evidence is counted once.

Consistency defaults to A/B; history/profile adds its gate, and probe/count/trace questions add D.
False conditions require a scoped reason; off-only D exclusion requires off_only_no_probe_question.
Missing/unknown conditions remain required-or-pending and block applicability. A stronger atom condition
cannot be weakened by a lane default. A local scoped pass, planned atom or design identity is not
an executable route or scientific credit. Preserve fixed required sets and native binding checks.

## Readonly validation

```sh
python3 -B experiments/manifests/validate.py
python3 -B -m unittest discover -s experiments/manifests/tests -v
python3.11 -B experiments/support/runner/main.py list E07
```

The default check (also available as `--registry-only`) reads the four versioned YAML registries.
It verifies their digests, dependency cycles, roles, cost/share boundaries and conditional gates.
`g5_own_complete` describes the scope recorded in the registry. `g5_bindings: NOT_CHECKED` means
the current-source path does not re-audit retired historical sealed packages. A new run records its
own measurements and verdicts under the batch root (JSON/CSV receipts), not by parsing in-tree
acceptance markdown or archived experiment reports.

`--verify-historical` is retired for the current-source registry: sealed G3/G5 acceptance markdown
and archive digests are no longer required in the live tree, and missing those files must not fail
new experiment judgment. Retired October-2026 G5 P5/formal diagnostic runners are not part of the
current-source tree; E07-G5 collection uses `e07_r06` / `e07_g5_current` and batch receipts only.
