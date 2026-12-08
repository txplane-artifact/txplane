# Independent control/security scheduling and reuse

This scope uses e04-only, separate from the main E01–E03/E05–E10 plan. It shares the
[scheduler](CURRENT-PROTOCOL.md), [build rules](CURRENT-PROTOCOL.md)
and [native unit barriers](CURRENT-PROTOCOL.md); it introduces no new
scheduler, oracle, smaller denominator or changed ablation order.

## Decide actual work before scheduling

| Node | Work and prerequisites | Resource boundary |
| --- | --- | --- |
| e04-reuse | Complete applicable original batch, verifier and current consumer applicability | Up to four postprocessing CPUs; may run sealed test executables, no new business sampling |
| e04-prepare | Missing artifact/input/PATH-MIR/targeted preparation after reuse lookup | Up to four jobs/compiler; keep native serial dependencies |
| e04-strict | Verify/bind complete applicable strict receipt; run missing work only | Separate budget; use control_strict.verify_build first |
| e04-run | H0/FAMILY/normal/four safe-unsafe-restored/history/science after preparation and strict binding | Native composite includes supplemental builds; at most four build workers ×four jobs, four single-core functional workers |
| e04-verify | Collect/independently verify/seal all child evidence | Up to four postprocessing CPUs; raw, not a top-level PASS label |

Applicable existing batches select reuse only. New work selects prepare/strict/run/verify with actual
IDs/paths/commands; never run top-level all twice against one batch. Plans and resource JSON record
resource_scope and reject mixing main/e04-only proposals or topology/qualification. Functional
parallelism is not timing-interference qualification; a separate performance claim needs its own protocol.

## Artifact and evidence checks

Safe and each mutant Host/Kernel cache key includes actual source dependencies, tools/options/backend,
component role, overlay and compiler wrapper. A Kernel-only change does not unconditionally rebuild
Host. Each variant has independent overlays/targets/temp/logs; preserve shared cache and activity locks.
Build parallelism does not reorder the four experiments' safe→unsafe→restored native sequence.
Original logs/production identity stay original; new reuse.json records the current consumer decision.
README/report/output path or Git identity alone does not trigger compilation.

Check Guest/BPA/TXAR flavor, binding, ModuleID, layout, entries and all bytes; do not mix mandatory/
selected or differently missing guards. PATH/MIR/scanner reuse needs full actual source/MIR evidence,
not a graph summary. Reuse targeted/FAMILY tests with their definitions, binaries and raw logs.
H0/normal/history/science requires matching vectors/prior state/seeds/probes/bindings and complete
receipts. All unsafe controls need every arm, seed and setup, not a safe-only PASS.
Strict evidence must include complete child stages and actual clean/final source/artifacts/backend.
Final local evidence retains all 399 targets and supplements. Actual owner/process/lock release
must be observed; do not rewrite old owners or fabricate liveness.

Build hit, raw applicability and final experiment success are separate decisions. Changes to workload,
test meaning, oracle, seed, protocol or statistical rule require explicit affected obligations.
No renamed old sampling, denominator reduction, deleted failure or retry-until-PASS. Incomplete native
auto-discovery is a tool limitation, not proof that all prior artifacts became invalid. Preserve
required real directories; do not use a symlink to bypass a native receipt check.

## Inspect a plan and applicability

Set META to a new writable metadata root, E04_ORIGINAL to the complete original batch and ROOT to
the actual clean consumer checkout. These commands inspect/freeze; they do not collect new experiments:

```bash
python3 -B experiments/support/runner/campaign_recommend.py \
  --scope e04-only --strategy inner-first --output "$META/e04-resources"

python3 -B experiments/support/runner/branch_campaign.py \
  --inspect-plan --plan "$META/e04-commands.json" \
  --resource-proposal "$META/e04-resources/resource-proposal.json" \
  --output "$META/e04-plan"
```

```bash
python3 -B experiments/support/runner/acceptance_reuse.py \
  --bundle "$E04_ORIGINAL/build" --source "$ROOT" --scope E04 \
  --output "$META/e04-applicability.json"
```

Verify full original child evidence after the applicability record. Each reuse decision records
source/destination/content identities, tools/options, verifier outcome, consumer and invalidation
reason. Record actual build/reuse/copy/execution/verification CPU allocations and times separately.
The native run may still contain supplementary builds; a 16-core ceiling is not proof of constant
16-core use or speedup. [Storage/caches](CURRENT-PROTOCOL.md).
