# Host measurement v2: sequence identity and observations

This records current Stable ABI V1 experiment builds, real execution and observations, not a new
Guest wire. The shared Chain workloads library performs deployment, Profile setup, dynamic calls,
canonical receipt decoding, same-process Factory/ledger and run_next service timing. Contract runner
and ledger loadgen call that library, not another runner or duplicate fixture engine.

From the repository root with the pinned tools, build the Software-MMU measurement drivers and run them with the same diagnostic recipe:

```bash
python3 -B scripts/txplane-build.py run cargo build --locked -p txplane-chain --features workload-measurement \
  --bin txplane-contract-runner --bin txplane-ledger-loadgen
python3 -B scripts/txplane-build.py --recipe software --recipe diagnostic run target/debug/txplane-contract-runner --t6-sequence --capabilities
python3 -B scripts/txplane-build.py --recipe software --recipe diagnostic run target/debug/txplane-ledger-loadgen --workload-sequence --capabilities
python3 -B scripts/txplane-build.py --recipe software --recipe diagnostic run target/debug/txplane-ledger-loadgen --workload-sequence REQUEST.json NEW-OUTPUT.json
```

REQUEST.json must be an actual frozen supported request and NEW-OUTPUT.json must not exist.
Workload business/genesis contracts remain independent. Generic throughput including deploy,
rejection or pacing is not this protocol's successful measured TPS.

## Capabilities and fixed execution

The frozen capabilities.v2 record declares accepted request/result schemas, modes/roles/bounds,
caller/activation and unsupported behavior. prepare executes the actual frozen driver and rechecks
capabilities before creating a run. Current recorded-build recipes select their stated Stable V1
inputs; changed real build inputs require new output.

This sequence driver declares software Guest memory, ComplianceFocused reference execution,
step/CSR accounting, LINEAGE, workload observations, candidate preparation and its actual VM progress
output; no automatic Host fallback or VM-residency promise. probe_mode=off only disables optional
harness probes, not all LINEAGE/loading/log overhead. Do not generalize this driver's capabilities
to another production Host-only runner. Multi-caller, arbitrary genesis, governance sequences and
other unsupported combinations cannot be enabled by relabeling JSON. TXAR activation before timing
is Host setup, not measured governance.

Diagnostic security_invocation_observer records bounded actual PIC transitions/configuration/return
(up to128 calls/1 MiB per transaction), not inferred SEV1 hook counts. FUNCTION observer records actual
module request/result and business SHA input/output, excluding unrelated deployment/integrity hashes.
Both are disabled in timing. Missing/overflowed data rejects instead of truncating into valid evidence.
Independent expected configuration is not copied from result. Unsupported overrides reject before
artifact reading/output reservation; controlled adapters sanitize TXPLANE_* and RISCV_ITEXT.

## Records and replay identity

Requests are txplane.t6-sequence.request.v2 or txplane.workload-sequence.request.v2 with required
execution {logical_sequence_id, positive attempt_id, complete configuration}. sequence.json uses
measurement.sequence.v2 and binds actual driver/artifacts/process/ledger/factory, roles, clocks,
receipts and unavailable reasons. execution_request and request_sha256 must equal the canonical
request rederived from the frozen plan (UTF-8, sorted keys, two-space indent, final newline).
One shared derivation is used by execution, collection and baseline checks.

Each logical_operation_id is sequence:tx:ordinal; deploy ordinal0 and transaction IDs increase from1.
Infrastructure retry starts an entire new process/ledger/factory attempt with increasing attempt ID,
retaining all failed originals. Business rejection is not silently retried. IDs/roles/parameters/
budgets/configuration/digests mismatch rejects. create_new output forbids input/old/symlink overwrite.

## Clocks and diagnostic channels

Service encloses only run_next with exactly one submitted transaction. Throughput spans first measured
input preparation through last measured completion, including required encoding/version lookup and
inter-call work. Deploy/warmup/recovery are excluded from successful TPS; rejection is separate.
Process startup/build elapsed is diagnostic. JSON and final endpoint hashes are outside; independent
per-transaction diagnostic readback is not a performance sample. timing_policy records these rules.

Sensitive user_execution uses zlib-le-u32x7-v1 rows: view,PC,VA,width,write,value,backend-address.
Limit is 2^20 rows, validating EOF/length/trailing bytes. Views bind actual load/epoch/member base and
OOG actual location. At effect check, diagnostic candidate captures actual stage buffer, PageSpan and
events. These unsigned local observations do not become Guest authorization or consensus evidence.

## Native checks

Choose new build/run directories and actual prepared inputs:

```bash
python3 -B experiments/support/runner/t6_build.py build --workload t6 \
  --profile quick --directory target/t6-v2-build
./experiments/run.sh --profile quick all E03 --case E03-DOMAIN \
  --t6-build target/t6-v2-build --t6-cell d2-partial-c1-b4 --run-id t6-v2-001

python3 -B -m unittest discover -s experiments/support/runner/tests
python3 -B scripts/txplane-build.py run cargo test --locked -p txplane-chain --features workload-measurement --lib workloads::
python3 -B scripts/txplane-build.py run cargo test --locked -p txplane-chain --features workload-measurement --test workload_protocol
```

Capability/protocol PASS is not every workload's acceptance. Preserve missing lifecycle/activation/
exclusive-stage/resource metrics and each native oracle/sampling obligation. A smoke consuming
explicit existing artifacts proves only those identities and operations, not fresh source build or
formal performance. [Cost guide](../../e06-cost-breakdown/README.md).
