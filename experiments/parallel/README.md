# Transaction-level parallel execution and scaling

For the paper figure, run `./experiments/run.sh reproduce --from-archived --target E10`. The December 8 [cell table](../publication/e01-e10-fadbef80-20261208/data/E10/data/e10/cells.csv) records 42 cells, 420 block measurements and 840,000 steady transactions on the reference host.

| Protocol | Entry | Core budget and sample |
| --- | --- | --- |
| Scheduler diagnostics | `experiments/parallel/parallel-perf.py matrix` ([setup](#build-generate-and-compare)) | Serial plus 1/2/4/8 workers, a separate coordinator, five repeats. Includes cold/warm and conflict sweeps. |
| PGO scaling | `experiments/parallel/pgo-scaling.py` ([preparation](#pgo-scaling-and-process-preparation)) | Whole-process budgets including the coordinator, typically 1/4/8/12/16/20/32 physical cores, seven rounds. |
| Fresh formal E10 | `./experiments/run.sh reproduce --full --target E10` | Host-qualified whole-core budgets; the 32-core reference uses seven points. Each cell has ten independent blocks of 2,000 transactions. Verify serial/parallel outcomes and durable state before interpreting throughput. |

This experiment measures in-process Chain execution and atomic ledger installation, not network,
consensus, authentication or durable storage throughput. The [Chain contract](../../docs/specification/chain.md)
defines authoritative behavior. Build reuse follows [actual dependency rules](../CURRENT-PROTOCOL.md).
Current functionality needs current native evidence; a development report is not final acceptance.

## Inputs and scheduler invariants

The generator executes a real serial reference, freezing initial state, encoded input order, expected
per-transaction results/effects and complete resource plans. Defaults are seed42, count2,000, window64,
shards64. conflict-rate is the fraction of designated hot transactions, not pair-conflict rate; use
exactly round(p*count), deterministic shuffle and H hotspot objects, with equal total cold/hot object
population and work at every p. ordered-version derives later versions from real serial effects;
shared-version measures declared rejection behavior. Independent Gas is default; shared Gas is a
separate serialized-dependency case. Never rewrite a frozen transaction to retry or repair ownership.

The native workload set includes update/read/no-write, CREATE/delete/failure, foundation/binding/
callback, IPC, transfer/rejection and Fib. Transfer/delete require real WriteDelete and first successful
execution; all-rejected equality is not lifecycle coverage. Minimal has no business objects/parameters/
events but still executes real deployed VM and settles Gas, with p=0, independent Gas and ordered
versions. Nonzero payload/shared Gas/forged initial state reject, even with recomputed checksum.

ParallelTransactionRunner owns dedup, bounded window, reservations and queues, sharing ExecutionCore
rules with serial rather than invoking it as a fake worker. Register every resource in input order;
read-share/write-exclude and no later-reader bypass of waiting writers. Independent transactions can
progress out of order without a global batch-wave/FIFO commit barrier. Configuration changes have
explicit parsing/activation barriers. CREATE potential comes from trusted metadata; surviving outputs
are assigned IDs in input order, releasing workers while waiting. Logical reservation ends only after
effects, failure fees and cleanup finish. Internal resource omissions/panic/HostFault/storage mismatch
invalidate the Runner. A batch is not global rollback of already committed transactions.

ParallelLedger shares immutable frozen catalog; shard object/Gas/bindings/index records. A transaction
copies only reserved records. Validate locally, acquire shard-order short locks, recheck all records
including empty slots/reservation coverage and atomically install. Guest execution holds no storage lock.
Invalid encoded/duplicate input registration rejects atomically without consuming the valid prefix's
IDs or disabling a healthy Runner. Prior successful IDs remain deduplicated.

## Threads and persistent process workers

Current CLI auto chooses threads for software; Host parallel with configured workers>1 chooses
persistent processes, otherwise threads. Explicit threads/processes is available; processes require
parallel mode and Linux. requested and actual model are distinct manifest fields. Library callers
select run_with_worker_model explicitly; run uses its declared thread contract. A process-capable
embedder must implement the frozen executable's --process-vm-worker entry.

Parent prepares input, owns the one shared ledger, validates results and commits; child holds VM/private
mappings only. Exec uses the same frozen binary and worker CPU affinity. Bounded Unix-socket handshake
passes frozen configuration; child validates identity/budget and confirms matching ready, without
rereading project/environment overrides. Immutable bytes are content-cached; each transaction rebuilds
validated preload and confirms cleanup before reuse. Child death/transport failure fails the run,
without silent restart/replay. Normal exit waits for cleanup and PGO profile output; fault paths reap
children. One run_with_warmup retains its pool through warmup/formal work, then closes it. No general
cross-run execution ownership or candidate prepare/activate proxy is promised.

## Timing, resources and evidence

The ordinary matrix uses serial and 1/2/4/8 physical workers, five conflict rates, H1/4, cold/warm and
five repeats. Use a single NUMA domain and separate coordinator CPU; insufficient topology reports
skipped.json, not zero cost. Performance leases coordinate participating jobs only, not unrelated users.
Warmup executes at most eight prefix inputs inside each actual worker, restores authority and retains
only matching private caches. Formal starts from the same ledger. Cold initialization/actual worker-first
transaction is separate; idle workers have first=null.

Keep uninstrumented timing separate from diagnostic body export. Compare complete raw/canonical
receipts, rejection explanations and LedgerSnapshot durable state after timing; remove only the
explicitly named nonsemantic diagnostic fields. Actual object/Gas/binding/global-ID authority remains.
Queue-to-terminal latency differs from batch wall/count. Worker stage-span sums are not batch wall
or CPU time. Report successful, rejected and total TPS, without a fixed required speedup.
Input-verification time, actual conflict categories, reservation blocking and shard-lock contention
are separately measured. A checksum alone cannot replace rederived actual plan/record counts.

Per-run artifacts include input.json, actual build/tool/feature/byte manifest, result/transactions/
schedule, complete state, Host/actual backend, plots and plot-manifest. Deduplicate identical state
bytes by content with relative links, retaining versions/owners/Gas/bindings/allocator/configuration.
Runtime and plotting identities are distinct. Preserve raw mapping/FD/thread/RSS/ownership counters.
After cleanup active store/page/alias must be zero; only the bounded empty window cache remains,
with at most four execution and one maintenance windows and geometry-derived byte bounds. Cache
window sizes may differ by teardown order; RSS is not the ownership accounting oracle.

## Build, generate and compare

Use the [pinned installer](../../scripts/README.md); its Python environments already have
matching plotting dependencies. The literal commands below show native scopes; choose new output,
actual artifacts and qualified CPUs before execution. A command example is not a passing receipt.
```sh
make -C kernel PROFILE=release
make -C contract-examples/txplane_perf_sensitive parallel-bpa
make -C contract-examples/txplane_perf_sensitive verify-bpa
make -C contract-examples/txplane_foundation_acceptance verify-bpa
make -C contract-examples/txplane_t7_object_effect_probe verify-bpa
make -C contract-examples/txplane_fib_entry1 verify-bpa
python3 -m venv target/eng002-python
target/eng002-python/bin/pip install -r experiments/requirements.txt

target/eng002-python/bin/python experiments/parallel/parallel-perf.py generate \
  --output target/parallel/input-p50 --conflict-rate 0.5 --hot-objects 4

target/eng002-python/bin/python experiments/parallel/parallel-perf.py run \
  --input target/parallel/input-p50/input.json --output target/parallel/run-p50 \
  --mode parallel --workers 4 --memory-backend host-mmu --thermal-state warm

target/eng002-python/bin/python experiments/parallel/parallel-perf.py verify \
  --input target/parallel/input-p50/input.json --output target/parallel/verify-p50 \
  --workers 4 --memory-backend host-mmu

target/eng002-python/bin/python experiments/parallel/parallel-perf.py matrix \
  --output target/parallel/matrix-software
target/eng002-python/bin/python experiments/parallel/parallel-perf.py plot \
  --output target/parallel/matrix-software
```

```sh
make -C kernel
make -C contract-examples/txplane_perf_sensitive verify-bpa
python3 -B scripts/txplane-build.py run cargo build --offline --locked -p txplane-chain --features host-mmu,software-mmu \
  --bin txplane-parallel-bench
mkdir -p target/parallel
target/debug/txplane-parallel-bench generate --workload minimal \
  --input target/parallel/minimal-input.json --count 2000 --seed 42 \
  --conflict-rate 0 --shared-gas false --version-mode ordered-version
target/debug/txplane-parallel-bench verify --input target/parallel/minimal-input.json \
  --output target/parallel/minimal-verify.json --memory-backend host-mmu \
  --worker-model auto --workers 4 --thermal-state warm
python3 -B scripts/txplane-build.py run cargo test --offline --locked -p txplane-chain --features host-mmu,software-mmu \
  --test parallel_minimal -- --nocapture
```

```sh
python3 -B scripts/txplane-build.py run cargo test --offline --locked -p txplane-chain \
  --features host-mmu,software-mmu,workload-measurement --lib --test core --test ledger_protocol
python3 -B scripts/txplane-build.py run cargo test --offline --locked -p riscv32_vm --features host-mmu,software-mmu \
  eng002_parallel_faults --lib
python3 experiments/parallel/acceptance.py --output target/parallel/native-acceptance
bash vm/scripts/e2e-txplane-stable-v1.sh
bash vm/scripts/e2e-txplane-stable-v1.sh host-mmu
```

## PGO scaling and process preparation

Freeze matched build manifests, verify semantic equivalence first, then use a zero-conflict input.
Whole-process scaling budgets include coordinator plus workers/children in N physical cores;
default points 1/4/8/12/16/20/32 with seven rounds differ from the ordinary extra-coordinator matrix.
Alternate point/variant order, keep warm/window64/shards64, and explicitly name the worker model.
Never combine results with different CPU budgets or inputs. Current build-process-pgo freezes source
bytes without creating a Git commit, trains matched software/Host thread/process programs, merges
parent/child profiles and builds timed artifacts. This is workload-specific training, not held-out
application proof. Matching llvm-profdata and all actual profile writes are required.

```sh
target/quick-perf-venv/bin/python experiments/parallel/pgo-scaling.py \
  --input target/parallel/input-p0/input.json \
  --build target/vm-builds/baseline-software \
  --build target/vm-builds/baseline-host \
  --worker-model threads \
  --output target/parallel/pgo-scaling
```

```sh
python3 -B scripts/txplane-build.py run cargo test --offline --locked -p txplane-chain --features host-mmu,software-mmu \
  --test process_workers
target/quick-perf-venv/bin/python experiments/parallel/process-acceptance.py \
  --binary target/release/txplane-parallel-bench --kernel kernel/kernel.elf \
  --output target/parallel/process-acceptance
```

```sh
target/quick-perf-venv/bin/python experiments/parallel/build-process-pgo.py \
  --input target/parallel/input-p0/input.json --output target/parallel/process-pgo \
  --llvm-profdata /absolute/path/to/matching-llvm-profdata --offline
target/quick-perf-venv/bin/python experiments/parallel/pgo-scaling.py \
  --input target/parallel/input-p0/input.json \
  --build target/parallel/process-pgo/software-mmu \
  --build target/parallel/process-pgo/host-mmu \
  --worker-model threads --worker-model processes \
  --output target/parallel/process-scaling
target/quick-perf-venv/bin/python experiments/parallel/plot-process-scaling.py \
  target/parallel/process-scaling
```

```sh
python3 -B experiments/support/runner/e10_host_access.py preflight
./experiments/run.sh all E10 --profile full --run-id "$RUN_ID" --e10-config "$FROZEN_CONFIG"
```

```sh
mkdir -p "$PWD/target/t"
export TMPDIR="$(mktemp -d "$PWD/target/t/e10.XXXXXX")"
"$PYTHON" -B "$RUNTIME_ROOT/experiments/parallel/build-process-pgo.py" \
  --input "$PAPER/inputs/minimal-p0.json" --output "$MINIMAL_PGO" \
  --memory-backend both --llvm-profdata "$LLVM_PROFDATA" \
  --training-cores 4 --training-rounds 3 --offline
"$PYTHON" -B experiments/parallel/e10-reference.py run --runtime-root "$RUNTIME_ROOT" \
  --paper "$PAPER" --pgo "$MINIMAL_PGO" --output "$REFERENCE"
"$PYTHON" -B experiments/parallel/e10-reference.py verify --output "$REFERENCE"
```

Results bind actual backend/model/PIDs, artifacts/input, successes, complete receipts/state and host
snapshots. Missing failures or topology points stay explicit. No automatic failed-sample retries or
outlier removal. A valid PGO profile is not proof that every parallel path was trained. Formal E10 freezes the host inventory in `protocol.json`. It selects one CPU per physical core
within the caller's affinity, filling one NUMA node before using the next. The endpoint uses the
largest supported budget (up to 256 workers). On a host without spare SMT siblings or other
eligible logical CPUs, one whole core is reserved for housekeeping. The 32-core reference requires a spare logical CPU
so its 32-core endpoint can run. A single logical CPU cannot provide an isolated run.

The first point is 1 and the last is the usable endpoint. The five intermediate points scale the
reference budgets 4/8/12/16/20 relative to 32, round to distinct integer counts, and retain
the 8-core control when available. With fewer than seven usable cores each integer appears once.
The 32-core matrix stays at 1/4/8/12/16/20/32. Each point adds four scaling cells; four serial
references, eight contention cells and two worker-model controls add 14. The controls use eight
cores or the endpoint on smaller hosts. Each cell runs in ten independent blocks of 2,000
transactions. The original 32-core host has 42 cells, 420 block measurements and 840,000 transactions.

Each phase records actual CPU IDs, SMT relationships, frequency bounds and driver, boost control
when available, IRQ isolation and restoration. Offline verification uses the recorded inventory.
The optional historical reference curve
requires its original CPU layout and frequency policy.
