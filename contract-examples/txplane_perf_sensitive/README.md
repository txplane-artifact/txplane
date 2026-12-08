# Execution, memory, object and policy workloads

Quick-perf collection on a fresh installation uses `--no-vm-pgo`. The default optimized Host driver requires a matching trained profile for each selected backend. [First run and trained runs](../../scripts/performance/README.md#build-and-inspect)

The independent Cargo/Make workspace supplies [sensitive workloads](../../experiments/workloads/sensitive/v1/workload.json)
and [E06](../../experiments/e06-cost-breakdown/README.md) consumers. `state::distribute(count)`
creates/transfers 1,024 quantity units among 1/4/8 addresses using real chain CREATE/transfer. Objects
contain quantity:u64 and recipient:u64; an independent oracle checks amounts/owners/retention. This
is issuance/distribution, not existing-asset transfer, swap or liquidation. Lifecycle also uses update
and three rejection classes.

| Member | Entry | Work |
| --- | --- | --- |
| bench | minimal | No log, empty return |
| bench | compute(iterations,seed) | Input-dependent multiplication/division/branch/loop, u32 checksum |
| bench | memory(pages,mode,seed) | 1/4/16/64 slot pages, five access shapes |
| bench | events(count,length) | Actual event count/length sweep, no printing |
| state | create(count) | 1/4/8 objects, one total logical data page, transfer to account42 |
| state | update(delta) | RW object import, u32 increments across eight real transactions |
| state | late_write(count) | Create/write 1/4/8 page-sized objects, stage event, enter effect check |
| depth0..3 | walk(remaining,burn) | Actual cross-domain CALL chain, 256-round prefix per frame, normal/OOG leaf |
| SECURITY cost_guard | typed ABI | EntryID CALL_ENTER rejection and event-count TX_EFFECT_CHECK rejection |

```sh
make -C contract-examples/txplane_perf_sensitive
make -C contract-examples/txplane_perf_sensitive check
```

Prepare pinned musl/metadata/SDK tools. Make builds six members, metadata/BPA and SECURITY TXAR.
Cached dependencies allow CARGO_NET_OFFLINE=true. `out/target/deps/target-gen-meta` are generated,
not source inputs to publish. Ordinary compute members enable RV32 M; inspect actual disassembly
rather than equating software helpers with MUL/DIV. SECURITY retains its own typed target settings;
unsupported static-pointer relocation must reject, without removing relocation evidence or weakening packing.

State uses registered type 7/layout 9 and manifest CREATE declarations. Account42 is a fixed input,
not a forged TxContext. Update needs RW PolicyID=2; Kernel projects actual VIEWs. Integers are not
object pointers. Memory buffers are page-aligned with fixed maximum image capacity; sweeps change
active prefixes. Guest initialization/indexing count as work. LCG traversal is not cryptographic;
this slot-memory experiment is not object import. A checksum alone does not prove volatile stores.

`late_write` does not panic: only the configured final policy causes late rejection; a control binding
commits. This rejects newly created effects, not rollback of preexisting-object updates. Guards allow
minimal recovery without unbinding. Fixed OOG control is 2,000,000; diagnose actual `perf_leaf_burn`
and completed prefix. ResourceExhausted alone does not locate the failure.

Scale entries include `return_one/two/four` (u32 tuples), `function_scale` (actual SHA request length/
count after FUNCTION activation), `object_batch` (simultaneous full write/read/transfer),
`depth0::serial/callback` (real FrameHistory topology) and `scale_guard` (ordered disabled-entry rules,
last-rule rejection; active unbound modules remain distinct). Ordinary returns are at most four u32s,
separate from event volume. Use `t6_build.py --workload scale` / `stage_experiment.py` through E06;
these additions do not redefine another frozen plan's cells.
