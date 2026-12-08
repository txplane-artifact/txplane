# RV32 BCS diagnostic

`bench.rs` is copied into an isolated `txplane_perf_sensitive/modules/bench`
module. It does not change the production benchmark or runtime allocator.
`scripts/performance/bcs-perf.py` executes eight scenarios: nested scalar tuple, 128 u64s,
16 strings of 32 bytes, nested u64 vectors, a derived struct vector, 1024-byte
string serialization, 1024-byte string decoding, and 1024-byte byte-vector decoding.
Each entry performs 16 codec operations by default. The derived fixture type is
named `Bench` to match the ABI collector's logical module naming rules.

The allocator measurement uses two actual 4-byte global allocations. Since the
production allocator is a monotonic Bump, their address difference minus 4 gives
bytes consumed between markers, including abandoned realloc blocks and alignment.
Input construction occurs before the first marker; return ABI serialization occurs
after the second. This measures accumulated arena consumption, not peak live bytes.
The second pass disables both markers and records service latency separately.
Production instruction accounting stays enabled. Optional VM/host/chain observers
must all be disabled in the supplied request; the runner rejects other templates.

Every subprocess runs a fresh chain sequence with deployment and eight invokes.
The first three invokes are excluded from the warm mean. Seven independent pairs
alternate baseline/current order. Raw requests, commands, stdout/stderr, receipts,
configuration, artifact hashes and outside-window host snapshots are retained.
The Python runner independently calculates wire length, wire SHA256 and a rolling
checksum golden; both variants must match. The guest returns a checksum, not the
full encoded bytes, so this is not a substitute for byte-exact wire unit tests.

These results remain `DIAGNOSTIC_ONLY`: cooperative locks do not isolate external
load, frequency is not fixed, service latency includes chain/kernel/ABI work,
and no codec-exclusive latency, p95/p99, throughput or formal admission is claimed.

## Build from the current source

Use an independent copy of this distributed source for the diagnostic fixture so the production
benchmark remains untouched. Prepare its locked tools using [installation](../../README.md).
In that copy, install this directory's `bench.rs` at
`contract-examples/txplane_perf_sensitive/modules/bench/src/bench.rs` and use the following module
root at `src/lib.rs`:

```rust
#![no_std]
#![no_main]
extern crate alloc;
pub mod bench;
```

Build and pack from that source root:

```sh
make -C contract-examples/txplane_perf_sensitive/modules/bench meta
sh sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh pack \
  --target-profile stable-v1 \
  --module contract-examples/txplane_perf_sensitive/modules/bench \
  -o target/bcs-current.bpa
```

The output must be new. Record fixture, SDK input, compiler/tool and BPA digests. A comparison needs
two explicitly prepared variants of the current release, with the identical diagnostic fixture and
matching ABI. The public procedure does not fetch a previous Git revision or require a historical
snapshot builder. Byte-exact codec tests and a successful current module build are still prerequisites;
packing a BPA does not demonstrate benchmark execution.

## Run

Wait for unrelated builds/tests to finish, select an allowed CPU and hold the shared performance
lock. The two input BPAs are explicit comparison artifacts, not implicit previous-source checkouts.
Inspect the actual runner options before executing:

```sh
python3 -B scripts/performance/bcs-perf.py --help
```

Supply `--baseline-bpa`, `--current-bpa`, `--driver`, `--request`, `--out`, `--cpu` and `--pairs` with
real prepared paths and a new output. Both variants use the same production driver, software backend,
Kernel and frozen request. Observers must be disabled as required by the diagnostic. Preserve requests,
commands, receipts, checksums, all failed attempts and outside-window host snapshots.
`results.json` retains partial progress; only `metadata.completed == true` is a complete diagnostic
matrix. DIAGNOSTIC_ONLY remains distinct from performance admission. No local source-history directory,
old request path or unavailable report is a required input of this guide.
