# Compact events in the contract SDK

The SDK offers opt-in compact event encoding, chain decoding and planning budgets. Both raw/typed
and compact event representations use the same Kernel EVENT request and actual resource limits.
Compact bytes do not enlarge execution capacity.

## Compact envelope

`event::emit_compact(&event, &mut scratch)` uses event_type 1 with 16 little-endian topic bytes:

| Offset | Field | Bytes |
| --- | --- | --- |
| 0 | TXEV marker | 4 |
| 4 | SDK envelope version 2 | 2 |
| 6 | Nonzero application payload schema version | 2 |
| 8 | Nonzero application-assigned stable event ID | 8 |

This can help long type names but is not smaller than topics already shorter than 16 bytes.
The envelope is not a Kernel ABI upgrade. IDs must come from an application registry, not Rust type
names, EntryID, temporary handles or compiler output. Prevent duplicates per contract and increment
schema when fields/order/units/meaning change. Payload layout is explicit, for example u32 account
plus u64 amount (12 little-endian bytes), without requiring generic allocating BCS.

```rust,ignore
use txplane_runtime::{call, event};

struct Paid { account: u32, amount: u64 }
impl event::CompactEvent for Paid {
    const EVENT_ID: u64 = 1; // Fixed ID from the application event registry
    const SCHEMA_VERSION: u16 = 1;
    fn payload_len(&self) -> usize { 12 }
    fn encode_payload(&self, out: &mut [u8]) -> call::KcallResult<()> {
        out[..4].copy_from_slice(&self.account.to_le_bytes());
        out[4..].copy_from_slice(&self.amount.to_le_bytes());
        Ok(())
    }
}

// Confirm actual limits when selecting another execution Profile.
let mut budget = event::EventBudget::new(event::EventLimits {
    max_events: 64, max_topics_bytes: 128,
    max_payload_bytes: 16 * 1024, max_body_bytes: 64 * 1024,
});
let paid = Paid { account: 7, amount: 42 };
let size = event::compact_size(&paid).expect("valid event length");
budget.reserve(size).expect("event plan fits"); // Check before encoding
let mut scratch = [0u8; 40]; // 12-byte KCALL header + 16-byte topics + 12-byte payload
// Invoke in Guest; Host KCALL returns UNKNOWN_KCALL.
event::emit_compact(&paid, &mut scratch).expect("event accepted");
```

compact_size does not serialize; payload_len should be cheap/nonallocating. The encoder gets an
exact-length slice, with size/capacity checks before encoding. An encoder error may leave partial
scratch bytes but sends no request. Nested calls own separate buffers, not one global scratch.

EventSize separates topics/payload/body/KCALL-request lengths. The example body is 28 bytes;
64 events use 1,792 body bytes but still reach the 64-event limit. The 12-byte request header is not
body budget. EventBudget plans caller-supplied limits cumulatively, leaving counters unchanged on
failed reservation. It does not read current Kernel state or replace enforcement. Reserve raw events
with EventSize::new too; do not reset the budget each loop. Actual limits are in the shared
[resource budget](../../common/txplane_abi/src/protocol/stable_v1/records/resource_budget.rs).
Applications may choose smaller limits, never exceed the actual execution configuration.

## Decode and publish

`txplane_chain::sdk::events::decode_event(&receipt.event_materials[i])` borrows topics/payload.
Compact descriptors select a decoder by persistent emitting-contract identity, stable ID and schema.
Resolve transaction-local emitter handles through the execution-package mapping; they are not
cross-transaction registry keys. LegacyOrRaw preserves raw topics/payload without guessing Rust names.
An event_type 1 TXEV prefix with invalid length/envelope/ID/schema rejects rather than falling back;
unknown business schemas must be rejected or explicitly retained as unknown by the application.

Prepare consumers before explicitly selecting emit_compact. Typed emit<T> is not silently rewritten;
frozen archives retain their original bytes. New raw topics must avoid reserved TXEV prefix.

## Composition choices and limits

| Choice | Current integration and obligations |
| --- | --- |
| Same-domain cooperation | group_call/group_export only within one actual trust domain. Capacity fixture group_root/worker/tail shows it. A cross-domain leaf stays CallImport. Group members still count in 64 loaded members; publication package size is separate. |
| Large inputs | Supply existing object VIEWs through declared OBJECT inputs/Grants, using ObjectHandle read_at/write_at on bounded regions. Integers/pointers are not capabilities. Kernel controls writes; new objects cannot be assumed larger than 4 KiB. |
| Batch work | build_with_preflight checks actual closure/objects, then plan cumulative creates/Frames/Grants/WriteEpochs/events. Deletion does not refund creates. EventBudget covers only events. |
| Data-dependent paths | simulate_invoke uses current input/snapshot, not future reserved admission; check each branch and unavailable measurements. |
| Multiple transactions | Only if business semantics allow explicit batch IDs/progress/idempotency/recovery. A later failure does not undo an earlier commit; global atomicity cannot be synthesized by splitting. |

### Simulation observations

A capacity-observation Kernel can write a snapshot at successful STAGE or failed ABORT for the RV32
simulation report. Frame/Grant/WriteEpoch and event counters have separate meanings. WriteEpoch
counts allocated rows before rollback, including cleaned/closed rows; provenance reuse adds no row.
Events count successful appends before rollback, topics+payload only, not request headers/rejected
appends. Receipt retained_events/retained_event_bytes are final retained effects, not total consumption.
Absent instrumentation, invalid/missing terminal snapshots or OOG without a valid terminal leave fields
unobserved, never zero. Static preflight cannot infer them. Definitions are in
[preflight](../../chain/txplane-chain/src/chain/preflight.rs), read boundaries in
[interpreter](../../chain/txplane-chain/src/vm/backends/txplane_rv32/interpreter.rs).

Trust-domain changes, event schemas and transaction splitting must preserve business authority and
atomicity. Direct-to-scratch encoding and nonallocating application encoders are not, by themselves,
evidence of an end-to-end Guest performance improvement.
