# txplane-runtime static SDK

Statically linked contract SDK facade. Its ABI/type namespace is
**`0x1::txplane_runtime`**, but ordinary contracts do not dynamically load the
PackageId `0x1` compatibility ELF.

Sources live in-tree under the domain modules below. Proc-macros are in sibling **`txplane-derive`**.

For a first contract, start with the [SDK build and invocation recipe](../../README.md#component-usage-recipes). For API behavior, see [calls](#calls), [Coin](#basic-coin-services-versus-compatibility-extensions) and [BCS](#bcs-encoding-decoding-and-pic-formatting). For SDK maintenance, use the [build check](#build-check).

## Layout

```text
runtime / types / codec / object / state / collection
call / capability / event / auth / error
(+ crypto, abi_guest, ability traits at crate root)
```

## Runtime boundary

The following code is linked into every user Logical Module:

- abilities, common types, collections and codecs;
- formatting, assertions, panic glue, allocator and required musl routines;
- entry ABI parsing and thin, synchronous KCALL request/response stubs.

The following code is not a user ELF library dependency:

- object/Grant/page-table/effect authority, which remains in the Kernel;
- policy and security modules admitted by `ExecutionProfile`;
- evolvable functional system services. When implemented as isolated system
  ELF modules, Kernel dispatch reaches them through a versioned KCALL service
  binding; contracts never resolve them through `DT_NEEDED` or SONAME.

## CallGate boundary

### Deployment-bound object types

`creatable_object_types = [7]` in a member's contract manifest defines that
member's **local** type 7. Deployment assigns its canonical numeric TypeID;
another member's local 7 is a different type. The current demo still requires
an admitted layout/capacity template for local 7. This is not automatic object
layout synthesis from arbitrary Rust structs.

When code needs the numeric ID, declare one read-only binding cell per local ID:

```rust,ignore
txplane_runtime::declare_object_type!(counter_type, 7);
let object = txplane_runtime::object::create_with_bytes(counter_type(), &bytes);
```

Use an unsuffixed decimal literal in this macro (`61447`, not `0xF007`). The
chain binds the four-byte cell before normalizing/hashing the deployed image.
The getter performs one load, not a namespace lookup or an authority check.
Metadata-only definitions need no cell. Do not use a raw local ID in CREATE.

For a type defined by another member, use a reference rather than adding it to
`creatable_object_types`:

```toml
[[package.metadata.txplane.contract_manifest.object_type_imports]]
local_type_id = 8
defining_contract = "self::counter"
defining_type_id = 7
```

Object slots then use local alias 8. If code also needs this ID, declare a cell
for 8. Across packages, `defining_contract` is the deployed code object's decimal
ArtifactID and its package must be a declared BPA dependency. References grant
neither CREATE nor direct-write qualification; same-domain members still share
the union of their actual definitions. Kernel Coin IDs remain reserved/global.

This changes deployment identity, not the KCALL wire format. Rebuild CREATE
guests and migrate genesis fixtures to `declared_object_type(code, local)`.
Existing unscoped numeric objects are not silently converted.

### Calls

Contract code enters the kernel only through `txplane_runtime::call`. The
runtime does not contain the retired Host/pool `0xFxx` syscall namespace and
does not contain Kernel or system-service handler implementations.

Supported demo-chain operations follow the chain ABI. Deprecated compatibility
stubs listed below do not implement additional capabilities.
Object lifecycle operations use the Grant-backed `ObjectHandle`
returned by `txplane_runtime::object`; they do not require a transaction
context, caller-supplied UID, or consensus clock object.
`ObjectHandle` and `ObjectLookup` are transaction-local views, not persistable
business data: they implement neither `StoreAbility` nor BCS serialization or
deserialization. Persist application identifiers and obtain a fresh handle via
the current transaction's lookup/Grant path. Copying a handle within a transaction
does not extend its lifetime or restore revoked rights.
The concrete TX coin SDK uses separate ID/UID compatibility types. Its basic
operations use ten independently registered Coin FUNCTION services; transaction
identity uses the context services. Regulatory extensions are **not implemented
by the current basic backend**. Generic multi-currency APIs remain outside this scope.

### Error types and unsupported legacy APIs

Current calls return `call::KcallResult<T>` with a `KcallError { status: i32 }`.
These same types are also exported at the crate root and from `error`.
Match the signed `status` against the `call::STATUS_*` constants; for example,
`STATUS_ENOENT` is `-2`. Do not decode it through `RetCode::from`.

`RetCode`, `AbiResult` and `error::ProtocolError` are deprecated compatibility
types for historical positive codes. Their old numeric values and conversion
behavior remain unchanged: unknown values, including negative KCALL statuses,
fold to `RetCode::Unsupported`. Migration must handle the actual signed status,
not merely rename enum variants.

The following public compatibility APIs are deprecated and **always abort**
with `0x5458_0001`; they have no successful implementation:

| Legacy API | Supported path / limitation |
| --- | --- |
| `crypto::hash::{blake2b256, keccak256}` | No matching formal service. SHA-256 is available through `call::service_compute_sha256` / `hash::sha2_256`, but changes the algorithm and resulting digest. |
| `crypto::hmac::hmac_sha3_256` | No matching formal service. Plain SHA-256 is not a MAC and cannot replace HMAC. |
| `object::{record_new_uid, new_uid_from_hash}` | Use `object::create` / `create_with_bytes` for formal objects. Arbitrary addresses do not create objects or Grants. |
| `object::delete_impl`, `UID::delete` | Use `ObjectHandle::delete` with an admitted Delete Grant. No address-to-Grant conversion is provided. |
| `coin::burn_for_testing` (`coin-testing`) | Also aborts through `UID::delete`. Native Coin lifecycle tests require `coin::burn` and its admitted treasury binding. |

ID/UID representation and accessors remain available for the native Coin SDK.
`object::new` allocates a compatibility identity via the transaction context;
it does not create a Kernel object or acquire a Grant. This cleanup preserves
existing abort behavior and adds compiler diagnostics; it does not implement
missing services or remove Coin identity support.

### Basic Coin services versus compatibility extensions

The following boundaries apply to the current source. Deprecated entrypoints
remain callable for source compatibility, but their presence is not a capability
claim. The unavailable Coin extension dispatcher aborts with `COIN_ERROR_INVALID`;
invalid inputs can fail earlier. It does not fall back to a local ledger.

| API group | Current status |
| --- | --- |
| `Coin` / `TreasuryCap` loading and amount access, `coin::create_currency`, `mint`, `burn`, `zero`, `Coin::{split, join, destroy_zero}`, `pay` helpers | Basic Coin services; require the corresponding admitted bindings and Grants. |
| `transfer::{transfer, public_transfer}` | Native Coin only. The generic signature does not enable TreasuryCap, CoinMetadata or arbitrary-object transfer. |
| `transfer::{freeze_object, public_freeze_object, share_object, public_share_object}` | Deprecated; no typed share/freeze service, calls abort. |
| `dynamic_field::{add, borrow, set, remove, exists}` | Deprecated; no dynamic-field service, calls abort. Application-owned object layouts with explicit reads/writes are a different option, not a drop-in replacement. |
| Regulated Coin / deny-book / global pause | Removed. No SDK API, backend or migration path; old regulated states are rejected. |
| `TreasuryCap::update_*` | Deprecated; metadata update calls abort in production. Read-only metadata representation/accessors remain available. |
| `Coin::into_balance`, `Balance::into_coin`, `coin::{from_balance, take, put}`, `TreasuryCap::{treasury_into_supply, mint_balance}` | Deprecated; managed Balance/Supply conversions are unsupported. Use native Coin operations where they match the business semantics. |
| `Balance` / `Supply` resource load, attach, mutation, creation, retirement, staking/rebate helpers | Deprecated. Local unbacked cases such as zero-balance destruction can succeed, but no managed-resource service exists. |
| `Balance::value`, `Supply::supply_value`, representations and serialization | Retained for native Coin wrappers; a serialized UID or amount does not confer authority. |

Some `cfg(test)` Balance/Supply arithmetic and metadata tests intentionally use
local models. Their names identify that scope; they do not test FUNCTION dispatch,
persistence, regulatory enforcement or production metadata updates. The
`coin-testing` feature does not supply these missing backends. To forbid accidental
use of deprecated APIs in a contract, enable `#![deny(deprecated)]` in that contract.

### BCS encoding, decoding and PIC formatting

`BcsDeserializable::from_bcs_bytes` / `bcs::from_bytes` decode exactly one value;
trailing bytes, nonminimal ULEB128 and overflowing lengths are rejected. Existing
valid encodings are unchanged, including the SDK's four-byte little-endian enum
tags. This is the SDK's existing dialect, not a new claim of compatibility with
every external BCS implementation.

Custom `BcsDeserializable` implementations must now implement
`read_bcs(&mut BcsReader<'_>)` rather than `from_bcs_bytes`. Nested fields call
`T::read_bcs(reader)`; fixed data uses checked `reader.take(n)`. Callers decoding a
sequence can inspect `reader.position()` and call `reader.finish()` at the end.
Discard the reader on error. The derive macro and `bcs_struct!` use this cursor
and no longer reserialize decoded fields to infer their lengths.

BCS encoding now streams through `BcsSerializable::write_bcs` and a shared
`BcsWriter`. `to_bytes` / `to_bcs_bytes` remain convenience APIs: an
allocation-free sizing pass reserves the final Vec once, then a second pass
writes the value. SDK fields and derive-generated fields do not allocate
intermediate Vecs. Byte slices/vectors and strings write their bytes in bulk.
Fixed-width `bool`, `u8`, `u16`, `u32` and `u64` convenience encoders allocate
their final bytes directly without a counting pass. `encoded_len` also uses
their constant `BcsSerializable::FIXED_SIZE`. Custom encoders may leave this
associated constant at its default `None`; an override must be the exact width
of every successful encoding, not a reservation hint. Compound encoders still
stream all fields into the same writer and retain checked sizing.
This changes the Rust implementation trait, **not the wire format**: custom
implementations must replace `to_bcs_bytes` with `write_bcs`, propagate writer
errors, and emit the same bytes deterministically on both passes. Rebuild
contracts with the matching runtime and derive crate.

```rust,ignore
use txplane_runtime::bcs::{encoded_len, encode_into, encode_into_slice};
let additional = encoded_len(&value)?;
request.reserve(additional);
encode_into(&value, &mut request)?; // append after the existing request header
let payload = encode_into_slice(&value, &mut scratch)?; // only the written prefix
```

`encode_into` does not clear a Vec and does not run a sizing pass. Preallocate
or reuse sufficient capacity for zero allocations. `encode_into_slice` checks
capacity before writing; a custom encoder error can still leave partial bytes,
which must not be submitted. Each active nested call must own separate scratch.
Legacy `serialize_vec` / `Option::serialize_option` callbacks returning Vec
remain available, but their callbacks can still allocate; use streaming traits
on hot paths. `event::emit<T>` preserves its type-name topics and BCS payload,
now writing directly into the final EVENT request. Compact events are unchanged.

`BcsReader::read_bytes` and `read_str` return borrowed views tied to the input.
They validate the length/range (and UTF-8) before exposing data. Owning byte
vectors and text copy once after range/content validation. Custom nested
consumers must still call `finish` at their outermost boundary to reject trailing
bytes. General `Vec<T>` decoding grows only after successful element decoding;
it does not trust an advertised count as an allocation budget.

`PicArg<'a>` retains the borrow of string/byte-slice arguments. Formatting remains
synchronous and allocation-free; a saved argument may not outlive or invalidate
its backing text. Numeric arguments and existing `print!`/`println!` calls retain
their syntax. The hidden formatting helpers accept arrays/slices through
`AsRef<[PicArg<'a>]>` and are instantiated in the calling contract. The metadata
collector exports their generic function signatures and dependency call indexes;
it cannot encode concrete lifetime-bearing `PicArg` parameters. Validate changes here with
`scripts/regression-sdk-contracts.sh`, including metadata/BPA generation and
real contract execution; a normal RV32 build alone does not cover this boundary.

### Request encoding

The current CALL request uses the caller-local, deployment-frozen `CallImportID`.
The Kernel resolves it through the admitted binding table; the SDK does not choose
a callee handle or entry address.

Fixed-size KCALL requests use stack headers. Variable CALL, event, transfer and
service requests reserve their complete encoded size once, avoiding intermediate
`Vec` growth that a guest bump allocator cannot reclaim. `service_state_read`
encodes its fixed request without heap allocation. Existing raw stubs still pass
requests to the Kernel for profile, import and authority validation.

For repeated calls, use caller-owned scratch:

```rust,ignore
let mut request_scratch = [0u8; 4 + 16]; // CallImportID plus this call's four u32 values
let mut output = [0u8; 16];
let used = txplane_runtime::call::invoke_with_scratch(
    call_import_id, &arguments, &mut request_scratch, &mut output,
)?;
```

`invoke_request_len` returns the required request length; `encode_invoke` allows
encoding without issuing a KCALL. Events, raw transfers and services provide the
same three operations:

| Request | Required bytes | Encoder | Synchronous call |
| --- | --- | --- | --- |
| CALL | `invoke_request_len` | `encode_invoke` | `invoke_with_scratch` |
| EVENT | `event_request_len` | `encode_event` | `emit_event_with_scratch` |
| TRANSFER | `object_transfer_request_len` | `encode_object_transfer` | `object_transfer_with_scratch` |
| SERVICE | `service_request_len` | `encode_service` | `service_with_scratch` |

All allocating wrappers check the complete 32-bit wire length before reserving
space or copying payloads. The scratch helpers reject insufficient
scratch with `STATUS_ENOSPC` and unrepresentable wire lengths with `STATUS_EINVAL`,
leaving scratch unchanged. They do not replace Kernel validation. Scratch can be
reused after the synchronous call; only the initialized request slice is sent.
Each active nested invocation must own separate scratch (or a disjoint slice).
There is no global SDK scratch buffer and no allocator reset during calls.
Request encoding copies each payload once into the contiguous wire request;
scratch removes request heap allocations, not the Kernel's boundary copies.

These raw helpers intentionally do not impose hard-coded profile quotas or
filter negative-test requests. Length checks cover the wire and caller storage;
Kernel checks still enforce parameter, event and authority limits. Typed
`event::emit<T>` retains canonical type-name generation and allocates its final
request once, streaming the BCS payload into it. Raw call scratch APIs operate on
already encoded bytes; BCS callers can use `encode_into_slice` for payload storage. For
new application events, `event::CompactEvent` / `emit_compact` can instead encode
directly into caller storage with a stable event ID and schema version. See
[Compact events in the contract SDK](../../docs/compact-events.md)
for event budgets, the 16-byte topics format, and matching chain-side decoding.

`ObjectHandle` supports transfer to a 32-byte address (including the numeric
account helper) or a contract handle. It does not expose `transfer_to_object`:
Stable ABI V1 reserves `RECIPIENT_OBJECT` but rejects it in Effect validation. The
unfiltered `call::object_transfer` stub remains available for protocol probes;
being able to encode a raw request does not make that recipient supported.
`object::find_by_object_id` / `find_by_bound_state_key` return `ObjectLookup`
(`Found`, `Missing`, or a resumable `Failed`); VIEW rights remain Kernel-owned.

CREATE uses KCALL family **6**: `object::create(type_id, length)` or
`call::object_create(type_id, length)` sends exactly 8 bytes. The Kernel assigns
the transaction-local ObjectID and returns a 24-byte Grant VIEW; contracts cannot
choose an ID or state key. `create_with_bytes(type_id, bytes)` remains available;
`create_with_bytes_bound` is removed. Rebuild old USER contracts that call CREATE
and Kernel modules declaring family 5 with the matching SDK/packer. Kernel module
requirements are checked at admission. Ordinary USER BPA manifests do not declare
a KCALL family: preflight alone cannot establish compatibility; their old 12-byte
CREATE requests are rejected at the Kernel call boundary, not reinterpreted.
Deployment/entry named state bindings and key-based
LOOKUP remain separate. An ObjectID identifies an object but grants no access,
and is not its persistent ledger ID.

For a module that needs a formal domain entry, the fixed envelope/bootstrap and
the usual selector dispatch can be declared as data with
`txplane_domain_entry!`:

```rust
txplane_runtime::txplane_domain_entry!(
    module = "fib",
    entries {
        0 => fib_boot(),
        1 => fib_boot_with_argument(u32),
    }
);
```

The entry shape is part of the `txplane_domain_entry!` declaration; it is not a
separate function or macro that the contract must define:

K22 also supports `mode = independent,` immediately after `module = "fib",`.
The default (`mode = shared,`) exports `__txplane_domain_entry`; independent
mode exports `__txplane_entry_fib_fib_boot`, etc. Keep the existing
`txplane_build::emit_build_script_from_manifest()` build script: it selects the
independent EntryID 0 adapter for ELF e_entry, while the loader resolves each
external call using its own metadata `rva_symbol` and EntryID.

Both generated modes receive the same `(envelope_ptr, envelope_len,
member_index, entry_id)` ABI and finish with KCALL_RETURN. Root packets use
`module\0function\0payload`; the selector must match the Kernel-selected entry.
Nested packets carry raw arguments and are distinguished by the envelope's
caller handle, not by a payload-prefix guess. Missing or inconsistent metadata
does not fall back to an arbitrary symbol. The custom `transaction/external`
handler form remains unchanged. See the self-contained
[comparison fixture](../../../contract-examples/txplane_entry_adapters/README.md).

Argument shapes:

| Declaration | Meaning | Handler call |
|-------------|---------|--------------|
| `handler()` | no payload; reject non-empty arguments | `handler()` |
| `u32` | exactly one little-endian `u32` | `handler(value)` |
| `u32, u32, u32, u32` | exactly 16 bytes, four little-endian words in declaration order | `handler(a, b, c, d)` |
| `bytes` | pass the remaining bytes unchanged | `handler(bytes)` |
| `txplane_runtime::object_view!(u32 => view_handler)` | nested call carries a 24-byte ObjectValue VIEW followed by a `u32` | `view_handler(value, grant_id, address, length)` |
| `{ transaction: u32, external: txplane_runtime::object_view!(u32) }` | transaction uses a plain `u32`, nested call uses an ObjectValue VIEW plus `u32` | `handler(value)` in either form |

`txplane_runtime::object_view!` is exported by this crate as a compile-time
shape marker. It has no runtime behavior and is only valid inside the entry
table, where `txplane_domain_entry!` consumes it and generates the decoder.

The macro derives function-name/ID dispatch, validates the payload, performs
runtime bootstrap and envelope handling, and emits the final return KCALL.
Contracts therefore declare only the entry table and business functions. The
lower-level `transaction = ...` / `external = ...` handler form remains
available for a non-standard payload protocol.

Both generated entry modes support zero through 128 `u32` parameters, bounded
by the selected profile's shared type-position budget. Scalar tuple returns
support 2 through 128 `u32` values; `()` and a single `u32` remain supported.
Arguments and results are consecutive little-endian words, without a BCS length
prefix. Oversized signatures and unsupported scalar types are rejected.
Metadata collection preserves every scalar return position; it does not treat
a wide tuple as one opaque value. For example, a five-word entry can use:

```rust,ignore
#[txplane_runtime::entry(module = probe)]
fn echo(a: u32, b: u32, c: u32, d: u32, e: u32) -> (u32, u32, u32, u32, u32) {
    (a, b, c, d, e)
}
txplane_runtime::txplane_domain_entry!(module = "probe", entries {
    0 => echo(u32, u32, u32, u32, u32)
});
```

This does not add general string/vector ABI parameters or change object
authority. Object adapters support up to 64 object positions per direction;
their declared rights and the combined type/byte budgets still apply.
For explicit target compatibility
checks during collection/packing, pass `--target-profile stable-v1` to
`gen_contract_meta` / `rust_bpa_pack`. Package entry count alone is not a
transaction capacity check; that requires the chain's resolved invocation.

The runtime also exposes small, stateless helpers for common fail-closed
contract checks. Their contract-specific values remain ordinary function
arguments, so there is no generated namespace to discover:

```rust
const EVENT_TYPE: u32 = 1;
const EVENT_TOPICS: &[u8] = b"foundation-v1";
const HOST_OBJECT_HANDLE: u32 = 0x0400_0001;
const EXPECTED_STATE: &[u8] = b"foundation-bound-state-v0";
const EVENT_ERROR: (u32, &[u8]) = (0xA001, b"root event");
const STATE_ERROR: (u32, &[u8]) = (0xA002, b"root state checkpoint");

txplane_runtime::emit_event(EVENT_TYPE, EVENT_TOPICS, b"before-chain", EVENT_ERROR);
txplane_runtime::state_checkpoint(HOST_OBJECT_HANDLE, EXPECTED_STATE, STATE_ERROR);
txplane_runtime::fail(0xA003, b"root invoke worker");
```

`emit_event` takes the event type, topics, label, and event failure policy.
`state_checkpoint` takes the host object handle, expected bytes, and state
failure policy; it performs a bounded read at offset zero and verifies both
returned length and bytes. `fail` directly propagates the supplied panic code
and message. The checkpoint bound is exposed as
`txplane_runtime::STATE_CHECKPOINT_CAPACITY` (currently 256 bytes). The helper
implementations live in `contract_helpers.rs`, while the crate root re-exports
them for the short `txplane_runtime::...` form.

## T6 closed-trust-group exports

The opt-in `t6-group` feature exposes the `group_call!` and `group_export`
macros. The runtime provides the loader-owned `MemberRuntimeV1` cell. A member
exposes a normal RV32 C-ABI function without turning it into a transaction entry:

```toml
txplane-runtime = { path = ".../txplane-runtime", features = ["t6-group"] }
```

```rust
#[txplane_runtime::group_export(module = group_callee)]
pub fn add_one(value: u32) -> u32 {
    value.saturating_add(1)
}
```

This emits `group_group_callee_add_one` for the generated
`group_exports` manifest and places `__txplane_member_runtime_v1` in the
writable load segment. A caller declares only the source-level target:

```rust
txplane_runtime::group_call!(group_callee::add_one(value));
```

`gen_contract_meta` resolves the target export, dense IDs, parameters and
returns from the workspace member ABI and embeds the canonical group interface
in `package.abi`; the build script gives the proc macro the identical mapping,
so it lowers the named call to the real caller-local ImportID and group-link
stub. Users do not repeat numeric IDs or keep a `runtime_touch` anchor in their
contract. The packer checks the generated dense IDs, same-domain targets and
ABI equality. The scalar `u32 -> u32` example uses group ABI v1. Group ABI v2 also accepts
`Vec<u32>`, SDK `String` and structs declared with `#[entry_value]` as value arguments.
The [same-domain parameter example](../../../contract-examples/txplane_group_parameters/README.md)
shows a vector, a struct containing a string, and a nested call, each returning `u32`.

`txplane_runtime::print!` and `txplane_runtime::println!` use the formal
`KCALL_EVENT` path as well. Each invocation emits one event with
`PRINT_EVENT_TYPE`, `PRINT_EVENT_TOPICS`, and the formatted text as its payload;
`println!` appends a newline before emitting. The SDK print buffer holds 128 bytes including that newline.
Formatting more bytes fails before the event is emitted. For general events,
[the event configuration](../../../txplane.toml) allows up to 16 KiB of payload and
128 bytes of topics per event. Print output is visible in a receipt
or in the node's `guest-stdout` section, while application acceptance markers
should continue to use an explicitly named `txplane_runtime::emit_event` call.

## Abilities

| Piece | Where |
|-------|--------|
| `#[abilities]` / `entry_*` | `txplane-derive` (re-exported from this crate) |
| `KeyAbility` / … | this crate (`ability` + crate-root re-exports) |

```toml
[dependencies]
txplane-runtime = { path = "../txplane-runtime" }

[package.metadata.txplane]
collect = true

[package.metadata.txplane.dependencies]
txplane-runtime = "0x1"
```

```rust
use txplane_runtime::{abilities, KeyAbility};
```

## Build check

From the repository root, enter the SDK workspace so Cargo uses its pinned toolchain and target configuration:

```bash
cd sdk-and-tools/crates
python3 -B ../../scripts/txplane-build.py run cargo check \
  --target .platform/riscv32im-unknown-linux-musl.json \
  -p txplane-runtime
```

This uses the pinned `nightly-2025-11-25` from `crates/rust-toolchain.toml`.
That Cargo accepts the JSON target directly and does not support `-Zjson-target-spec`.
The separate `rustc_contract_meta` toolchain is only for metadata extraction.

This RV32 check verifies the guest build. Host-side tests use the dedicated
feature selections in `scripts/regression-sdk-contracts.sh`; a host check alone
does not validate the guest ABI or linking.

## Heap and allocator lifetime

Linux-target USER members allocate from their deployment-declared, page-aligned
heap. Deployment normalization fills the versioned `__txplane_heap_bounds_v1`
anchor using ordinary member-base relocations; private-page restoration reapplies
these bounds. The inbound envelope and its alignment padding are excluded. There
is no additional 512 KiB BSS heap. With the current fixed envelope, a default
64 KiB heap grants 49,136 ordinary allocation bytes. Increase `heap_size` explicitly
for larger working sets, then rebuild and redeploy the BPA.

Each member owns an independent bump arena. Capacity bounds cumulative allocation
between safe resets, including allocations whose values have been dropped;
`dealloc` does not recycle individual blocks. An external entry initializes its
arena. A direct group entry initializes its arena only on its first use in that
activation, preserving live allocations across group calls. Never manually reset
while any allocation or reference remains live. Activation teardown restores the
member's private data, including allocator state.

The new SDK requires the current ELF-to-TXMI deployment normalization. Existing
ELFs without the new anchor retain their existing allocator when deployed; they
must be rebuilt to gain declaration-driven allocation. An unpatched new anchor
fails closed instead of falling back to a static heap.

## Fixed byte entries and USER budget metadata

`bytes256` is a fixed 256-byte ABI position. SDK entries can use `&[u8; 256]`
with a `([u8; 256])` entry declaration and return `[u8; 256]`. Multiple positions
use `&[[u8; 256]; N]`, `([[u8; 256]; N])`, and return `[[u8; 256]; N]`.
The current shared directional byte budget permits up to 64 such positions
(16 KiB). Encoding is the concatenated bytes without a BCS vector length prefix.
These forms do not declare an arbitrary-length `Vec<u8>` interface. A complete
source-built BPA example and execution test are in
[`txplane_bytes_roundtrip`](../../../contract-examples/txplane_bytes_roundtrip/README.md).

USER `instruction_budget` is deprecated schema-1 compatibility metadata. It is
optional, is no longer generated by default, and does not impose a per-member
instruction limit. Existing nonnegative values remain readable. USER, Kernel,
POLICY, SECURITY and FUNCTION execution all consume the same transaction Gas;
semantic modules have no separate instruction quota. Module stack bounds,
entry/return checks and capability checks still apply.
