# VM design and usage contract

This research VM interprets RV32IM Kernel and USER code on Linux/x86-64. It enforces memory access,
Gas, HCALL and typed termination. Kernel controls transaction authorization; Chain owns persistent
ledger commit. The [descriptor](../../common/txplane_abi/src/protocol/stable_v1/mod.rs) and
[release lock](../../common/txplane_abi/releases/stable-v1/abi-lock.toml) identify the current candidate.
A module ABI, Profile structure and Kernel release are independent identifiers.

## Architecture and supported paths

```text
single-member ELF + ABI → standalone assembly + temporary Ledger ─┐
Chain deployment + closure + configuration → sealed Ledger input ─┤
                                                                ↓
                           BaseVMImpl → bootstrap → CallGate → Kernel → USER
                                                   ↕ KCALL / HCALL
                                      VM / host_call / Ledger services
                                                   ↓
                                 typed terminal → owned effects → reclaim
Chain separately validates fees, versions, authority and atomic ledger commit.
```

| Entry or component | Responsibility and boundary |
| --- | --- |
| [BaseVMImpl](../../vm/riscv32_vm/src/core/base_vm.rs) | Engine/session ownership, execution and reclaim |
| [bootstrap](../../vm/riscv32_vm/src/core/txplane_boot.rs) | Validate Kernel, layout, configuration, members and load plan before enabling CallGate |
| [CallGate](../../vm/riscv32_vm/src/core/call_gate.rs) | Mode, trap, capability and memory boundaries; KCALL, HCALL, group calls and Core imports remain distinct |
| [MemoryView](../../vm/riscv32_vm/src/core/memory_view.rs) | Current authorized projection; a resident backing page alone grants nothing |
| [backing store](../../vm/riscv32_vm/src/core/backing_store.rs) | Physical bytes, ownership and release accounting |
| [host_call](../../vm/host_call/src/lib.rs) | Controlled computation, context and memory services, not ledger commit |
| [LedgerPort](../../vm/ledger_interface/src/lib.rs) | Inputs, objects, effects, terminal and reclaim services supplied by Host/Chain |
| [LedgerMock](../../vm/ledger_mock/src/lib.rs) | Replaces Ledger only; still uses real Kernel/interpreter/MMU and does not establish real fee settlement |

The standalone `runner` requires `standalone` and accepts one public u32→u32 member using matching
ELF/ABI. It does not accept BPA packages, object/cross-domain closures or module bindings. Those use
the [Chain adapter](../../chain/txplane-chain/src/vm/backends/txplane_rv32/adapter.rs).
A low-level fixture assembly function is not a general deployment interface.

SHA-256 and strict Ed25519 verification are controlled Host services. They do not by themselves
authenticate external transactions: the Chain must separately bind and verify sender signatures.
Independent SECURITY/FUNCTION modules execute inside the trusted
Kernel boundary, not an isolated sandbox. No automatic arbitrary module-HCALL directory or general
FUNCTION dependency graph is promised. Reference engines have their own contracts and execution loops.

## Control, memory and accounting invariants

USER cannot choose its identity or Frame through registers. Kernel derives them from trusted trap
and active state, checks bindings and Grants, then requests a context transition. Static USER libraries
cannot enforce authority on other code. Same-domain direct calls share trust and allocate no new
cross-domain Frame; A1→B1→A2 creates an independently admitted callback Frame.

MemoryView records permission; backing stores bytes. RETURN, revocation and reclaim invalidate old
views and handles even when immutable content remains resident. Reuse requires matching identity,
clean state and live ownership. Failed cleanup quarantines the affected engine.

| Access | Software-MMU | Host-MMU | Shared obligation |
| --- | --- | --- | --- |
| fetch | Translate active view and execute permission | Validate publication and protected F window | Read permission is not execute permission |
| load | Check current U/R, full range and pages | Current D window or controlled access lease | Reject missing, revoked or out-of-range access without software fallback |
| store | Check full U/W range, then update bytes and evidence | Prepare controlled write, then record VM evidence | Cross-page failure must not partially write; CPU protection does not update software dirty/object sets |

Host-MMU uses Host mappings and signal ownership; RV32 instructions still run in the interpreter.
Publication and mapping also cost time. No speedup follows from the mechanism alone.

[GasScheduleV1](../../vm/riscv32_vm/src/core/gas.rs) charges instructions, memory operations and HCALLs
against one VM balance. Ledger receives a Waterline and returns a GasCursor consumption value;
that cursor is not another balance. Services check budget before externally visible effects.
`max_steps` is a Host safety bound, not Gas. Stopping there without a typed Guest terminal is a HostFault.
Only `Completed` permits further effect validation; all other terminals discard business candidates.

## Interfaces and lifecycle

| Interface | Result and ownership | Preconditions and failure |
| --- | --- | --- |
| `try_new_with_memory_backend` | Host-owned VM | Compiled capability, platform and allocation must match; returns error without backend substitution |
| `bootstrap_standalone_u32` | Report and Host-owned result observer | Matching single-member public u32 entry; failed assembly must not continue to run |
| `bootstrap_txplane_with` | VM owns the supplied port | `TransactionSource::Ledger`, sealed runtime, canonical TXMI and load plan; gate enabled last |
| `active_memory_backend` | Actual ready backend or error | Inspect after bootstrap, not the requested string |
| `run_to_exit_status` | Typed terminal | Distinguish Guest errors, OOG and trusted faults |
| `reclaim` / `release_reclaimed_session` | Revokes session authority and permits container reuse | Reclaim permit belongs to this VM; failure forbids pooling |

Order is construct → assemble/validate → Kernel initialization → admitted first USER context →
calls/services → terminal/materialization → reclaim → release. Kernel initialization precedes USER;
bootstrap success is not evidence of USER execution. Effects must become Host-owned while their
resolver is valid. Never read a Guest pointer after reclaim. A successful business terminal does
not waive cleanup, and an execution failure does not prove cleanup already happened.

Engine containers may be reused only after successful reclaim/release. Sessions, one-shot imports,
permissions and handles never cross transactions. Window leases bind generation, epoch, identity
and range. Canonical object spans derive from the current snapshot; unowned raw pages grant nothing.
Immutable caches retain content while identity matches. Private backing requires correct cleaning,
retirement and reconstruction before reuse. Owned effect bytes may outlive the resolver; raw borrows may not.

## Build capabilities and selection

| Build | Unset environment | Explicit software | Explicit Host |
| --- | --- | --- | --- |
| `software-mmu-only` | Software | Accept | Reject |
| `host-mmu-only` | Host | Reject | Accept only on supported/ready Host |
| `host-mmu` dual | Software | Accept | Explicit request plus platform/construction/publication checks |

Host requires Linux/x86-64 and 4 KiB pages. Initialization, mapping or access failure never triggers
software fallback. Cargo feature addition is transitive; incompatible only/dual combinations reject.
CLI and examples call `from_environment`, falling back to the compiled default only when the variable
is absent. An explicit library constructor consumes its parameter. Use the fallible constructor in
new embedding code; do not assume an environment variable overrides every constructor.

## Budgets and configuration

| Setting | Value, timing and boundary |
| --- | --- |
| Guest address/page | 4 GiB / 4 KiB; 16 MiB Slot; USER arena currently begins at zero; virtual reservation is not RSS |
| Standalone Gas | CLI default 1,000,000,000; `--gas`; Ledger uses admitted budget |
| Standalone max steps | 10,000,000; `--max-steps`; no terminal at limit is noncommittable |
| Backing store | `ArenaConfig` default capacity/high watermark 1,048,576 pages, low watermark 0; `low ≤ high ≤ capacity`; not eager 4 GiB residency |
| Backend layout | Derived at bootstrap from Profile/pages/active Slots, not an independent CLI geometry override |
| Execution input / effect metadata | 512 KiB / 64 KiB; call bodies and cumulative copied bytes have separate ResourceLimits |
| Active Slots / historical Frames | 31 / 65; RETURN returns Slot capacity, not historical quotas |
| Diagnostics | Separate compile features and execution strategy; instrumentation is not clean timing |

Use [shared budgets](../../common/txplane_abi/src/protocol/stable_v1/records/resource_budget.rs),
[Profile limits](../../common/txplane_abi/src/protocol/stable_v1/records/execution_profile/rows.rs)
and [configuration identity](toolchain.md#configuration-and-build-identity). Metadata heap/stack
requests differ from actual loader bounds, envelope reservation and RSS. Protocol/layout changes
require all producers, consumers and dependent cache keys to agree.

## Implement a Ledger port

Implement `TransactionImport`, `ObjectPlane`, `EffectSink`, `TerminalSignals`, `VmReclaim` and Debug;
the combined LedgerPort is then supplied automatically. Use the
[port contract](../../vm/ledger_interface/src/contract.rs) and real
[Chain Ledger](../../chain/txplane-chain/src/chain/ledger.rs) as references.

1. Resolve deployment, closure, current object snapshots and fees on the trusted side. Construct
   canonical input, TXMI, load plan and a sealed runtime matching the Kernel.
2. Bind all object spans before one-shot import. A short buffer must not consume the import opportunity.
3. Encode stage/abort with the shared codec. Resolve Borrow/SpanBorrow through the VM resolver into
   owned bytes while the view is live. The default resolver produces owned Vecs; do not claim total zero-copy.
4. Check Waterline before service effects, return the proper GasCursor/terminal/reclaim permit,
   and handle normal stage separately from direct OOG/trusted-fault cleanup. Permits cannot cross VMs.
5. Supply `TransactionSource::Ledger`. Chain still checks versions, authority, effects and fees.

Cover duplicate import, invalid spans, OOG, foreign permits, reclaim faults and reuse isolation.
Use [preflight/simulation tests](../../chain/txplane-chain/tests/transaction_preflight.rs) for the
corresponding real Chain behavior.

## Implement an HCALL service

The [SHA-256 service](../../vm/host_call/src/compute.rs) receives checked Host bytes; the
[dispatcher](../../vm/riscv32_vm/src/core/ecall.rs) decodes requests, CallGate checks capability/memory
and GasSchedule prices work. Registers are `a0=message`, `a1=length`, `a2=digest output`,
`a3=capacity`; insufficient output capacity returns OutOfBounds, never truncated success.

A new service needs shared number/codec, precise errors, CallGate admission, memory leases, pricing,
dispatch registration and consumer declarations. Registration alone is not authority. The dispatcher
is bound/frozen when the formal gate is enabled. Cryptographic services need fixed algorithm
semantics and independently sourced valid/invalid vectors.

### Ed25519 verification

`HCALL_COMPUTE_ED25519_VERIFY` (`0x8300_0102`) verifies ordinary Ed25519 over the exact message
bytes, including an empty message. It uses pinned `ed25519-dalek 2.2.0`
[`verify_strict`](https://docs.rs/ed25519-dalek/2.2.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict):
public keys are 32 bytes, signatures are 64 bytes, and malformed keys, noncanonical signature
scalars and small-order public keys or R points are rejected. This service does not perform
Ed25519ph, Ed25519ctx, transaction encoding, sender identification or replay prevention.

Registers remain `a0=request address`, `a1=request length`, `a2=response address`, `a3=response
capacity`. The 40-byte `SignatureVerifyRequestV1` header contains relative offsets and lengths for
the key, message and signature inside the request; `flags` and `reserved` must be zero. Success
writes the existing 16-byte `SignatureVerifyResponseV1` and returns its length in `a1`.

| Request or verification result | Status / response |
| --- | --- |
| Valid signature | `HCALL_OK`, `valid=1` |
| Wrong key/signature width, malformed key or invalid signature, with valid request ranges | `HCALL_OK`, `valid=0` |
| Short request, nonzero flags/reserved or invalid/overflowing ranges | `HCALL_INVALID_ARGUMENT`, no response |
| Unsupported ABI header | `HCALL_VERSION_MISMATCH`, no response |
| Response capacity below 16 bytes | `HCALL_OUT_OF_BOUNDS`, no response |

The service follows the Compute V1 wire contract and the configured HCALL Gas schedule.
Gas units are not a measured estimate of native verification time.

The [public test inputs](../../vm/host_call/test-vectors/ed25519-rfc8032.txt) come from
[RFC 8032 section 7.1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1).
Helper tests cover all three signatures, message/key/signature mutations, invalid widths,
weak points, noncanonical scalars and digest-based forgeries. E04's registered dispatcher test
exercises valid/invalid verdicts and malformed envelopes through the production handler.

```bash
python3 -B scripts/txplane-build.py run cargo test --locked --offline -p host_call compute::tests
python3 -B scripts/txplane-build.py run cargo test --locked --offline -p riscv32_vm --lib \
  core::ecall::tests::e04_registered_signature_entry_checks_both_verdicts_and_abi -- --exact
python3 -B scripts/txplane-build.py run cargo test --locked --offline -p riscv32_vm --lib sha256
python3 -B common/txplane_abi/tests/stable_release.py --self-test
```

## Verification, failures and limits

Run the [VM recipes](../../vm/README.md#component-usage-recipes) and
[test guide](../../scripts/made_script/README.md#testing). For a backend change verify identical
success, rejection, OOG, old-view, cross-page-write and reclaim-failure cases. Compare original
addresses, permissions, dirty/object evidence, Gas, terminal category and cleanup; timing on different
inputs is not equivalence evidence.

| Failure | Required action |
| --- | --- |
| Kernel/layout/Profile/seal mismatch | Rebuild matching inputs; do not relabel bytes |
| Backend unavailable/not active | Use a supported matching build; no fallback |
| InvalidHandle/PermissionDenied/stale view | Re-enter through authorized binding, not a saved address |
| UserError | Inspect typed Guest failure and input; expected Fib overflow is not Kernel damage |
| OutOfGas | Discard business candidates and perform direct reclaim; preserve fee rules |
| KernelFault | Save Kernel/input identities; fail-stop, never resume USER |
| HostServiceError/HostFault/HostResourceFailure | Separate request failure, invariant damage and resource shortage; quarantine affected state |
| No typed Guest terminal | Inspect bounds/loop; leaving the execution loop is not success |
| Reclaim/permit failure | Isolate or destroy; never pool a dirty engine |
| Missing ABI/unsupported standalone entry | Rebuild matching artifacts or use the full Ledger path |

The USER arena begins at zero; no natural null-page protection is promised. Virtual reservation,
RSS, immutable cache, engine pool and transaction authority are distinct. Construction, bootstrap,
Kernel initialization, USER intervals, HCALLs and Chain commit have different timing boundaries;
this document does not assign them zero cost or claim end-to-end speedup. Candidate ABI checks and
component tests are not security audits, cross-platform certification or production approval.

## Memory mechanism details


[Host windows, decode-cache identity and retirement](#guide-docs-vm-memory-mechanisms) explain address
translation, fault ownership, authorization and partial-release invariants without archived checkout instructions.

<a id="guide-docs-vm-memory-mechanisms"></a>

## Host memory windows, cache identity and retirement

Host-MMU implements the same current-view permissions as Software-MMU. A virtual reservation
is address space, not resident memory or an authorization. Unused pages remain inaccessible.
Only authorized rows receive backing aliases; a USER reservation never authorizes Kernel pages
or another process slot. The [VM specification](vm.md) defines the public lifecycle.

## Data and instruction windows

The D window uses a page-aligned origin and an injective rotation of Guest addresses:
`offset = GuestVA.wrapping_sub(D_guest_base)`. Only after the original Guest range and Host range
checks may it form `D_host_base + offset`. A single request must not wrap across the end of the
RV32 address space. Permissions, faults, write evidence and accounting use the original address.
Every authorized readable page must fit; unusual valid mappings expand the envelope.
Production preference includes the object arena through the owning slot from the first publication,
so the first object does not require changing from a no-object geometry.

F uses checked `GuestPC - guest_base` and checked Host addition. It must include every executable
page; it cannot mask high bits or alias another slot. Origin and length belong to plan, publication
and delta identity. Matching relative offsets do not permit reuse under a different origin.
Retained geometry still requires the same view/epoch and current authorization/backing checks.
Revoking an object revokes its alias even if its window or physical bytes remain reusable.

A fetch envelope miss must not dereference Host memory. Only the matching private typed error,
current window, original address/width, permissions, publication and signal credential can justify
a logical Guest denial. Missing authorized coverage, stale credentials, quarantine or unrelated
I/O failures remain Host faults. Do not fabricate a signal or fall back to Software-MMU.
The empty reservation pool cannot contain live aliases.

## Decoded instruction cache

The complete key retains all PC bits and engine, publication, authorization revision, canonical
generation, mode, view and execution epoch identities. A nonzero identity tag distinguishes a
valid entry from an empty slot; unused payload is initialized. On tag exhaustion clear all cache
keys before recycling identities. The cache stores decoded instructions, not execution authority:
live proof, permissions, gas, CFI, guard, bounded execution and invalidation remain mandatory.

## Canonical page retirement

Physical release success marks the lease released and returns its charge once. Closing paths
may remove that record without releasing it again. An unreleased shared page still needs a unique
ownership check; owners can disappear after a batch scan. Keep owner, isolation state and charge
when physical release fails. Retrying partial progress must not free a location already used by
a new generation. Dropping a record is not equivalent to releasing a physical page or alias.

The current tests include [compact data](../../vm/riscv32_vm/src/core/host_mmu/compact_data_tests.rs),
[compact fetch](../../vm/riscv32_vm/src/core/host_mmu/compact_fetch_tests.rs),
[lease retirement](../../vm/riscv32_vm/src/core/host_mmu/lease_retire_tests.rs) and the
[VM core](../../vm/riscv32_vm/src/core/base_vm.rs). Verify original addresses, faults, write evidence,
stale identities, shared ownership, partial failures and budget accounting. Diagnostic builds
can inspect mechanisms but cannot supply production timing. Historical optimization attempts,
including withdrawn input-copy reductions, are not capabilities or performance claims of this source.
