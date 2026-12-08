# Kernel design and usage contract

Kernel is RV32IM firmware running inside the VM. It owns transaction-local calls, entry admission,
Frames/Slots, Grants, object lifecycle, policy and effect material. VM owns instruction/memory
execution; Chain owns final ledger validation and commit. Kernel is not an OS process scheduler,
network stack, filesystem, consensus engine or persistent ledger.

Use the current [descriptor](../../common/txplane_abi/src/protocol/stable_v1/mod.rs),
[release lock](../../common/txplane_abi/releases/stable-v1/abi-lock.toml) and
[resource budgets](../../common/txplane_abi/src/protocol/stable_v1/records/resource_budget.rs).
Machine ID 7, protocol families, module entry ABI, Profile structure and Kernel release are separate
identities. The selected families include Execution Profile 10, Ledger 11, Hook 8, Memory/KCALL 6 and
Kernel Module/Trust Group 5; inspect the descriptor rather than infer compatibility from filenames.

## Components and execution boundary

```text
USER/member KCALL → trusted trap record → SoftTrap → Profile admission → Core handler
                                                          ↘ admitted SECURITY hook
Kernel HCALL → controlled VM/Host MEMORY, STATE, CONTEXT and EFFECT
final effect material → Chain validation → atomic commit or failure/fee handling
```

[Boot](../../kernel/src/boot/txplane.rs) imports trusted inputs and enters root.
[SoftTrap](../../kernel/src/softtrap/unified.rs) and [KCALL table](../../kernel/src/kcall/table.rs)
separate USER dispatch from Host HCALL. [Frames](../../kernel/src/frame_table.rs),
[Slots](../../kernel/src/slot_alloc.rs), [Grants](../../kernel/src/grant.rs) and
[objects](../../kernel/src/object_table.rs) own their distinct lifecycles.
[Hook dispatch](../../kernel/src/hook.rs) uses admitted
[providers](../../kernel/src/security_provider.rs). `kernel_abi` forwards shared wire, adding private
adaptation rather than a second public encoding. Kernel uses single-Guest-hart fixed-capacity/pinned
storage; allocator stubs do not provide a general heap. M/U KernelState roles are logical;
current VM MemoryView enforces actual USER access.

A member is code within a Domain. Frame is call history; Slot is a reusable active window.
Same-domain direct calls allocate no cross-domain Frame. A1→B1→A2 still creates a new callback Frame
and cannot inherit the suspended ancestor's private data or arbitrary Grants.
Static USER libraries have USER authority only. Independent FUNCTION/SECURITY execute inside the
trusted Kernel boundary with admitted artifacts, capabilities and bindings; separate artifacts do
not make separate sandboxes. Core, selected modules and VM/Host form the reviewed trust boundary.

## Authorization and object-plane invariants

The default physical mapping policy is `M = L ∩ (T ∈ CreateTypeSet(D) ? RW : R)`.
CREATE and direct writing use the same frozen domain set; same-domain members share it. A receiver's
M is not bounded by the sender's M, but its L cannot exceed source L. New root/CALL/TRANSFER/ownership
RETURN grants evaluate eligibility and save M. Restoring existing borrows, VIEW, LOOKUP and view
reconstruction do not rerun policy. Ordinary load/store adds no separate Grant check.
Registered system types share `0x434f_0000/16` eligibility across admitted providers; object L,
ownership and service checks still apply. USER cannot declare this reserved namespace. Numeric
layout input is trusted admission data, not proof that arbitrary uploader claims establish provenance.
See [type authority](../../kernel/docs/type-authority.md).

Created objects retain their original creator Grant/Frame through calls, returns and transfers;
final recipient is updated independently. Imported UPDATE retains its final transfer source.
Natural-owner transfer closes the old private revocation family and invalidates its live borrows;
the new owner starts another family. Independent root authority is unaffected. A suspended source
cannot transfer. Active views converge immediately; suspended views converge before reactivation.
See [Grant revocation](../../kernel/docs/grant-revocation.md).

CREATE atomically prepares type/permission/resource admission, `ALLOC_ZERO`, Kernel `BIND_GLOBAL`
and required USER `SET_VIEW_PERM`, then publishes object/Grant/projection/epoch/cursor and encodes
the known VIEW. No USER or policy callback occurs between preparation and publication. Host receipt
and output failures remain checked. Capacity admission must not become an out-of-bounds access or panic.

The current CREATE request is two little-endian u32 fields (`object_type_id`, `logical_length`),
`a1=8`, with a 24-byte VIEW result. ObjectIDs follow append order and are not reused within a
transaction. USER cannot supply an ID or creation state key. LOOKUP still needs an active local
Grant; guessing an ID grants nothing. Persistent identity requires ledger authorization in a new
transaction. Named DOMAIN_BOUND/entry binding and linear-recipient keys remain independent mechanisms.
Current artifacts must use this request contract; do not relabel incompatible module bytes.

Private representation uses one authoritative object/type/disposition and view-generation identity.
Readonly projections may share physical mappings while each Grant/Borrow retains its own identity,
family and subject checks; writable origins/epochs are not merged. Before retiring a subframe's
borrows, revoke its projections. Reuse of a prepared projection position or Slot version is valid
only after the corresponding MEMORY publication succeeds. Pending read-only paths must retain
POLICY, CALL_ENTER, revocation-family and failure-atomicity checks.

Trusted caller identity comes from trap PC, active Slot, directory and Frame, never a USER-supplied
identity or raw address. Hooks restrict intrinsic authority; they cannot expand it. Canonical object
backing avoids copying whole bodies through ordinary return values, but descriptors, values, events,
deployment inputs and final material still require encoding/copies. This is not whole-system zero-copy.

## Calls, terminal handling and cleanup

| Phase | Required ordering and boundary |
| --- | --- |
| Root | Self-check, import, directory publication, entry visibility, objects, root Frame/Slot, CALL_ENTER, view/Grant and CONTEXT; no USER before admission |
| Cross-domain CALL | Trusted member/CallImport resolution, checked parameters/rights, Slot and candidate preparation, policy, view/value publication, CONTEXT |
| Same-domain direct call | Domain-local ABI path; same-domain KCALL_CALL rejects rather than silently changing route |
| Child RETURN | Entry result ABI, identity-bound CheckedReturn, budgets/capacity/references, result copy and Grant handoff, return commit, view retirement, Slot release, parent resume |
| Root success | Validate result, close write epochs, collect material, TX_EFFECT_CHECK, then STAGE |
| ABORT / trusted fault | Preserve typed failure; clean candidates/suspended calls; trusted Kernel faults fail-stop and cannot resume USER |

CALL parameters are pinned in Kernel-private storage before switching views. Checked return proofs
cannot cross intervening USER/policy callbacks. A child return is not transaction commit. An unfinished
child prevents successful root closure. Fees are ultimately decided by Host/Chain, not by the absence
of business effects.

Frames retain historical identities through RETURN; Slots become reusable. VIEW/ObjectHandle is valid
only under current object, Frame, range and rights. Deletion, revocation and transaction end invalidate
saved copies. Module contexts and borrowed facts live only for the synchronous call. Cached immutable
images may outlive sessions; their permissions may not. Session cleanup must revoke aliases before reuse.

## Semantic placement and security providers

Coin defaults to Kernel built-in (`kernel-builtin` / `coin-builtin`), with explicit Core service binding.
Independent Coin FUNCTION needs a module Kernel, TXAR and KCALL/service binding. Host Coin is an
explicit ablation reference, not a production deployment option. Neither MMU choice nor a missing
binding selects another Coin implementation. All USER, Kernel and module instructions share transaction
Gas; module reentry/calls do not reset it. Code/stack bounds, return checks and capabilities remain mandatory.
Only known Core leaf-service imports are supported; arbitrary FUNCTION dependency graphs are not.

<a id="hook-contract"></a>
<a id="guide-kernel-docs-security-hooks"></a>

### Security hook authority and failure boundaries

Kernel intrinsic validation establishes trusted caller, target, object rights and resource bounds.
Hooks may restrict that authority; they cannot waive entry visibility, manufacture ownership,
expand a Grant or authorize a new Host interface. [Hook dispatch](../../kernel/src/hook.rs) selects
admitted system, entry and KCALL bindings from the frozen execution profile. An unbound event
permits the operation only after its intrinsic checks.

| Hook | Timing, facts and authority |
| --- | --- |
| CALL_ENTER | After intrinsic target/entry/parameter/candidate checks, before USER publication; system bindings then entry bindings; Deny prevents called business execution |
| KCALL_REQUEST | After Profile admission and request validation, before handler; request check, not candidate-publication callback |
| TX_EFFECT_CHECK | After root material collection and completion checks, before STAGE; system plus activated entry policies; Deny prevents successful business stage |

V3 typed SECURITY uses copied typed projections, Helper ABI V2 and matching module/Profile bindings.
V4 borrowed SECURITY declares event/fact needs with `borrowed_security_module!`, packs explicitly with
`--abi-version 4`, and requires a matching Profile V6 SECURITY_MODULE provider of the same ID.
Configuration, fact masks, hook masks, error tables and budgets must all be admitted. Facts are Core
provided, never USER assertions. Borrowed data cannot escape the synchronous call.

KCALL_REQUEST supports EVENT, OBJECT_CREATE, DELETE, TRANSFER and LOOKUP. Bounded FUNCTION hooks
require V6, a V4 provider and `FunctionKCallAbiV1::supports_request_hook()`. The FUNCTION input limit
is 16 KiB; nonempty input/output needs layout references and valid error tables. Check buffers/aliasing
before invoking hooks. The hook and handler consume the same stable input. `FACT_KCALL_ABI` and
`FACT_KCALL_INPUT` are constructed only when needed; there is no KCALL candidate fact.
Protected Coin/Core binding restrictions remain. Unsupported nonempty bindings reject at admission.

The full EVENT request maximum is 16,524 bytes (12-byte header + 128-byte topics + 16 KiB payload),
with its separate 32 KiB request-facts window. This is distinct from FUNCTION's 16 KiB request and
CALL/RETURN value budgets. See [request facts](../../kernel/src/kcall_request_facts.rs).

Experimental `e07-nr-builtin`, `e07-gs-builtin` and `e07-synth-builtin` expose only their registered
CALL_ENTER fact combinations. Compilation does not bind them. V4 independent modules do not require
these builtin features; borrowed-audit instrumentation does not activate a provider. Never infer ABI
from buffer length or change a label to make bytes pass. Invalid facts, references, configuration,
errors or decisions fail closed. Static packing is not activation evidence.

An effect-only entry binding must register its transaction policy even when no CALL_ENTER facts
are needed. Lazy fact construction cannot skip Profile or candidate validation. Candidate facts,
typed projections and borrowed configuration remain valid only during the synchronous hook call.
An allowed effect check still requires subsequent Chain ledger validation; later failures remain possible.

The [provider admission](../../kernel/src/security_provider.rs) and
[module invocation](../../kernel/src/policy/module.rs) implementations define the checks.
[Grant revocation](../../kernel/docs/grant-revocation.md) explains authorization lifetime.
Execution tests must cover malformed returns, missing facts, invalid configuration, denial before
business execution and rejection before effect staging.

## Geometry, budgets and build controls

Public entry/helper addresses are distinct from private implementation placement. Core, SECURITY,
Coin and optional observation code share a private 7 MiB RX range, loading only actual ELF segments.
Fixed SoftTrap/helpers/gates and W^X checks remain unchanged. See the
[address layout](../../kernel/docs/kernel-address-space-layouts.md). Host D/F windows carry current
authorized mappings only; holes remain inaccessible. Retained capacity is neither RSS nor a longer
Grant lifetime. Window changes do not change 16 MiB Slot span, 31 active Slots or Kernel addresses.

| Resource | Current bound and ownership |
| --- | --- |
| Coin selection | Root `txplane.toml`; Make `FUNCTION_LOCATION` selects one matching recipe; Cargo default built-in; explicit alternatives disable defaults |
| Kernel releases | Release 1 or explicit `kernel-release-v2`; same selected wire, distinct genuine ELF identity and KCALL lookup implementation |
| Kernel stack | 256 KiB RW/NX; text RX; no W+X |
| Module stack | 1 KiB maximum, declared `stack_budget`; a larger declaration does not enlarge the actual window |
| Slot / Frame | 16 MiB; 31 active Slots / 65 cumulative Frames, including root |
| Members/domains/entries | 64 each; call and entry-security bindings 256 each; independent directory and byte limits |
| CALL / RETURN | 16 KiB each; cumulative copied values 1 MiB; 128 ABI positions and 64 object positions per direction |
| Cumulative copy accounting | Child CALL/RETURN and actual root return; excludes root input, envelope headers and unused return capacity |
| Objects / Grant history | 64 objects including imports plus cumulative creations; 256 Grant history; deleting/revoking does not refund history |
| Active projections / borrows | 128 each; pending and typed candidates 64 each |
| Effects / events | 64 candidates; 64 events, 64 KiB total event bodies; each event topics 128 B and payload 16 KiB |
| Policy / fact windows | 64 policy activations; KCALL facts 32 KiB; effect facts 64 KiB |
| Profile / module configuration | 32 KiB / 16 KiB; admitted readonly identity, not a mid-transaction hot switch |
| Diagnostics | `security-evidence`, `capacity-observation`, stage tracing and borrowed audit are explicit separate builds |

Use the actual shared constants and loaded consumers, not an unused duplicate definition. Independent
maxima need not all be simultaneously attainable. Capacity observation is published only when enabled
and validated after Stage/Abort; early OOG/missing snapshots stay unknown, never zero. ABORT observes
usage before discarding material. Default build is release-lto and writes ignored `kernel.elf`/target.

## Extension, verification and failures

Define supported semantics/errors → choose implementation location → declare entry/capability/budget
→ register type/export → build/verify → publish and bind → activate → exercise real allow/deny cases.
New KCALL requires shared definitions, table, Profile admission, request validation, hook timing and
Host capability checks. A new SECURITY provider requires actual registration; a USER address cannot
become a builtin handler. Kernel replacement follows authorized publication and activation; never
overwrite authority of a live transaction.

See [Kernel recipes](../../kernel/README.md#component-usage-recipes).
`kernel/scripts/regression-gk.sh` runs component checks and genuine release builds;
`kernel/scripts/regression.sh` is empty. Joint functional/full acceptance uses the
[test guide](../../scripts/made_script/README.md#testing); component PASS does not certify full execution
or performance. Nondefault Coin placement must first build the matching Kernel. A regression's
`COIN_PATH` controls module arguments, not Kernel Make selection.

| Failure | Boundary and response |
| --- | --- |
| Tool/selection/layout/seal/import failure | Do not enter USER; prepare pinned dependencies and matching artifacts |
| Unknown KCALL/missing binding | Preserve typed status; correct publication/activation, never assume missing service succeeded |
| Permission/entry ABI rejection | Do not publish unauthorized candidates or revive old VIEWs |
| Module stack/import/target rejection | Rebuild supported artifact; a larger declared budget cannot enlarge a window |
| Bad return/reference/facts | Fail closed; no successful business STAGE |
| User trap/panic/OOG | Preserve category, clean authority and distinguish fee treatment |
| KernelFault | Trusted fail-stop; preserve input/artifact identities and do not downgrade to hide it |

The USER arena currently begins at zero; no nonzero root-base protection is promised. Current private
KMD0/KMS3 are v3 (KMD0 rows 40 bytes) and require matching producers/consumers. Numerical type admission
is not a complete package/module provenance system. Basic Coin has no regulatory deny-book/global
pause extension. No arbitrary FUNCTION DAG or production certification is claimed. Candidate review,
freeze and end-to-end readiness remain governed by the actual release lock and execution receipts.

<a id="guide-docs-specification-capacity-evidence"></a>

## Capacity and consumed-artifact evidence

Use the [capacity fixtures](../../contract-examples/txplane_capacity_boundaries/README.md) and
[shared resource budgets](../../common/txplane_abi/src/protocol/stable_v1/records/resource_budget.rs)
from this release. Loaded members and their combined external entries are transaction-level limits;
packing an otherwise valid BPA does not prove that its complete execution closure fits.
The 8/9-member and 16/17-entry fixtures are small positive examples under the current 64/64 limits.
Group-only members still consume member capacity even when they have zero external entries.
Do not load unreferenced members merely because they share a Domain, or renumber directory holes.

## Distinguish the evidence layers

| Layer | What a successful check establishes | What it does not establish |
| --- | --- | --- |
| Build manifest | Artifact bytes, build command, tools and configuration match the recorded inputs | Actual loader consumption or execution |
| Consumption report | The reported loads match the predeclared roles, transaction identities, sizes and digests | Authenticity of the producer or a real VM parsing-boundary observation |
| Fixture inventory | Statically referenced fixture paths, presence and identities | Runtime use, complete dependency discovery or isolation |
| Capacity handoff | BPA-local members, ABI entries, dependencies and expected outcomes | Ledger admission, actual closure, Kernel execution or successful business effects |

`scripts/acceptance/kernel-evidence.py prepare` requires the T6–T8 build manifest and a nonempty load plan with unique
load IDs. The manifest, its ABI lock and its wire manifest must all identify the suite in the
current Stable V1 release lock (Suite ID 7). It produces PREPARED with consumption evidence MISSING. `verify` rechecks those original
inputs and a supplied consumption report; REPORT_MATCH still means acceptance NOT_EVALUATED.
Missing or extra loads, wrong transactions, fallback, digest mismatches and missing roles must fail.
Producer labels in JSON are not signatures. Real consumption requires measurement at the actual
loader parsing boundary, forwarded unchanged, plus a byte-substitution negative test at that boundary.

## Build and hand off the fixtures

```sh
python3 -B scripts/regression/regression-capacity-contracts.py --offline
python3 -B scripts/acceptance/kernel-evidence.py --help
```

The first command requires prepared toolchains and offline dependencies. Read its fresh report and
exit code; a leftover successful file after a failed command is not current evidence. For chain/VM
execution, preserve the BPA, ELF and ABI digests, actual package identities, complete loaded member
set and merged entry count. Verify expected return values and events only after successful admission.
A deployment or linker failure cannot stand in for an expected runtime capacity rejection.
Do not label the handoff's NOT_RUN execution fields PASS without those downstream observations.
