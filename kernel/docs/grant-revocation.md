# Ownership transfer and incremental Grant revocation

This page explains current Kernel authorization and publication ordering. Read the
[Kernel specification](../../docs/specification/kernel.md) for component boundaries,
resource budgets and supported combinations, and [type authority](type-authority.md)
for logical rights and physical mapping qualification. These mechanisms maintain
Kernel-private state; ordinary USER load/store adds no separate Grant check.

## Behavior

An active natural owner can transfer an object with outstanding read-only loans.
Both `OBJECT_TRANSFER` and CALL's linear-transfer policy close the old owner's
revocation family. Every live loan in that family becomes logically revoked
before USER resumes. The successor owner starts a new family and can use and
transfer the object again. A historical parent does not make the successor a
borrowed handle.

The source must be the current Frame's usable natural-owner authority. A borrower
cannot command an owner's transfer, and a suspended owner cannot transfer.
Independent root authority is unaffected and still constrains conflicts. DELETE
retains its stricter no-other-live-Grant admission rule.

For `A₁ → B₁(read loan) → A₂(callback)`:

1. A₂ transfers A's object and closes the old family.
2. B₁'s old handle cannot delegate, transfer or return a reference to the object.
3. B₁ is suspended, so its old physical mapping may temporarily remain installed.
4. Before B₁ resumes, its changed objects are reconciled. The old raw pointer
   faults unless independent, currently valid authority permits that access.
5. If ownership moves to B's Domain, B₁ can use the new owner handle after resume;
   the old loan handle remains revoked.

## Private state and ordering

| Source | Maintained state |
| --- | --- |
| [Authority](../src/grant/authority.rs) | Monotonic family identities, live subject/object/family buckets, logical-write and active mapping R/W counts; aggregates are directories rather than duplicated totals |
| [Views](../src/grant/views.rs) | Exact view/Domain/Frame binding, certified epochs and coalesced changed-object bits; explicit rebind state for reclaimed projections |
| [Projections](../src/grant/projections.rs) | Lists indexed by Grant, object and view, with a bounded reusable record pool; no Grant × object × view matrix |
| [Transitions](../src/grant/transition.rs) | Source/recipient admission and resource preflight, atomic MEMORY application, then logical publication |

A Grant's effective status is its local terminal status, otherwise `Revoked` if
its family is closed, otherwise its local Active/Suspended status. Public records
and final authority snapshots expose that effective status. Retiring one loan
does not close the entire family.

Family closure unlinks contribution buckets and notifies affected views rather
than rewriting every historical descendant. A view with unchanged subject epochs
and an exact matching binding can use its existing fast return. Changed views
reconcile only notified objects, preserve independent permissions and change PTEs
when needed. Only the view applying its changes clears its pending object bits.
A new binding must install its own authority; writable provenance may require
resume work even when no transfer occurred.

Inactive projection-record eviction invalidates the affected view and requires
SET/CLEAR before activation, including an empty resulting permission set.
Permission union is folded into the required live-source traversal. Read-only
aliases can share one physical view/object projection while retaining distinct
Grant/Borrow, family and subject identities. Writable sources and epochs remain
separate. A shared mapping never makes those handles interchangeable authorities.

Retiring a read representative reanchors only to another valid read source.
Terminal RETURN drops the child view's projections before retiring its loans.
An operational live-family index does not need a second closed-family check;
untrusted or historical GrantID lookups still require effective-status checks.

## Admission, MEMORY and publication

USER stays stopped throughout preparation and publication. Source/recipient,
rights and resource admission happen before Host memory work. CALL prepares all
arguments together; a failure must not publish an earlier argument's authority.
MEMORY failure leaves logical ownership and the old converged view unchanged.
A malformed success receipt is terminal and cannot justify resuming USER with an
unverified mapping. Policy is not rerun after successful admission.

Prepared projection positions and Slot versions are single-use facts of that
stopped-USER operation. They are consumed only after successful MEMORY publication,
not reused across later appends. CALL and TRANSFER publish through the existing
index/pool, advancing the affected Slot's physical revision once per batch.
TRANSFER retains the exact selected projection positions through capture and
publication, preserving independent authority.

The admitted Keep/Frame/read-only CALL case can consume Pending directly when
the receiving Domain has no natural authority. Mapping operations deduplicate
objects, while logical handles retain their individual authority. POLICY and
CALL_ENTER still run. Natural receiver authority, suspension, transfer and
writable calls retain the general publication path and its failure checks.

## CREATE and object identity

The current CREATE request is `object_type_id` plus `logical_length`: two
little-endian u32 fields, exactly eight bytes, under KCALL family 6. Kernel assigns
an append-only transaction-local ObjectID and returns a 24-byte Grant VIEW. USER
cannot choose the ID or a creation state key. ObjectIDs are not reused within a
transaction, including after deletion. An ID alone grants no authority; LOOKUP
still requires an active local Grant.

CREATE uses one admitted type/permission/resource decision and one atomic MEMORY
batch: ALLOC_ZERO, Kernel BIND_GLOBAL and any required USER SET_VIEW_PERM. Only a
validated success permits publishing Object, Grant, projection, epoch and arena
cursor, then encoding the known VIEW. Imported objects and cumulative creations
share the object budget; deletion does not refund that history. Kernel-only Coin
creation does not install a writable USER projection. Allocation failure remains
a controlled rejection, transaction-terminal at the current KCALL boundary.

The original creating Grant/Frame remains attached to a retained CREATE material
as its final recipient changes. Named DOMAIN_BOUND/entry bindings and linear
recipient keys are separate from initial creation. A new object can therefore be
transferred through an entry and committed with that recipient's declared key.
Do not force the final effect's key to zero merely because creation is keyless.
Persistent identifiers and final installation follow the
[Chain contract](../../docs/specification/chain.md#deployment-bound-object-types).

Build matching Kernel, Host, SDK, metadata and affected contract artifacts for
this request contract. Required module-family and call-length checks remain
mandatory; changing a label or passing preflight does not establish execution
compatibility. [Shared protocol definitions](../../common/txplane_abi/src/protocol/stable_v1/mod.rs)
and the [address layout](kernel-address-space-layouts.md) define the selected inputs.

## Cost and implementation limits

Work scales with affected contribution buckets, notified views, actual projection
sources and backend page operations. Transfer is not unconditionally O(1), and
final history serialization remains linear in the actual history. Borrow
retirement still visits live borrow rows rather than scanning retained Grant
history. Bucket/Aggregate directories remain eagerly maintained; no optimality
or measured benefit for a different construction is established here.

Narrow status and mapping queries avoid unnecessary full-record reads; callers
needing complete Grant facts still read them. EFFECT-mode dirty-receipt and
write-evidence bookkeeping remains, independently of optional LINEAGE output.
Sharing projections or reducing private metadata is not an RSS, throughput or
whole-system zero-copy result. Necessary authority checks and write provenance
must remain intact.

## Reproduce the focused regression

Prepare the [pinned environment](../../scripts/README.md), then run
from the source root:

```bash
bash scripts/regression/regression-grant-family.sh
```

The script builds the source Kernel and Rust/BPA fixture, runs Kernel host tests,
and exercises software-only and Host-MMU-only drivers. Its checks cover stale
raw-pointer access, stale transfer/RETURN_REF rejection, callback transfer,
successor use and retransfer, suspended-owner refusal, rollback and execution
after failures. Unit cases cover independent authority, memory failure,
whole-CALL preparation failure and projection-capacity pressure.

The stale RETURN_REF case terminates through Kernel `return_ref_invalid`, without
a normal failure material or usable Gas receipt. Require that rejection and
unchanged business state, not an arbitrary nonzero exit. It is not a successful
throughput sample.

Commands and expected checks are verification methods, not a current PASS receipt.
Keep actual source/tool/configuration identities, artifact hashes and outcomes
for each run. [Joint testing](../../scripts/made_script/README.md#testing) covers
broader acceptance; [performance diagnostics](../../scripts/performance/README.md)
require matched workloads, settings and actual business results. Comparing a
successful transfer with another build's fast rejection is not a fair timing
comparison. Focused correctness does not certify full regression, performance
parity, paper results or release readiness.
