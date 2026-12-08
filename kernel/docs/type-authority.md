# Domain type authority

This page explains the current Domain qualification mechanism. The
[Kernel specification](../../docs/specification/kernel.md#authorization-and-object-plane-invariants)
gives its place in the authorization contract; the
[Chain specification](../../docs/specification/chain.md#deployment-bound-object-types)
defines deployment-scoped type identity. Neither a type identifier nor a physical
mapping is authority to an arbitrary object.

## Contract and implementation

One frozen CreateTypeSet per protection Domain supplies creation eligibility and
direct-write qualification. For an already admitted logical Grant `L`:

`M = L & (CreateTypeSet(receiver).contains(object.type) ? RW : R)`

The [builtin predicate](../src/policy/type_authority.rs) reuses the frozen type
dictionary and per-Domain masks. It does not marshal a POLICY packet, enter a
module or allocate a separate writer table. A logical read-only Grant needs no
type lookup. All members in the same Domain share qualification.

USER can hold `L=RW, M=R` and delegate `L=RW` to a Domain qualified for `M=RW`.
Ownership is separate from both. A qualified receiver cannot expand logical
rights, and a receiver's `M` is not bounded by the sender's `M`.

| Boundary | Qualification |
| --- | --- |
| Root argument / bound state | Compute M for the actual receiving Domain; root import does not depend on a not-yet-published Frame |
| CALL | Resolve receiver once for the argument batch and derive each new Grant's M; retain logical Suspend/Keep/Consume rules |
| CREATE | Reuse successful set admission and the admitted Profile rule without repeating their lookups |
| TRANSFER / new RETURN Grant | Compute recipient M before publication |
| Return of an original loan | Reuse its original M; narrower results intersect it with approved L |
| LOOKUP / VIEW / resume / load/store | Use saved M and incremental view convergence; no fresh type-policy evaluation |

Populate authority indexes with final M. Kernel-mediated writes first bind an
authorized handle, then consume it without a separate provider-identity test on
every write. This preserves concrete-object rights and ownership checks.

## Deployment identity and Kernel namespace

The [deployment binder](../../chain/txplane-chain/src/chain/type_registration.rs)
registers each member's `creatable_object_types` under its immutable code object
and binds canonical TypeIDs before runtime. Local type 7 in two separately
deployed code objects has different identities. An external type reference does
not qualify the importer to CREATE or directly write that type. Use
[SDK type bindings](../../sdk-and-tools/crates/txplane-runtime/README.md#deployment-bound-object-types)
for cross-member references; unqualified local numbers do not establish shared
write authority.

The runtime consumes the resulting frozen set and trusted layout templates.
This is not a second writer ACL, a per-access origin check or automatic object
layout synthesis from arbitrary Rust structures.

The shared namespace `0x434f_0000/16` is reserved for Kernel types. All admitted
Kernel semantic modules, builtin or independent, share that qualification. An
existing validated object uses the namespace predicate; CREATE additionally
requires its registered Profile type rule. Choosing the prefix cannot create
backing for an unknown type, and USER sets cannot claim the namespace.
Concrete-object L, ownership, Coin type/amount/capability checks, module admission,
service bindings, argument bounds and invocation lifetime remain enforced.
The default Coin is Kernel builtin; Host Coin is an explicit comparison route.

A retained CREATE material keeps the original creating Grant/Frame through calls,
returns and transfers, while its final recipient changes independently. Imported
UPDATE records its latest transfer source. Chain creation/transfer checks remain
authoritative; forwarding through a non-creating Domain does not rewrite who
was authorized to create the object. See
[Grant revocation and CREATE](grant-revocation.md#create-and-object-identity).

The Direct/PIC mapping adapter exists under unit-test compilation; no production
type-to-PIC mapping binding is provided. Ordinary logical POLICY extensions are
separate. The production predicate uses the admitted set.

## Verification and limits

Prepare the [pinned environment](../../scripts/README.md), then run
from the source root:

```bash
bash scripts/regression/regression-type-authority.sh
bash scripts/regression/regression-type-registration.sh
```

The authority fixture exercises `A₁ → B → A₂` across protection Domains. Both A
Frames execute the defining code; B can forward logical RW while its own mapping
remains read-only. Check forbidden raw stores before and after A₂ returns,
R-to-RW rejection, ownership CALL/RETURN, created-object forwarding, rollback and
continued use by A₁. In the second arm B declares its own local type 7: its CREATE
can succeed without permitting writes to A's separately registered type 7.
The registration regression checks real deployment identity, CREATE binding and
deployment rollback. Both scripts select software-only and Host-MMU-only builds.

Retain actual commands, source/tool/configuration identities, Kernel/BPA/Host
hashes, business outcomes and failures. An expected check is not a recorded PASS.
Use the [Grant regression](grant-revocation.md#reproduce-the-focused-regression)
for revocation/alias behavior, the [Kernel guide](../README.md) for Coin routes,
and [joint testing](../../scripts/made_script/README.md#testing) for wider acceptance.

Functional qualification and matching deployment metadata do not establish a
performance result. A changed registration or call topology requires its own
matched measurements; do not transfer historical timings or test counts to the
current artifacts. See [performance diagnostics](../../scripts/performance/README.md)
for engineering comparisons and [experiments](../../experiments/README.md) for
registered sampling and evidence requirements. Full paper and release acceptance
remain separate from these focused checks.
