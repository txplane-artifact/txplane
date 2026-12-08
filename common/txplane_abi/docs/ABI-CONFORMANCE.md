# ABI ownership and conformance

This page explains one ownership rule and points to the broader ABI checks. The root by-value
case below is a specific validation contract; passing it alone does not establish ABI conformance.
Use the [wire manifest](../releases/stable-v1/wire-manifest.txt) for encoded layouts and versions,
the [release checks](../releases/stable-v1/README.md) for locked inputs and tamper checks, and
the [verification guide](../../../scripts/made_script/README.md#testing) for execution coverage.

## Root by-value ownership

Stable V1 machine ID 7 remains a candidate, not a frozen release. Root by-value receipt is an
ownership transfer. After normal return with no later disposition, Kernel emits ownership material
for the root code object and the binding key declared by the selected entry. Root has no parent
Kernel Grant to consume, so this UPDATE may reference the ACTIVE root natural Grant.

The shared contextual validator accepts that case only when Host supplies trusted root-input facts:
verified sender ownership and a SENDER_PROVIDED by-value entry policy. The source must be a root-Frame,
parentless domain Grant, with domain, complete object range, rights, recipient contract and binding
key matching those facts. Ordinary borrows, DOMAIN_BOUND inputs and other ACTIVE Grants gain no
transfer authority from this exception. Cross-domain transfer still requires a CONSUMED source.

`RootOwnershipAuthority` is an internal Host query result, not another wire field, call number or
status code. Kernel, VM, Chain, SDK/tools and Guest use this crate as their shared machine-readable ABI.

## Overall protocol checks

Import cross-component definitions from `txplane_abi::suite::stable_v1`. Each protocol family has
its own format version; producers and consumers validate magic, length, version and field constraints.
The [wire manifest](../releases/stable-v1/wire-manifest.txt) records versions, sizes and limits.
The [candidate verification guide](../releases/stable-v1/README.md) gives source checks.
From the repository root, joint acceptance uses:

```sh
bash vm/scripts/e2e-txplane-stable-v1.sh
```

This full entry requires its prepared environment and sampling resources; a document or component
self-test is not its execution receipt.
