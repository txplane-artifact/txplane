# Governed module addition and business fixtures

This project supplies governance/business BPAs, SECURITY artifacts and a deterministic composition
handoff. Artifact validation does not execute its 18 scenarios. All execution fields remain NOT_RUN
until the Chain consumer provides current observations. Expected ALLOW/DENY is an oracle, not evidence.

## Build and inspect

From the repository root, with prepared pinned tools and offline dependencies:

```bash
python3 -B scripts/regression/regression-governed-business.py

python3 -B scripts/regression/regression-governed-business.py --skip-build --offline

make -C contract-examples/txplane_governed_business verify-composition
```

The composition manifest binds actual BPA/TXAR identities, module IDs, hook masks, error tables,
configuration, selectors and activation/replay expectations. Negative checks modify temporary copies
only and require precise nonzero errors; original artifacts remain intact. Reports are deterministic.
Output cannot overwrite manifests or referenced Governance/business BPA/SECURITY TXAR, use symlinks
or hardlinks, or turn a leftover old PASS into current evidence. See
[report safety](../../sdk-and-tools/tools/source/rust_bpa_pack/README.md#report-output-safety).

## Chain execution contract

Run three independent ledger histories named range, kcall and kcall_deny; do not bind both KCALL-only
variants to the same active KCALL. All 18 scenarios are still execution obligations:

1. Initialize the same actual Kernel/ledger baseline. Deploy Governance and publish the selected
   SECURITY. Construct readonly artifact/capability/proposal and writable configuration objects
   from real ledger identities.
2. At height 1 invoke extend_security_module through a normal transaction. The current GOV4 proposal
   appends one SECURITY, taking ModuleID/errors from TXAR and activate_at_height=10. Range permits
   entry selection with empty system/KCALL bindings. KCALL variants prohibit entry selection and
   bind EVENT(4), module_config_index=0, with canonical empty slices.
3. Confirm governance commit, increased configuration-object version and unchanged history prefix.
   Business publication may succeed before activation; entry selection/admission must still reject
   inactive selected modules. This is not governance commit failure.
4. At h9 check inactive entry selection rejection. KCALL-only business without entry binding can
   execute. Preserve an actually admitted frozen transaction/snapshot for later execution, not a
   fabricated transaction that admission rejected.
5. At h10 use real candidate validation and the activation barrier. New frozen transactions test
   ALLOW/DENY and actual configuration consumption. At h11, the preserved h9 input still uses its
   original frozen configuration; replay_of names that actual input, not a newly constructed transaction.
6. Check receipt stage, actual module decision/error provenance and committed effects. ALLOW has
   its return and one specified event. DENY/admission rejection commits no business event. Use actual
   TXAR error declarations and exact Chain admission categories, not arbitrary failure.

Cases include closed interval endpoints, out-of-range/u32::MAX, parameter 50 under wide/narrow configs,
missing/short/trailing config, KCALL-only allow/deny, preactivation rejection, frozen/new input differences,
two replay histories and invalid entry binding to a nonselectable module.
Entry configuration bytes travel through EntryMetadataBundle; KCALL bytes through TXAR config table
and governance index. File hashes/printed configuration cannot replace evidence that the guard consumed
the bytes. Record current source/strictness, candidate/active identities, inputs, receipts and replay
digests. Artifact-only reports provide identities and assertions, never execution sign-off.
