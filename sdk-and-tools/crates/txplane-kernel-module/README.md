# SECURITY and FUNCTION packaging and target preflight

From repository root with a real selected Kernel and prepared guard ELF:

```bash
python3 -B scripts/txplane-build.py run cargo run --manifest-path sdk-and-tools/Cargo.toml \
  -p txplane-kernel-module --bin txplane-security-pack -- \
  pack --input guard.elf --output guard.txar --module-id 16 \
  --hook-mask 1 --target-profile stable-v1 --kernel kernel/kernel.elf
```

The supported named target is Stable ABI V1, machine Suite 7. Default SECURITY/FUNCTION stack
declaration is 1,024 bytes; --stack-budget is explicit. A declaration is not measured stack use.

## Format versus target checks

```bash
# TXAR format/metadata/ELF checks only.
python3 -B scripts/txplane-build.py run cargo run --manifest-path sdk-and-tools/Cargo.toml \
  -p txplane-kernel-module --bin txplane-security-pack -- verify guard.txar

# Check actual target stack/call closure and selected Kernel helpers.
python3 -B scripts/txplane-build.py run cargo run --manifest-path sdk-and-tools/Cargo.toml \
  -p txplane-kernel-module --bin txplane-security-pack -- \
  verify guard.txar --target-profile stable-v1 --kernel kernel/kernel.elf
```

pack/pack-function/verify/verify-function accept --target-profile stable-v1. It requires a 1–1,024-byte
stack declaration and shared analysis of every export, call and stack bound. SECURITY helpers
require the final Kernel ELF through --kernel FILE; no self-reported peak or external certificate
substitutes. The Kernel limit is 16 MiB, using actual VM layout/closure analysis, without mock ledger.
Helper-free modules may omit it. This is a named-target release restriction, distinct from generic
TXAR structural validity. Target preflight failure creates/overwrites no output.

Static checks assume the declared entry ABI/Host contract. They do not establish chain-selected
identity, governance authority, activation or actual HCALL configuration. Chain independently checks
commit/bindings; SDK success issues no admission-bypass certificate.

## HCALL requirements

Both kinds accept repeated --hcall-id ID and optional --hcall-abi VERSION, the packed wire integer
such as 0x10004. Omission selects the shared Stable V1 HCALL-family version, not an inferred whole-
artifact override. Explicit ABI requires at least one ID. IDs are canonically sorted and stored with
error tables/config bytes. Shared validation rejects duplicates, invalid namespace or zero ABI.
Allocated IDs alone do not prove executor support; format/resource checks are not capability receipts.

## Transaction and configuration capacity

`capacity::check_demo_transaction_capacity(member_entry_counts)` checks the actual complete loaded
closure against shared member/combined-entry limits, without truncation. Both current limits are 64;
[16,1] has 17 entries and fits. [ENTRY_METADATA_MAX_ENTRIES] fits; adding 1 rejects. More than
CONTRACT_TABLE_MAX_ENTRIES members rejects. Group-only members may declare zero entries but a
root must exist. The API neither changes BPA format nor infers chain dependency closure.

```sh
python3 -B scripts/txplane-build.py run cargo run --manifest-path sdk-and-tools/Cargo.toml -p txplane-kernel-module \
  --example capacity-fixtures -- target/capacity-fixtures
```

This writes/checks structural boundary .bin files and reports. See [capacity code](src/capacity.rs)
and [SDK execution recipes](../../README.md#component-usage-recipes). Named-target tools also
report each candidate module configuration's runtime bytes, including prefix/alignment, against
PROFILE_MAX_MODULE_CONFIG_BYTES (currently 16 KiB). Candidate configs are not all simultaneously
active: fits=false does not itself prohibit artifact publication. Actual selected/deduplicated totals
and Profile metadata still require the production simulation/execution encoder.
