# Kernel address space, permissions and artifact identity

This page describes the current 4 GiB RV32 layout, not a performance or release certificate.
[Shared layout](../../common/txplane_abi/src/protocol/stable_v1/records/layout/mod.rs),
[descriptor](../../common/txplane_abi/src/protocol/stable_v1/mod.rs),
[linker](../linker/riscv32.ld) and actual VM mapping define producer/consumer authority.
Kernel private placement is in kernel_abi/src/kernel_module.rs and module_image_seal;
kernel_abi forwards shared wire rather than duplicating another public encoding.

## Global geometry

| Region or identity | Current meaning |
| --- | --- |
| USER arena | Starts at `0x00000000`; no promised nonzero-base/null-page protection |
| Slot span | Address Profile revision 2, `0x01000000` (16 MiB) |
| Published Slots | 31, PIDs 1–31 map to Slots 0–30; includes root; bit 31 is not a free Slot |
| Geometric maximum | 248 Slots, not the active PCB/Slot table bound |
| Object arena | [0xF8000000,0xFC000000), 64 MiB canonical backing |
| Kernel reserve | [0xFC000000,0x100000000), 64 MiB |

SlotBase(s)=user_arena_base+s*slot_span, SlotEnd=base+span. A domain begins with its page-aligned
link table and each member's code/rodata/data/BSS/heap/guard/stack. Use validated member_base_offset/
initial_sp_offset rather than scaling old offsets by Slot size. All page-aligned footprints plus
per-member 4 KiB guard must fit the complete 16 MiB domain, not merely each member independently.
Heap/stack metadata defaults remain 64 KiB. Addresses inside a Slot gain no access without current
MemoryView permission. Load/cache identities include actual Profile/version/span; mismatched geometry
rejects and requires matching rebuilt producer/consumer material, not an added compatibility layout.

## Objects and permissions

One canonical backing holds each transaction object. Kernel ObjectTable assigns deterministic ranges;
VM maps pages; current Grants project access. Write evidence/dirty/ownership/effects bind the same
object identity. RETURN/revoke/failure/reclaim invalidate old generation/view/handles even if bytes
remain resident. Cross-transaction restore uses canonical handoff and valid recipes, never a prior
software container's private pages or authority.

GlobalMap maps backing with Kernel R/W/X. USER also needs active MemoryView U/R/W/X. Text/helpers/
sealed modules are RX; stack/data/scratch RW/NX; Profile/seals are readonly/pinned after publication.
Control/input/evidence pages are not USER mappings. CONTEXT requires PC/SP in the current member's
code/stack with live generation. RETIRE revokes projection without deleting backing still owned by
another valid view. Host D/F windows carry these same permissions; reservation is not authorization/RSS.

## Kernel image and fixed interfaces

| Address/range | Permission and role |
| --- | --- |
| FC000000..FC001000 | RX boot/_start |
| FC002000..FC003000 | RX fixed SoftTrap and machine bridges |
| FC040000..FC040100 | RX helper/gate/import ABI markers |
| FC090000..FC100000 | RW/NX capacity/config state, materialize actual content |
| FC100000..FC110000 | RW/NX pinned CALL and facts windows |
| FC110000..FC600000 | RW/NX mutable private state |
| Page-aligned after data/BSS, ending by FC700000 | R/NX constants, actual content only |
| FC700000..FCE00000 | RX private implementation, 7 MiB virtual capacity, actual PT_LOAD pages only |
| FCE00000..FCE40000 | RW/NX 256 KiB stack, top `0xFCE40000` |

Helper offsets `0x40000` / `0x40040` / `0x40080` / `0x400C0` retain their slots; the last also includes FUNCTION gates
400E0/400E4 and optional import markers. Security long jumps preserve RA. FUNCTION gates stay four
bytes and use in-entry-page machine bridges; do not move the second gate. Boot, helper and ordinary
implementation RX PT_LOAD segments exclude holes. Core/SECURITY/Coin/observation code share the
private RX implementation range, without name-selected extra production layouts. Its 7 MiB capacity
is not eager zero/copy length. Actual Kernel digest/helper closure must be checked after rebuild;
protocol-matching USER BPA need not change solely for private implementation placement. W^X and
exact entry/stack/segment boundaries remain enforced.

## Shared reservation and publication

ABI reservation is [0xFD000000,0xFE300000), 0x01300000 bytes within Kernel reserve, invisible to USER.

| Address | Material and ownership |
| --- | --- |
| FD003000 | Kernel active-call storage for 31 Slots |
| FD004000 | Kernel-published contract directory, at most 64 rows |
| FD006000 | Host→Kernel domain directory, at most 64 actual rows |
| FD007000 / FD008000 | Service capability / hook directories |
| FD010000 | VM↔Kernel control and TrapRecord page |
| FD011000 | VM→Kernel private KMD0 v3 table, 40-byte rows, no independent module instruction quota |
| FD012000 onward | Module image pool, checked RW staging then RX/pin |
| FD027000 | KMS3 image seal binding Profile, placement rows and image digests |
| FD028000 | Optional security evidence, not consensus effect |
| FD040000, up to 32 KiB | Active Profile, actual readonly/pinned bytes |
| FD0A0000, up to 32 KiB | Independent Kernel metadata observation |
| FD100000, up to512KiB | Transaction execution input, current selected Ledger family |
| FD180000 onward | Entry ABI / domain-layout tables, actual rows, derived nonoverlapping reservations |

Shared compile-time checks reject overlapping reserves. Reserved size is not resident pages.
Profile/module/provider formats follow the selected descriptor rather than an outdated family label.
Publication clears READY, places images/table/Profile, validates structure/entry/rights/digests,
publishes RX/readonly/pin, seals exact Profile+KMD0+image hashes, and sets READY last. Kernel dispatch
rechecks matching generation. KMD0's duplicate private VM/kernel_abi declarations remain a shared-
ownership issue, not resolved by a passed joint test or translation.

## Releases, limits and checks

Only the selected Stable V1 ABI is supported (machine ID 7). Kernel release 1 and explicit
kernel-release-v2 have the same wire/call/address/error contract, different lookup implementation and
actual ELF/release marker. A release cannot be produced by copying and relabeling another ELF.

Known limits remain: USER base 0; deployment mapping still has fixed release-layout authority;
private placement has duplicated declarations; input/metadata separation must remain enforced.
A prior functional receipt does not close current layout/identity verification or freeze the candidate.

From repository root with pinned tools and prepared dependencies:

```bash
make -C kernel
make -C kernel check-layout
make -C kernel check-suite
make -C kernel stable-release1
make -C kernel stable-release2
bash kernel/scripts/regression-gk.sh
```

The full [joint entry](../../scripts/made_script/README.md#testing) separately executes real Chain,
VM, Kernel and SDK/Guest acceptance. Kernel-only checks are not that result. Unsupported ABI selection
must reject; do not add another layout/feature to preserve a retired combination.
See [Kernel design](../../docs/specification/kernel.md) and
[architecture](../../docs/integration/stable-abi-v1.md) for authority and lifecycle.
