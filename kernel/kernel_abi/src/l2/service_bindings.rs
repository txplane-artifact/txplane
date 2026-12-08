//! Immutable service-import bindings appended to KMS3, with an independent ABI.
//! The Host derives these bytes from validated Profile/modules and selected Kernel.
//! Neither the carrier nor its target slots contain executable pointers.
use txplane_abi::suite::stable_v1::{
    context::object_services::{self as services, ServiceBindingV1},
    execution_profile::{ExecutionProfileV5, ProfileTableRefV1},
    kernel_module::{KERNEL_MODULE_KIND_FUNCTION, KernelModuleDescriptorV1},
};

pub const MAGIC: u32 = u32::from_le_bytes(*b"SIB1");
pub const VERSION: u32 = 2;
pub const REGISTRY_ABI: u32 = 2;
pub const OFFSET: usize = 656;
pub const HEADER_LEN: usize = 80;
pub const MODULES: usize = 8;
pub const IMPORTS_PER_MODULE: usize = 16;
pub const IMPORTS: usize = MODULES * IMPORTS_PER_MODULE;
pub const DIRECTORY_LEN: usize = MODULES * 16;
pub const ENTRIES_OFFSET: usize = HEADER_LEN + DIRECTORY_LEN;
pub const BYTE_LEN: usize = ENTRIES_OFFSET + IMPORTS * 16;
pub const READY_OFFSET: usize = 24;
pub const MARKER_OFFSET: u32 = 0x400e8;
pub const MARKER: [u32; 4] = [MAGIC, VERSION, OFFSET as u32, BYTE_LEN as u32];
const _: () = assert!(OFFSET + BYTE_LEN <= 4096);

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn row(blob: &[u8], table: ProfileTableRefV1, index: u32, width: usize) -> Option<&[u8]> {
    if index >= table.count || table.entry_size as usize != width {
        return None;
    }
    let at = table.offset.checked_add(index.checked_mul(table.entry_size)?)? as usize;
    blob.get(at..at.checked_add(width)?)
}
pub fn header(profile: ExecutionProfileV5) -> [u8; HEADER_LEN] {
    let mut out = [0; HEADER_LEN];
    for (index, value) in [
        MAGIC,
        VERSION,
        BYTE_LEN as u32,
        profile.module_descriptor_table.count,
        profile.service_import_table.count,
        REGISTRY_ABI,
        1,
        profile.total_size,
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut out, index * 4, value);
    }
    out[32..64].copy_from_slice(&profile.profile_seal_digest);
    put(&mut out, 64, profile.config_version_lo);
    put(&mut out, 68, profile.config_version_hi);
    out
}
/// Absence is legacy KMS3; present but partial/unknown is never a fallback.
pub fn marker_supported(bytes: Option<&[u8]>) -> Option<bool> {
    let Some(bytes) = bytes else {
        return Some(false);
    };
    if bytes.len() != 16 {
        return None;
    }
    MARKER
        .iter()
        .enumerate()
        .all(|(i, value)| word(bytes, i * 4) == Some(*value))
        .then_some(true)
}
/// Walk the canonical Profile once, producing/comparing one bounded row at a time.
fn visit(profile: ExecutionProfileV5, blob: &[u8], mut check: impl FnMut(usize, [u32; 4]) -> bool) -> Option<usize> {
    let modules = profile.module_descriptor_table.count as usize;
    let total = profile.service_import_table.count as usize;
    if modules > MODULES || total > IMPORTS {
        return None;
    }
    let mut cursor = 0usize;
    for index in 0..MODULES {
        let directory = HEADER_LEN + index * 16;
        if index >= modules {
            if !check(directory, [0; 4]) {
                return None;
            }
            continue;
        }
        let descriptor = KernelModuleDescriptorV1::from_le_bytes(row(
            blob,
            profile.module_descriptor_table,
            index as u32,
            KernelModuleDescriptorV1::BYTE_LEN,
        )?)?;
        let first = cursor;
        let mut previous = 0;
        while cursor < total {
            let binding = ServiceBindingV1::from_le_bytes(row(
                blob,
                profile.service_import_table,
                cursor as u32,
                ServiceBindingV1::BYTE_LEN,
            )?)?;
            if binding.module_descriptor_ref != index as u32 + 1 {
                break;
            }
            let import = binding.import;
            if descriptor.module_kind != KERNEL_MODULE_KIND_FUNCTION
                || !import.valid()
                || import.import_id <= previous
                || cursor - first >= IMPORTS_PER_MODULE
            {
                return None;
            }
            previous = import.import_id;
            let slot = import.service_id.checked_sub(services::SENDER)?;
            if slot >= services::SERVICES.len() as u32 {
                return None;
            }
            if !check(
                ENTRIES_OFFSET + cursor * 16,
                [import.import_id, import.abi, import.provider, slot],
            ) {
                return None;
            }
            cursor += 1;
        }
        if !check(
            directory,
            [
                descriptor.module_id,
                index as u32 + 1,
                first as u32,
                (cursor - first) as u32,
            ],
        ) {
            return None;
        }
    }
    if cursor != total {
        return None;
    }
    Some(cursor)
}
pub fn encode(blob: &[u8], profile: ExecutionProfileV5, out: &mut [u8]) -> Option<()> {
    if out.len() != BYTE_LEN {
        return None;
    }
    out.fill(0);
    out[..HEADER_LEN].copy_from_slice(&header(profile));
    visit(profile, blob, |at, words| {
        for (i, value) in words.into_iter().enumerate() {
            put(out, at + i * 4, value);
        }
        true
    })
    .map(|_| ()) // out.fill(0) already initialized every unused import row.
}
/// Scan the complete unused import span in bounded groups, without one
/// callback and row-range calculation per unused binding. No scratch carrier.
#[inline(always)]
fn zero_import_tail(bytes: &[u8], mut index: usize) -> bool {
    while index + 3 < IMPORTS {
        let at = ENTRIES_OFFSET + index * 16;
        let group = &bytes[at..at + 64];
        let read = |offset| u32::from_le_bytes(group[offset..offset + 4].try_into().unwrap());
        let bits = read(0)
            | read(4)
            | read(8)
            | read(12)
            | read(16)
            | read(20)
            | read(24)
            | read(28)
            | read(32)
            | read(36)
            | read(40)
            | read(44)
            | read(48)
            | read(52)
            | read(56)
            | read(60);
        if bits != 0 {
            return false;
        }
        index += 4;
    }
    while index < IMPORTS {
        let at = ENTRIES_OFFSET + index * 16;
        let group = &bytes[at..at + 16];
        let read = |offset| u32::from_le_bytes(group[offset..offset + 4].try_into().unwrap());
        if (read(0) | read(4) | read(8) | read(12)) != 0 {
            return false;
        }
        index += 1;
    }
    true
}
/// Used at transaction admission, while the full Profile validation is retained.
/// No metadata-sized scratch buffer is placed on the 4 KiB Kernel stack.
#[inline(never)]
pub fn matches(blob: &[u8], profile: ExecutionProfileV5, bytes: &[u8]) -> bool {
    bytes.len() == BYTE_LEN
        && bytes[..HEADER_LEN] == header(profile)
        && visit(profile, blob, |at, words| {
            // Bound the whole row once. Compare every word, including the zero
            // rows emitted by visit, without four Option/iterator branches.
            let Some(row) = bytes.get(at..at + 16) else {
                return false;
            };
            let a = u32::from_le_bytes(row[0..4].try_into().unwrap()) ^ words[0];
            let b = u32::from_le_bytes(row[4..8].try_into().unwrap()) ^ words[1];
            let c = u32::from_le_bytes(row[8..12].try_into().unwrap()) ^ words[2];
            let d = u32::from_le_bytes(row[12..16].try_into().unwrap()) ^ words[3];
            (a | b | c | d) == 0
        })
        .is_some_and(|cursor| zero_import_tail(bytes, cursor))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleSlice {
    pub first: u32,
    pub count: u32,
}
// These readers belong to the RV32 Kernel; the Host only produces bindings.
// Keep the readers in host tests so both sides still share one tested format.
pub fn module_slice(bytes: &[u8], module: u32) -> Option<ModuleSlice> {
    let count = word(bytes, 12)? as usize;
    if count > MODULES || bytes.len() != BYTE_LEN {
        return None;
    }
    for index in 0..count {
        let at = HEADER_LEN + index * 16;
        if word(bytes, at)? == module {
            let first = word(bytes, at + 8)?;
            let count = word(bytes, at + 12)?;
            if count as usize > IMPORTS_PER_MODULE || first.checked_add(count)? as usize > IMPORTS {
                return None;
            }
            return Some(ModuleSlice { first, count });
        }
    }
    None
}
pub fn lookup(bytes: &[u8], slice: ModuleSlice, import: u32, abi: u32) -> Option<u32> {
    if bytes.len() != BYTE_LEN
        || slice.count as usize > IMPORTS_PER_MODULE
        || slice.first.checked_add(slice.count)? as usize > IMPORTS
    {
        return None;
    }
    let (mut lo, mut hi) = (slice.first, slice.first + slice.count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let at = ENTRIES_OFFSET + mid as usize * 16;
        match word(bytes, at)?.cmp(&import) {
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
            core::cmp::Ordering::Equal => {
                return (word(bytes, at + 4)? == abi && word(bytes, at + 8)? == services::CORE)
                    .then(|| word(bytes, at + 12))
                    .flatten()
                    .filter(|slot| *slot < services::SERVICES.len() as u32);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::{vec, vec::Vec};
    fn fixture(modules: usize, per: usize) -> (Vec<u8>, ExecutionProfileV5) {
        let descriptors = ExecutionProfileV5::BYTE_LEN;
        let imports = descriptors + modules * KernelModuleDescriptorV1::BYTE_LEN;
        let mut blob = vec![0; imports + modules * per * ServiceBindingV1::BYTE_LEN];
        let mut p = ExecutionProfileV5::empty(blob.len() as u32);
        p.profile_seal_digest = [0x71; 32];
        p.config_version_lo = 7;
        p.module_descriptor_table = ProfileTableRefV1 {
            offset: descriptors as u32,
            count: modules as u32,
            entry_size: KernelModuleDescriptorV1::BYTE_LEN as u32,
        };
        p.service_import_table = ProfileTableRefV1 {
            offset: imports as u32,
            count: (modules * per) as u32,
            entry_size: ServiceBindingV1::BYTE_LEN as u32,
        };
        for m in 0..modules {
            let descriptor = KernelModuleDescriptorV1 {
                module_id: 100 + m as u32,
                module_kind: KERNEL_MODULE_KIND_FUNCTION,
                code_digest_ref: 1,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 256,
                trace_requirement: 1,
            };
            let at = descriptors + m * KernelModuleDescriptorV1::BYTE_LEN;
            blob[at..at + KernelModuleDescriptorV1::BYTE_LEN].copy_from_slice(&descriptor.to_le_bytes());
            for i in 0..per {
                let import = services::ServiceImportV1 {
                    import_id: if i + 1 == per { u32::MAX } else { 1 + i as u32 * 1000 },
                    service_id: services::SENDER + ((i + m) % 9) as u32,
                    abi: if m % 2 == 0 { services::ABI } else { services::BYTE_ABI },
                    provider: services::CORE,
                };
                let binding = ServiceBindingV1 {
                    module_descriptor_ref: m as u32 + 1,
                    import,
                };
                let at = imports + (m * per + i) * ServiceBindingV1::BYTE_LEN;
                blob[at..at + ServiceBindingV1::BYTE_LEN].copy_from_slice(&binding.to_le_bytes());
            }
        }
        (blob, p)
    }
    #[test]
    fn maximum_sparse_imports_and_alternating_modules_are_independent() {
        let (blob, p) = fixture(8, 16);
        let mut bytes = vec![0; BYTE_LEN];
        encode(&blob, p, &mut bytes).unwrap();
        assert!(matches(&blob, p, &bytes));
        for _ in 0..3 {
            for m in [0, 1, 7, 0, 7, 1] {
                let slice = module_slice(&bytes, 100 + m).unwrap();
                assert_eq!(slice.count, 16);
                let abi = if m % 2 == 0 { services::ABI } else { services::BYTE_ABI };
                assert_eq!(lookup(&bytes, slice, 1, abi), Some(m % 9));
                assert_eq!(lookup(&bytes, slice, u32::MAX, abi), Some((15 + m) % 9));
                assert_eq!(lookup(&bytes, slice, 2, abi), None);
                assert_eq!(lookup(&bytes, slice, 1, 99), None);
            }
        }
        assert_eq!(module_slice(&bytes, 999), None);
    }
    #[test]
    fn every_carrier_byte_and_full_seal_identity_are_checked() {
        let (blob, p) = fixture(2, 3);
        let mut bytes = vec![0; BYTE_LEN];
        encode(&blob, p, &mut bytes).unwrap();
        for offset in 0..BYTE_LEN {
            bytes[offset] ^= 1;
            assert!(!matches(&blob, p, &bytes), "offset {offset}");
            bytes[offset] ^= 1;
        }
        let mut rebound = p;
        rebound.config_version_lo += 1;
        rebound.profile_seal_digest = [0x72; 32];
        assert!(!matches(&blob, rebound, &bytes));
        let prior = bytes.clone();
        bytes[..HEADER_LEN].copy_from_slice(&header(rebound));
        assert!(matches(&blob, rebound, &bytes));
        assert!(matches(&blob, p, &prior));
        assert_eq!(bytes[HEADER_LEN..], prior[HEADER_LEN..]);
    }
    #[test]
    fn matcher_rejects_truncation_and_checks_unaligned_carriers() {
        for (modules, per) in [(0, 0), (1, 9), (8, 16)] {
            let (blob, p) = fixture(modules, per);
            let mut carrier = vec![0; BYTE_LEN + 2];
            encode(&blob, p, &mut carrier[1..BYTE_LEN + 1]).unwrap();
            let bytes = &mut carrier[1..BYTE_LEN + 1];
            assert!(matches(&blob, p, bytes));
            for len in 0..BYTE_LEN {
                assert!(!matches(&blob, p, &bytes[..len]));
            }
            for offset in 0..BYTE_LEN {
                bytes[offset] ^= 0x80;
                assert!(!matches(&blob, p, bytes), "{modules}/{per}: {offset}");
                bytes[offset] ^= 0x80;
            }
            assert!(!matches(&blob[..blob.len() - 1], p, bytes) || modules == 0);
        }
    }
    #[test]
    fn zero_imports_and_invalid_dependency_shapes() {
        for modules in [0, 1, 8] {
            let (blob, p) = fixture(modules, 0);
            let mut bytes = vec![0; BYTE_LEN];
            encode(&blob, p, &mut bytes).unwrap();
            assert!(matches(&blob, p, &bytes));
        }
        let (mut blob, p) = fixture(1, 2);
        let mut bytes = vec![0; BYTE_LEN];
        let at = p.service_import_table.offset as usize;
        let clean = blob.clone();
        for field in [0, 4, 8, 12, 16] {
            blob = clean.clone();
            put(&mut blob, at + field, 0);
            assert!(encode(&blob, p, &mut bytes).is_none());
        }
        blob = clean.clone();
        put(&mut blob, at + ServiceBindingV1::BYTE_LEN + 4, 1);
        assert!(encode(&blob, p, &mut bytes).is_none());
        let (blob, p) = fixture(1, 17);
        assert!(encode(&blob, p, &mut bytes).is_none());
        let (blob, p) = fixture(9, 0);
        assert!(encode(&blob, p, &mut bytes).is_none());
    }
    #[test]
    fn kernel_capability_absence_is_explicit_and_corruption_never_falls_back() {
        assert_eq!(marker_supported(None), Some(false));
        let mut bytes = [0; 16];
        for (i, w) in MARKER.iter().enumerate() {
            put(&mut bytes, i * 4, *w);
        }
        assert_eq!(marker_supported(Some(&bytes)), Some(true));
        for n in 0..16 {
            assert_eq!(marker_supported(Some(&bytes[..n])), None);
        }
        for i in 0..16 {
            bytes[i] ^= 1;
            assert_eq!(marker_supported(Some(&bytes)), None);
            bytes[i] ^= 1;
        }
    }
}
