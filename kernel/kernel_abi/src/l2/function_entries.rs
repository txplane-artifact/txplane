//! EIB1: immutable FUNCTION export -> KMS3 module-row index, prepared by Host.
//! Shares KMS3's identity, pinned page and READY publication. Contains no code
//! pointer or authorization result and has no per-transaction constructor.
use txplane_abi::suite::stable_v1::{
    execution_profile::{ExecutionProfileV5, KCallTableEntryV2, PROFILE_MAX_FUNCTION_KCALL_COUNT},
    kernel_module::KERNEL_MODULE_KIND_FUNCTION,
    layout::{KERNEL_BASE, shared::POOL_ABI_RESERVATION_BASE},
};

pub const MAGIC: u32 = u32::from_le_bytes(*b"EIB1");
pub const VERSION: u32 = 2;
pub const OFFSET: usize = 2912;
pub const HEADER_LEN: usize = 16;
pub const CAPACITY: usize = PROFILE_MAX_FUNCTION_KCALL_COUNT as usize;
pub const BYTE_LEN: usize = HEADER_LEN + CAPACITY * 8;
pub const MARKER_OFFSET: u32 = 0x400f8;
pub const MARKER: [u32; 2] = [MAGIC, VERSION];
pub const IMAGE_POOL_ADDRESS: u32 = POOL_ABI_RESERVATION_BASE + 0x12000;
const _: () = assert!(OFFSET + BYTE_LEN <= 4096);

pub fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
pub fn marker_supported(bytes: Option<&[u8]>) -> Option<bool> {
    let Some(bytes) = bytes else {
        return Some(false);
    };
    (bytes.len() == 8 && word(bytes, 0) == Some(MARKER[0]) && word(bytes, 4) == Some(MARKER[1])).then_some(true)
}

/// Called only after complete Profile, final images and module-table validation.
pub fn encode(blob: &[u8], profile: ExecutionProfileV5, table: &[u8], out: &mut [u8]) -> Option<()> {
    let modules = word(table, 8)?;
    if out.len() != BYTE_LEN
        || table.len() != 16 + 8 * 40
        || table.get(..8)? != b"KMD0\x03\0\0\0"
        || word(table, 12)? != 0
        || modules > 8
        || modules != profile.module_descriptor_table.count
        || (profile.kcall_table.count != 0 && profile.kcall_table.entry_size as usize != KCallTableEntryV2::BYTE_LEN)
    {
        return None;
    }
    let mut entries = [(0u32, 0u32); CAPACITY];
    let mut count = 0;
    for index in 0..profile.kcall_table.count {
        let at = profile
            .kcall_table
            .offset
            .checked_add(index.checked_mul(profile.kcall_table.entry_size)?)? as usize;
        let row = KCallTableEntryV2::from_le_bytes(blob.get(at..at.checked_add(KCallTableEntryV2::BYTE_LEN)?)?)?;
        let offset = row.handler_entry_offset;
        if offset == 0 {
            continue;
        }
        if offset & 3 != 0 {
            return None;
        }
        let address = KERNEL_BASE.checked_add(offset)?;
        let mut owner = None;
        for module in 0..modules {
            let start = 16 + module as usize * 40;
            if word(table, start + 4)? != KERNEL_MODULE_KIND_FUNCTION {
                continue;
            }
            if word(table, start + 8)? != 1 {
                return None;
            }
            let lo = IMAGE_POOL_ADDRESS.checked_add(word(table, start + 28)?)?;
            let hi = lo.checked_add(word(table, start + 32)?)?;
            if address >= lo && address < hi && owner.replace(module).is_some() {
                return None;
            }
        }
        let owner = owner?;
        let mut at = 0;
        while at < count && entries[at].0 < offset {
            at += 1;
        }
        if at < count && entries[at].0 == offset {
            if entries[at].1 != owner {
                return None;
            }
            continue;
        }
        if count == CAPACITY {
            return None;
        }
        for next in (at..count).rev() {
            entries[next + 1] = entries[next];
        }
        entries[at] = (offset, owner);
        count += 1;
    }
    out.fill(0);
    for (i, value) in [MAGIC, VERSION, BYTE_LEN as u32, count as u32].into_iter().enumerate() {
        put(out, i * 4, value);
    }
    for (i, (offset, owner)) in entries[..count].iter().enumerate() {
        put(out, HEADER_LEN + i * 8, *offset);
        put(out, HEADER_LEN + i * 8 + 4, *owner);
    }
    Some(())
}

/// Kernel lookup uses only Host-published immutable bytes. KMS3 admission has
/// already bound this page and its module rows to the selected full Profile.
pub fn lookup(bytes: &[u8], offset: u32, modules: u32) -> Option<u32> {
    if bytes.len() != BYTE_LEN
        || offset == 0
        || offset & 3 != 0
        || modules > 8
        || word(bytes, 0)? != MAGIC
        || word(bytes, 4)? != VERSION
        || word(bytes, 8)? != BYTE_LEN as u32
    {
        return None;
    }
    let mut first = 0;
    let mut end = word(bytes, 12)? as usize;
    if end > CAPACITY {
        return None;
    }
    while first < end {
        let middle = first + (end - first) / 2;
        let at = HEADER_LEN + middle * 8;
        match word(bytes, at)?.cmp(&offset) {
            core::cmp::Ordering::Less => first = middle + 1,
            core::cmp::Ordering::Greater => end = middle,
            core::cmp::Ordering::Equal => {
                let owner = word(bytes, at + 4)?;
                return (owner < modules).then_some(owner);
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

    fn fixture(offsets: &[u32]) -> (Vec<u8>, ExecutionProfileV5, Vec<u8>) {
        let mut p = ExecutionProfileV5::empty(256);
        p.module_descriptor_table.count = 2;
        p.kcall_table = txplane_abi::suite::stable_v1::execution_profile::ProfileTableRefV1::new(
            0,
            offsets.len() as u32,
            KCallTableEntryV2::BYTE_LEN as u32,
        );
        let blob = offsets
            .iter()
            .enumerate()
            .flat_map(|(i, o)| {
                KCallTableEntryV2 {
                    kcall_id: i as u32 + 1,
                    handler_entry_offset: *o,
                    ..Default::default()
                }
                .to_le_bytes()
            })
            .collect();
        let mut table = vec![0; 16 + 8 * 40];
        table[..8].copy_from_slice(b"KMD0\x03\0\0\0");
        put(&mut table, 8, 2);
        for i in 0..2 {
            let at = 16 + i * 40;
            put(&mut table, at + 4, KERNEL_MODULE_KIND_FUNCTION);
            put(&mut table, at + 8, 1);
            put(&mut table, at + 28, i as u32 * 4096);
            put(&mut table, at + 32, 4096);
        }
        (blob, p, table)
    }
    fn base() -> u32 {
        IMAGE_POOL_ADDRESS - KERNEL_BASE
    }
    #[test]
    fn exact_exports_aliases_multimodule_capacity_and_missing_entries() {
        let offsets: Vec<_> = (0..16)
            .rev()
            .map(|i| base() + if i % 2 == 0 { i * 4 } else { 4096 + i * 4 })
            .collect();
        let (blob, p, t) = fixture(&offsets);
        let mut out = vec![0; BYTE_LEN];
        encode(&blob, p, &t, &mut out).unwrap();
        // The merged KCALL directory also contains builtin/Core rows. Its
        // total row count must not be confused with the FUNCTION-only limit.
        let merged: Vec<_> = [vec![0; 24], offsets.clone()].concat();
        let (merged_blob, merged_profile, merged_table) = fixture(&merged);
        let mut merged_out = vec![0; BYTE_LEN];
        encode(&merged_blob, merged_profile, &merged_table, &mut merged_out).unwrap();
        assert_eq!(out, merged_out);
        for _ in 0..3 {
            for (i, o) in offsets.iter().enumerate() {
                assert_eq!(lookup(&out, *o, 2), Some(if i % 2 == 0 { 1 } else { 0 }));
            }
        }
        for o in [0, base() + 2, base() + 128, base() + 8192, u32::MAX] {
            assert_eq!(lookup(&out, o, 2), None);
        }
        let (blob, p, t) = fixture(&[base(), base(), 0]);
        encode(&blob, p, &t, &mut out).unwrap();
        assert_eq!(word(&out, 12), Some(1));
        assert_eq!(lookup(&out, base(), 0), None);
        let (blob, mut p, t) = fixture(&[]);
        p.kcall_table.entry_size = 0;
        encode(&blob, p, &t, &mut out).unwrap();
        assert_eq!(word(&out, 12), Some(0));
    }
    #[test]
    fn invalid_geometry_headers_and_unknown_markers_fail_closed() {
        let mut out = vec![0; BYTE_LEN];
        for offsets in [
            vec![base() + 2],
            vec![base() + 8192],
            vec![u32::MAX - 3],
            (0..17).map(|i| base() + i * 4).collect(),
        ] {
            let (blob, p, t) = fixture(&offsets);
            assert!(encode(&blob, p, &t, &mut out).is_none());
        }
        let (blob, p, mut t) = fixture(&[base()]);
        put(&mut t, 16 + 40 + 28, 0);
        assert!(encode(&blob, p, &t, &mut out).is_none());
        let (blob, p, t) = fixture(&[base()]);
        encode(&blob, p, &t, &mut out).unwrap();
        for (at, value) in [(0, 0), (4, 99), (8, 0), (12, 17), (HEADER_LEN + 4, 2)] {
            let mut bad = out.clone();
            put(&mut bad, at, value);
            assert!(lookup(&bad, base(), 2).is_none());
        }
        assert!(lookup(&out[..BYTE_LEN - 1], base(), 2).is_none());
        let marker: Vec<_> = MARKER.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(marker_supported(Some(&marker)), Some(true));
        assert_eq!(marker_supported(None), Some(false));
        for len in 0..8 {
            assert_eq!(marker_supported(Some(&marker[..len])), None);
        }
        let mut bad = marker;
        put(&mut bad, 4, 99);
        assert_eq!(marker_supported(Some(&bad)), None);
    }
}
