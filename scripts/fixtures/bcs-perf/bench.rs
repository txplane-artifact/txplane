use alloc::alloc::{alloc, dealloc};
use core::{alloc::Layout, hint::black_box};
use txplane_runtime::{abilities, bcs::{BcsSerializable, BcsDeserializable}, string, vector};

#[abilities(drop)]
pub struct Bench {
    sequence: u64,
    data: vector::Vec<u8>,
    enabled: bool,
}

// The production allocator is a monotonic Bump. Two 4-byte allocations
// delimit its actual consumed span, including alignment and old realloc
// blocks. Exclude the first marker itself; the second is outside the span.
// No reset or allocator instrumentation is added to the measured code.
#[inline(never)]
fn encode<T: BcsSerializable>(value: &T, count: u32, observe: bool) -> (u32, u32, u32) {
    let layout = Layout::from_size_align(4, 4).unwrap();
    let start = if observe { unsafe { alloc(layout) } } else { core::ptr::null_mut() };
    let mut checksum = 0u32;
    let mut length = 0u32;
    for _ in 0..count {
        let bytes = black_box(value).to_bcs_bytes();
        length = bytes.len() as u32;
        for byte in bytes.iter() {
            checksum = checksum.wrapping_mul(31).wrapping_add(*byte as u32);
        }
        black_box(&bytes);
    }
    let consumed = if observe {
        let end = unsafe { alloc(layout) };
        let span = end as usize - start as usize - 4;
        unsafe { dealloc(start, layout); dealloc(end, layout); }
        span as u32
    } else { 0 };
    (consumed, length, checksum)
}

// Input wire bytes are prepared before the marker. Only decoded allocations
// consume the measured span; checksumming allocates nothing.
#[inline(never)]
fn decode<T: BcsDeserializable, F: Fn(&T) -> &[u8]>(bytes: &[u8], count: u32, observe: bool, view: F) -> (u32, u32, u32) {
    let layout = Layout::from_size_align(4, 4).unwrap();
    let start = if observe { unsafe { alloc(layout) } } else { core::ptr::null_mut() };
    let mut checksum = 0u32;
    for _ in 0..count {
        let value = T::from_bcs_bytes(black_box(bytes)).unwrap();
        for byte in view(&value) {
            checksum = checksum.wrapping_mul(31).wrapping_add(*byte as u32);
        }
        black_box(&value);
    }
    let consumed = if observe {
        let end = unsafe { alloc(layout) };
        let span = end as usize - start as usize - 4;
        unsafe { dealloc(start, layout); dealloc(end, layout); }
        span as u32
    } else { 0 };
    (consumed, bytes.len() as u32, checksum)
}

#[txplane_runtime::entry(module = bench)]
pub fn measure(case: u32, count: u32, observe: u32) -> (u32, u32, u32) {
    if count == 0 || count > 32 || case > 7 || observe > 1 {
        txplane_runtime::fail(0x9450, b"BCS diagnostic bounds");
    }
    match case {
        0 => encode(&((1u64, 2u64, 3u64, 4u64), (5u64, 6u64, 7u64, 8u64)), count, observe == 1),
        1 => {
            let value: vector::Vec<u64> = (0..128).map(|i| i * 17).collect();
            encode(&value, count, observe == 1)
        }
        2 => {
            let value: vector::Vec<string::String> = (0..16).map(|i| string::utf8(alloc::vec![b'a' + i; 32])).collect();
            encode(&value, count, observe == 1)
        }
        3 => {
            let value: vector::Vec<vector::Vec<u64>> = (0..8).map(|i| (0..16).map(|j| i * 16 + j).collect()).collect();
            encode(&value, count, observe == 1)
        }
        4 => {
            let records: vector::Vec<Bench> = (0..8).map(|i| Bench { sequence: i, data: alloc::vec![i as u8; 16], enabled: true }).collect();
            encode(&records, count, observe == 1)
        }
        5 => encode(&string::utf8(alloc::vec![b'x'; 1024]), count, observe == 1),
        _ => {
            let mut bytes = alloc::vec![b'x'; 1026];
            bytes[0] = 0x80;
            bytes[1] = 0x08;
            if case == 6 {
                decode::<string::String, _>(&bytes, count, observe == 1, |value| value.as_bytes())
            } else {
                decode::<vector::Vec<u8>, _>(&bytes, count, observe == 1, |value| value.as_slice())
            }
        },
    }
}

txplane_runtime::txplane_domain_entry!(module = "bench", entries { 0 => measure(u32, u32, u32), });
