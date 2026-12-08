// One business implementation for separate, group and static deployments.
// Adapter code may change; these bytes and optimization settings must not.
use txplane_runtime::{call, fail};

type Context = [u32; 4]; // command, authoritative GrantID, object address, length
type Route = fn(u32, &Context) -> u32;
const FAILURE: u32 = 0xe303;
const CANARY: u32 = 0xa163_5c29;

#[inline(never)]
fn scan(context: &Context) -> u32 {
    if context[1] == u32::MAX || context[2] == 0 || context[3] != 4096 {
        fail(0xe301, b"invalid domain workload view");
    }
    let mut result = 0u32;
    // Two leaves, four complete scans each: eight business operations in all
    // deployment, size, depth and external-edge-ratio cells. Bytes 0..4 hold
    // the mutable sequence counter and are excluded from the immutable input.
    for _ in 0..4 {
        for offset in 4..4096 {
            result = result.wrapping_add(unsafe {
                core::ptr::read_volatile((context[2] + offset) as *const u8) as u32
            });
        }
    }
    result
}

fn node(role: u32, context: &Context, route: Route) -> u32 {
    let canary = [CANARY ^ role, context[0], context[1], context[2]];
    let depth = (context[0] >> 8) & 7;
    let result = if depth == 0 {
        scan(context)
    } else {
        let mut next = *context;
        next[0] -= 1 << 8;
        let target = if context[0] & (1 << 16) != 0 && role != 3 {
            3 // external member X
        } else if context[0] & (1 << 14) != 0 && matches!(role, 1 | 2 | 3) {
            0 // callback A2
        } else if role == 2 {
            1
        } else {
            2
        };
        route(target, &next)
    };
    for (index, expected) in [CANARY ^ role, context[0], context[1], context[2]].iter().enumerate() {
        if unsafe { core::ptr::read_volatile(&canary[index]) } != *expected {
            fail(0xe302, b"caller stack/register state changed");
        }
    }
    result
}

// Retain real A/B/C function boundaries in every variant. The static binary
// contains all three; separate/group binaries retain their own member body.
#[inline(never)]
fn a(context: &Context, route: Route) -> u32 { node(0, context, route) }
#[inline(never)]
fn b(context: &Context, route: Route) -> u32 { node(1, context, route) }
#[inline(never)]
fn c(context: &Context, route: Route) -> u32 { node(2, context, route) }
#[inline(never)]
fn x(context: &Context, route: Route) -> u32 { node(3, context, route) }

#[inline(never)]
fn root(context: &Context, route: Route) -> u32 {
    let depth = (context[0] >> 8) & 7;
    let ratio = (context[0] >> 12) & 3;
    if !(1..=4).contains(&depth) || ratio > 2 {
        fail(0xe301, b"invalid topology");
    }
    let mut result = 0u32;
    for branch in 0..2 {
        let mut next = *context;
        next[0] -= 1 << 8;
        let external = branch < ratio;
        if external { next[0] |= 1 << 16; }
        result = result.wrapping_add(route(if external { 3 } else { branch + 1 }, &next));
    }
    if result != 56 { fail(0xe301, b"business work mismatch"); }
    let address = context[2] as *mut u32;
    let previous = unsafe { core::ptr::read_volatile(address) };
    unsafe { core::ptr::write_volatile(address, previous.wrapping_add(result)); }
    call::emit_event(3, &[], &result.to_le_bytes())
        .unwrap_or_else(|_| fail(0xe301, b"business event failed"));
    if context[0] & 255 == 1 {
        fail(FAILURE, b"controlled failure after write and event");
    }
    result
}

#[inline(never)]
fn pointer_probe(encoded: u32) -> u32 {
    let pointer = (encoded & !3) as *mut u32;
    let before = unsafe { core::ptr::read_volatile(pointer) };
    if encoded & 1 != 0 {
        unsafe { core::ptr::write_volatile(pointer, before.wrapping_add(9)); }
    }
    before
}

fn cross(import: u32, context: &Context) -> u32 {
    let slot = call::ObjectValueSlotV1::request(context[1], call::GRANT_READ);
    let mut bytes = [0u8; call::ObjectValueSlotV1::BYTE_LEN as usize + 4];
    bytes[..call::ObjectValueSlotV1::BYTE_LEN as usize].copy_from_slice(&slot.to_le_bytes());
    bytes[call::ObjectValueSlotV1::BYTE_LEN as usize..].copy_from_slice(&context[0].to_le_bytes());
    invoke(import, &bytes)
}

fn invoke(import: u32, bytes: &[u8]) -> u32 {
    let mut output = [0u8; 16];
    match call::invoke(import, bytes, &mut output) {
        Ok(4) => u32::from_le_bytes(output[..4].try_into().unwrap()),
        Ok(6) if output[..2] == [1, 4] => u32::from_le_bytes(output[2..6].try_into().unwrap()),
        _ => fail(0xe304, b"domain call failed"),
    }
}
