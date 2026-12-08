// Public counter core; admin fields are immutable until trusted sender access exists.
use txplane_runtime::call;
mod app_counter {
    #[txplane_runtime::entry(module = app_counter)]
    pub fn run(_: u32, _: u32, _: u32) { super::call::panic(910, b"entry envelope required") }
}
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(p: u32, n: u32, _: u32, _: u32) -> ! {
    txplane_runtime::arena_init();
    if p == 0 || n < 4 { call::panic(911, b"bad envelope") }
    let packet = unsafe { core::slice::from_raw_parts(p as *const u8, n as usize) };
    let mut args = &packet[4..];
    if args.starts_with(b"app_counter\0run\0") { args = &args[16..]; }
    if args.len() != 36 { call::panic(912, b"bad arguments") }
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
    if !view.is_well_formed_view() || view.word3 != 16 { call::panic(913, b"bad counter") }
    let mode = u32::from_le_bytes(args[24..28].try_into().unwrap());
    let delta = u64::from_le_bytes(args[28..36].try_into().unwrap());
    let mut bytes = [0u8;8];
    for i in 0..8 { bytes[i] = unsafe { core::ptr::read_volatile((view.word2 + 8 + i as u32) as *const u8) }; }
    let mut value = u64::from_le_bytes(bytes);
    if mode != 1 {
        value = value.checked_add(delta).unwrap_or_else(|| call::panic(914, b"counter overflow"));
        for (i,b) in value.to_le_bytes().iter().enumerate() { unsafe { core::ptr::write_volatile((view.word2 + 8 + i as u32) as *mut u8, *b) }; }
    }
    if mode == 2 { call::panic(915, b"counter rollback") }
    if mode == 3 { loop { core::hint::spin_loop(); } }
    if mode > 3 { call::panic(916, b"unknown operation") }
    if call::emit_event(mode + 1, b"counter-v1", &value.to_le_bytes()).is_err() { call::panic(917, b"event failed") }
    call::return_value(&[])
}
