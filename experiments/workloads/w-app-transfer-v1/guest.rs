// Object payment v1. No event, issuance, amount update, or host-side transfer.
use txplane_runtime::call;
mod app_transfer {
    #[txplane_runtime::entry(module = app_transfer)]
    pub fn run(_: u32, _: u32) { call::panic(900, b"entry envelope required") }
    use super::call;
}
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(p: u32, n: u32, _: u32, _: u32) -> ! {
    txplane_runtime::arena_init();
    if p == 0 || n < 4 { call::panic(901, b"bad envelope") }
    let packet = unsafe { core::slice::from_raw_parts(p as *const u8, n as usize) };
    let mut args = &packet[4..];
    if args.starts_with(b"app_transfer\0run\0") { args = &args[17..]; }
    if args.len() != 32 { call::panic(902, b"bad arguments") }
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
    if !view.is_well_formed_view() || view.word3 != 16 { call::panic(903, b"bad asset") }
    let recipient = u32::from_le_bytes(args[24..28].try_into().unwrap());
    let mode = u32::from_le_bytes(args[28..32].try_into().unwrap());
    let mut address = [0;32];
    address[..4].copy_from_slice(&recipient.to_le_bytes());
    if call::object_transfer(view.word0, call::RECIPIENT_ADDRESS, &address).is_err() { call::panic(904, b"transfer denied") }
    if mode == 1 { call::panic(905, b"payment rollback") }
    if mode == 2 { loop { core::hint::spin_loop(); } }
    call::return_value(&[])
}
