use txplane_runtime::call;
const SLOT: usize = call::ObjectValueSlotV1::BYTE_LEN as usize;
fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}
#[track_caller]
fn check(ok: bool) {
    if !ok {
        call::panic(
            0xe700 + core::panic::Location::caller().line(),
            b"G2 oracle mismatch",
        );
    }
}
fn read(view: &call::ObjectValueSlotV1, offset: u32) -> u32 {
    unsafe { core::ptr::read_volatile((view.word2 + offset) as *const u32) }
}
#[no_mangle]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    check(ptr != 0 && len >= 8);
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let mut args = &packet[4..];
    if args.starts_with(NAME) {
        args = &args[NAME.len()..];
        let end = args
            .iter()
            .position(|b| *b == 0)
            .unwrap_or_else(|| call::panic(0xe722, b"entry name"));
        args = &args[end + 1..];
    }
    scale_entry(args, entry)
}
