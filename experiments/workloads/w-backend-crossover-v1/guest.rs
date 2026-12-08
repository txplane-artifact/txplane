// M counts explicit volatile u32 loads + stores, not interpreter bookkeeping.
// Every partition continues the same sequence. No per-word checksum or oracle.
use txplane_runtime::call;
const SLOT: usize = call::ObjectValueSlotV1::BYTE_LEN as usize;
fn word(bytes: &[u8]) -> u32 { u32::from_le_bytes(bytes[..4].try_into().unwrap()) }
fn check(ok: bool) { if !ok { call::panic(0xe811, b"crossover envelope"); } }

#[no_mangle]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _member: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    check(ptr != 0 && len >= 4 && entry == 0);
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let mut args = &packet[4..];
    if args.starts_with(NAME) { args = &args[NAME.len()..]; }
    check(args.len() == SLOT + 16);
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..SLOT].try_into().unwrap());
    let iterations = word(&args[SLOT..]);
    let pages = word(&args[SLOT+4..]);
    let partition = word(&args[SLOT+8..]);
    let seed = word(&args[SLOT+12..]);
    check(view.is_well_formed_view() && pages.is_power_of_two() && pages <= 256
        && pages * 4096 <= view.word3 && iterations <= 5_000_000);
    if CALLER {
        let calls = partition;
        check(calls > 0 && calls <= 32 && iterations >= calls);
        let mut start = 0u32;
        let mut payload = [0u8; SLOT + 16];
        payload[..SLOT].copy_from_slice(&call::ObjectValueSlotV1::request(
            view.word0, call::GRANT_READ | call::GRANT_WRITE).to_le_bytes());
        payload[SLOT+4..SLOT+8].copy_from_slice(&pages.to_le_bytes());
        payload[SLOT+12..].copy_from_slice(&seed.to_le_bytes());
        for part in 0..calls {
            let count = iterations / calls + u32::from(part < iterations % calls);
            payload[SLOT..SLOT+4].copy_from_slice(&count.to_le_bytes());
            payload[SLOT+8..SLOT+12].copy_from_slice(&start.to_le_bytes());
            let mut returned = [0u8; 4];
            check(matches!(call::invoke(0, &payload, &mut returned), Ok(4)));
            // Use the worker's returned cursor to continue the next partition.
            start = word(&returned);
        }
        call::return_value(&start.to_le_bytes());
    }
    let shift = pages.trailing_zeros();
    let mask = pages - 1;
    let end = partition + iterations;
    for index in partition..end {
        let page = (index.wrapping_mul(17).wrapping_add(seed)) & mask;
        let within = (index >> shift) & 1023;
        let address = (view.word2 + page * 4096 + within * 4) as *mut u32;
        unsafe {
            let value = core::ptr::read_volatile(address);
            core::ptr::write_volatile(address, value.wrapping_add(1));
        }
    }
    call::return_value(&end.to_le_bytes());
}
