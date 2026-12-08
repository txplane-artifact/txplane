// R05 A splits -> delegates the child to B -> reads it again -> merges.
// The parent retains Account ownership. CALL uses ordinary bounded Grants.
use txplane_runtime::{call, coin::Coin, object::ID};
fn check(value: bool) {
    if !value {
        call::panic(0x52550002, b"R05 cross-domain Coin");
    }
}
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn read(view: call::ObjectValueSlotV1, amount: u64) -> Coin {
    check(view.is_well_formed_view() && view.word3 == 40);
    let mut bytes = [0; 40];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = unsafe { core::ptr::read_volatile((view.word2 as *const u8).add(i)) };
    }
    check(u64::from_le_bytes(bytes[32..].try_into().unwrap()) == amount);
    let coin = Coin::load(ID::from_bytes(bytes[..32].try_into().unwrap()));
    check(coin.value() == amount && coin.object_view().object_id() == view.word1);
    coin
}
#[no_mangle]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _: u32, _: u32) -> ! {
    txplane_runtime::arena_init();
    let size = 24 + if ROLE == 0 { 12 } else { 8 };
    check(ptr != 0 && len as usize >= size);
    let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let args = &bytes[bytes.len() - size..];
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
    let operation = word(args, 24);
    let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
    if ROLE == 0 {
        let n = word(args, 28);
        check(matches!(n, 1 | 8) && (30..=34).contains(&operation));
        let mut source = read(view, 1000);
        for index in 0..n {
            let child = source.split(250, &mut ctx);
            check(source.value() == 750 && child.value() == 250);
            let child_view = child.object_view();
            let original_id = child_view.object_id();
            let mut original_uid = [0; 32];
            child_view.read_at(0, &mut original_uid);
            let mut request = [0; 32];
            request[..24].copy_from_slice(
                &call::ObjectValueSlotV1::request(
                    child_view.grant_id(),
                    if operation == 32 && index + 1 == n {
                        1
                    } else {
                        3
                    },
                )
                .to_le_bytes(),
            );
            request[24..28].copy_from_slice(&operation.to_le_bytes());
            request[28..32]
                .copy_from_slice(&(index + 1 == n).then_some(1u32).unwrap_or(0).to_le_bytes());
            let mut result = [0; 24];
            check(
                call::invoke(0, &request, &mut result)
                    .unwrap_or_else(|e| call::panic(e.status as u32, b"R05 child call"))
                    == 24,
            );
            let returned = call::ObjectValueSlotV1::from_le_bytes(&result);
            check(returned.word1 == original_id);
            let child = read(returned, 250);
            source.join(child);
            check(source.value() == 1000);
            let mut amount = [0; 8];
            source.object_view().read_at(32, &mut amount);
            check(u64::from_le_bytes(amount) == 1000);
            if index + 1 == n && operation == 33 {
                let _ = Coin::load(ID::from_bytes(original_uid));
            }
        }
        if operation == 34 {
            call::panic(0x52550001, b"R05 abort after merge");
        }
        call::return_value(&n.to_le_bytes())
    } else {
        let mut child = read(view, 250);
        let part = child.split(1, &mut ctx);
        check(child.value() == 249 && part.value() == 1);
        let part_view = part.object_view();
        let mut part_bytes = [0; 40];
        part_view.read_at(0, &mut part_bytes);
        check(
            part_view.object_id() != view.word1
                && u64::from_le_bytes(part_bytes[32..].try_into().unwrap()) == 1,
        );
        if operation == 31 && word(args, 28) == 1 {
            call::panic(0x52550001, b"R05 abort with live child");
        }
        child.join(part);
        check(child.value() == 250);
        read(view, 250);
        let result = call::ObjectValueSlotV1::return_ref(view.word0).to_le_bytes();
        call::return_value(&result)
    }
}
