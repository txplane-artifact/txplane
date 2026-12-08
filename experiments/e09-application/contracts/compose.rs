include!("business.rs");
// Borrow a live wallet grant through a real cross-domain KCALL_CALL. No guest pointers cross domains.
fn protocol(import: u32, wallet: ObjectHandle, value: u32) {
    let mut args = [0u8; 28];
    args[..24]
        .copy_from_slice(&call::ObjectValueSlotV1::request(wallet.grant_id(), 3).to_le_bytes());
    args[24..].copy_from_slice(&value.to_le_bytes());
    let mut result = [0; 4];
    let size =
        call::invoke(import, &args, &mut result).unwrap_or_else(|_| fail(1079, b"protocol call"));
    if size != 4 {
        fail(1079, b"protocol result");
    }
}
