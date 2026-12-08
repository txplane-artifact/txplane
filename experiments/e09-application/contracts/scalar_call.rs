// All imports used here have the frozen ABI (u32) -> u32.
fn invoke_u32(import: u32, value: u32) -> u32 {
    let mut result = [0; 4];
    let size = call::invoke(import, &value.to_le_bytes(), &mut result)
        .unwrap_or_else(|_| fail(1100, b"application call"));
    if size != result.len() {
        fail(1100, b"application call result");
    }
    u32::from_le_bytes(result)
}
