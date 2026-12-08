fn message_event(message: &[u64; 8]) {
    let mut bytes = [0u8; 64];
    for (i, v) in message.iter().enumerate() {
        bytes[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
    }
    call::emit_event(1, &[], &bytes).unwrap_or_else(|_| fail(951, b"bridge message event"));
}
