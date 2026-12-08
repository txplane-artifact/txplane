//! Small, stateless contract helpers.

/// Maximum checkpoint length handled by [`state_checkpoint`].
pub const STATE_CHECKPOINT_CAPACITY: usize = 256;

/// Propagate a contract failure through the CallGate panic request.
#[inline]
pub fn fail(code: u32, message: &[u8]) -> ! {
    crate::call::panic(code, message)
}

/// Emit an event and panic with `on_error` if the CallGate request fails.
///
/// The error policy is an explicit argument so the helper does not create a
/// contract-local namespace or hide configuration in macro-generated code.
#[inline]
pub fn emit_event(event_type: u32, topics: &[u8], label: &[u8], on_error: (u32, &[u8])) {
    if crate::call::emit_event(event_type, topics, label).is_err() {
        fail(on_error.0, on_error.1);
    }
}

/// Read and verify a state checkpoint at offset zero.
///
/// The helper keeps a bounded scratch buffer internally. Callers provide the
/// host handle, expected bytes, and the failure policy; the fixed bound keeps
/// the API simple while preventing an unbounded allocation.
#[inline]
pub fn state_checkpoint(host_object_handle: u32, expected: &[u8], on_error: (u32, &[u8])) {
    let mut value = [0u8; STATE_CHECKPOINT_CAPACITY];
    if expected.len() > value.len() {
        fail(on_error.0, on_error.1);
    }
    match crate::call::service_state_read(host_object_handle, 0, &mut value[..expected.len()]) {
        Ok(len) if len == expected.len() && &value[..len] == expected => {}
        _ => fail(on_error.0, on_error.1),
    }
}
