/// Exported entry symbol for SDK `.so` contracts.
#[must_use]
pub fn prelink_entry_symbol(module: &str, function: &str) -> String {
    format!("entry_{module}_{function}")
}

/// Encode a versioned multi-entry call target followed by its typed payload.
#[must_use]
pub fn encode_prelink_call_arguments(module: &str, function: &str, payload: &[u8]) -> Vec<u8> {
    let mut arguments = Vec::with_capacity(module.len() + function.len() + payload.len() + 2);
    arguments.extend_from_slice(module.as_bytes());
    arguments.push(0);
    arguments.extend_from_slice(function.as_bytes());
    arguments.push(0);
    arguments.extend_from_slice(payload);
    arguments
}
