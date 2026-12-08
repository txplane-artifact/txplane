//! Shared strict KernelRelease/module metadata admission.
use txplane_kernel_module::security_exports::{ValidatedBuiltinExports, parse_builtin_exports};

pub(crate) fn load_builtin_exports(kernel_txar: &[u8]) -> Result<ValidatedBuiltinExports, String> {
    use txplane_abi::suite::stable_v1::{artifact, resource_budget};
    artifact::validate_kernel_release_artifact(kernel_txar)
        .map_err(|e| format!("invalid KernelRelease: {e:?}"))?;
    let header = artifact::ArtifactObjectHeaderV1::from_le_bytes(kernel_txar)
        .ok_or("invalid KernelRelease header")?;
    let end = header
        .payload_offset
        .checked_add(header.payload_length)
        .ok_or("KernelRelease payload overflow")?;
    let elf = kernel_txar
        .get(header.payload_offset as usize..end as usize)
        .ok_or("KernelRelease payload outside artifact")?;
    parse_builtin_exports(elf, resource_budget::MODULE_CONFIG_BYTES)
}
