//! Lookup into the image-owned EIB1 index; no transaction-owned entry table.
//! KMS3 admission and Host pinning establish the shared page's lifetime.
use kernel_abi::{
    gate::KERNEL_BASE,
    kernel_module::LoadedKernelModuleEntryL2,
    l2::{function_entries as layout, module_image_seal},
};

pub(super) fn lookup(offset: u32) -> Option<(u32, LoadedKernelModuleEntryL2)> {
    const _: () = assert!(
        layout::OFFSET == kernel_abi::l2::service_bindings::OFFSET + kernel_abi::l2::service_bindings::BYTE_LEN
    );
    const _: () = assert!(
        layout::IMAGE_POOL_ADDRESS == kernel_abi::kernel_module::LoadedKernelModuleTableL2::image_pool_address()
    );
    let bytes = gkostd::mm::guest::ReadOnlyMappedRegion::module_image_seal((layout::OFFSET + layout::BYTE_LEN) as u32)?
        .as_slice();
    let count = layout::word(bytes, 12)?;
    let slot = layout::lookup(&bytes[layout::OFFSET..], offset, count)?;
    // Read the immutable KMS3 snapshot, rather than the mutable placement table.
    let row = module_image_seal::HEADER_LEN + slot as usize * module_image_seal::ROW_LEN;
    let word = |at| layout::word(bytes, row + at);
    let module = LoadedKernelModuleEntryL2 {
        module_id: word(0)?,
        kind: word(4)?,
        flags: word(8)?,
        abi_version: word(12)?,
        digest: word(16)?,
        entry_off: word(20)?,
        stack_budget: word(24)?,
        image_off: word(28)?,
        image_len: word(32)?,
        trace_requirement: word(36)?,
    };
    Some((KERNEL_BASE.checked_add(offset)?, module))
}
