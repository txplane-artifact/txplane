//! Compiled separately against the sealed common rlib. Exactly one cfg is
//! accepted; this file is never compiled into a production artifact.
use riscv32_vm::core::guest_memory::G2Transport;

unsafe extern "Rust" {
    fn txplane_g2_copy_impl(token: G2Transport<'_>) -> Result<(), String>;
    fn txplane_g2_handoff_impl(token: G2Transport<'_>) -> Result<(), String>;
    #[cfg(g2_cow)]
    fn txplane_g2_cow_impl(token: G2Transport<'_>) -> Result<(), String>;
}

#[cfg(not(any(g2_copy, g2_share, g2_handoff, g2_cow)))]
compile_error!("one static transport is required");
#[cfg(any(
    all(g2_copy, g2_share),
    all(g2_copy, g2_handoff),
    all(g2_copy, g2_cow),
    all(g2_share, g2_handoff),
    all(g2_share, g2_cow),
    all(g2_handoff, g2_cow)
))]
compile_error!("static transports are mutually exclusive");

// Only mechanisms that mutate physical backing need a validated page list.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.g2_selected_transport")]
pub fn txplane_g2_needs_page_list() -> bool {
    cfg!(any(g2_copy, g2_cow))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.g2_selected_transport")]
pub fn txplane_g2_apply(token: G2Transport<'_>) -> Result<(), String> {
    #[cfg(g2_copy)]
    {
        unsafe { txplane_g2_copy_impl(token) }
    }
    #[cfg(g2_cow)]
    {
        unsafe { txplane_g2_cow_impl(token) }
    }
    #[cfg(any(g2_share, g2_handoff))]
    unsafe { txplane_g2_handoff_impl(token) }
}

// Equal-size label storage, isolated from common rodata. Different logical
// length is returned by the label entry, outside the service timing boundary.
#[cfg(g2_copy)]
const NAME: [u8; 32] = *b"ipc-copy-buffer\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
#[cfg(g2_share)]
const NAME: [u8; 32] = *b"ipc-share-ro\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
#[cfg(g2_handoff)]
const NAME: [u8; 32] = *b"ipc-handoff-rw\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
#[cfg(g2_cow)]
const NAME: [u8; 32] = *b"ipc-cow-rw\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
#[used]
#[unsafe(link_section = ".rodata.g2_selected_label")]
static LABEL: [u8; 32] = NAME;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.g2_selected_label")]
pub fn txplane_g2_transport_name() -> &'static str {
    #[cfg(g2_copy)]
    let length = 15;
    #[cfg(g2_share)]
    let length = 12;
    #[cfg(g2_handoff)]
    let length = 14;
    #[cfg(g2_cow)]
    let length = 10;
    // All bytes above are compile-time ASCII and the length is compile-fixed.
    unsafe { std::str::from_utf8_unchecked(&LABEL[..length]) }
}
