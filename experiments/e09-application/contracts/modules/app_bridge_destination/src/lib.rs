//! E09-BRIDGE destination wrapped asset domain. Only signed messages cross domains.
//! Local two-domain asynchronous model; Ed25519 attestation, not a remote light client or network bridge.
#![no_std]
#![no_main]
mod app_bridge_destination {
    include!("../../../bridge.rs");
    use txplane_runtime::entry_adapter;
    #[txplane_runtime::entry(module=app_bridge_destination)]
    pub fn send(value: u32) -> u32 {
        super_send(value)
    }
    fn super_send(value: u32) -> u32 {
        bridge_send(value, false)
    }
    #[txplane_runtime::entry(module=app_bridge_destination)]
    pub fn receive(program: Vec<u32>) -> u32 {
        bridge_receive(program, false)
    }
    txplane_runtime::txplane_domain_entry!(module="app_bridge_destination",entries {
        0=>send {with:entry_adapter::with_object_inputs_u32,parameters:(u32)},
        1=>receive(Vec<u32>),
    });
}
