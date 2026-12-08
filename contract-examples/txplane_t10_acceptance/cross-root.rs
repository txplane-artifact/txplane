#![no_std]
#![no_main]
mod root_probe {
    use txplane_runtime::{call, object};
    #[txplane_runtime::entry(module = root_probe)]
    pub fn cross_write(value: u32) -> u32 {
        let view = object::lookup_by_bound_state_key(1);
        let slot = call::ObjectValueSlotV1::request(view.grant_id(), call::GRANT_READ | call::GRANT_WRITE);
        let mut arguments = [0u8; call::ObjectValueSlotV1::BYTE_LEN as usize + 4];
        let n = call::ObjectValueSlotV1::BYTE_LEN as usize;
        arguments[..n].copy_from_slice(&slot.to_le_bytes());
        arguments[n..].copy_from_slice(&value.to_le_bytes());
        let mut output = [0u8; 4];
        if call::invoke(0, &arguments, &mut output) != Ok(4) { call::panic(0xa031, b"cross call"); }
        let mut observed = [0u8; 4];
        view.read_at(0, &mut observed);
        if observed != output || observed != value.to_le_bytes() { call::panic(0xa032, b"cross view"); }
        value
    }
    txplane_runtime::txplane_domain_entry!(module = "root_probe", entries {
        0 => cross_write { transaction: u32, external: txplane_runtime::object_view!(u32), },
    });
}
