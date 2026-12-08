//! Auxiliary domain for the application's OOG/recovery counterfactual.
#![no_std]
#![no_main]
mod market_burn {
    use txplane_runtime::{call, fail};

    #[txplane_runtime::entry(module = market_burn)]
    pub fn burn(remaining: u32) -> u32 {
        if remaining > 2 { fail(78, b"market burn depth"); }
        if remaining != 0 {
            let mut output = [0u8; 4];
            match call::invoke(0, &(remaining-1).to_le_bytes(), &mut output) {
                Ok(4) => return u32::from_le_bytes(output),
                _ => fail(79, b"market burn callback"),
            }
        }
        market_oog_leaf(1)
    }

    #[no_mangle]
    #[inline(never)]
    pub extern "C" fn market_oog_leaf(mut value: u32) -> ! {
        loop {
            unsafe {
                let old = core::ptr::read_volatile(&value);
                core::ptr::write_volatile(&mut value, old.wrapping_mul(1664525).wrapping_add(1013904223));
            }
        }
    }
    txplane_runtime::txplane_domain_entry!(module = "market_burn", entries { 0 => burn(u32) });
}
