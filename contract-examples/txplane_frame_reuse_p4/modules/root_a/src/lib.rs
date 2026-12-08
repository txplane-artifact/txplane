#![no_std]
#![no_main]
const ROLE: u32 = 0;
include!("../../../guest.rs");
mod root_a {
    #[txplane_runtime::entry(module = root_a)]
    pub fn run(argument: u32) -> u32 { super::run_frame(argument) }
    #[txplane_runtime::entry(module = root_a)]
    pub fn panic_after(argument: u32) -> u32 {
        let _ = super::run_frame(argument);
        txplane_runtime::call::panic(77,b"G5 P4 after complete scene")
    }
    #[txplane_runtime::entry(module = root_a)]
    pub fn fault_after(argument: u32) -> u32 {
        let value = super::run_frame(argument);
        // A real USER read of a protected KERNEL page. Derive the address from
        // a volatile value; no Rust invalid-pointer dereference or null jump.
        let target = 0xfc00_0000 | (unsafe { core::ptr::read_volatile(&value) } & 0x000f_f000);
        unsafe { core::arch::asm!("lw {value}, 0({target})", target=in(reg) target,value=out(reg) _,options(nostack)); }
        txplane_runtime::call::panic(0xe781,b"G5 fault returned")
    }
    #[txplane_runtime::entry(module = root_a)]
    pub fn oog_after(argument: u32) -> u32 {
        let _ = super::run_frame(argument);
        loop { core::hint::spin_loop(); }
    }
    #[txplane_runtime::entry(module = root_a)]
    pub fn deny_after(argument: u32) -> u32 {
        let result = super::run_frame(argument);
        txplane_runtime::call::emit_event(1,b"G5-P4",b"P4-final-policy")
            .unwrap_or_else(|_| txplane_runtime::call::panic(0xe782,b"P4 event"));
        result
    }
    txplane_runtime::txplane_domain_entry!(module = "root_a", entries {
        0 => run(u32), 1 => panic_after(u32), 2 => fault_after(u32), 3 => oog_after(u32), 4 => deny_after(u32),
    });
}
