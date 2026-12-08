#![no_std]
#![no_main]
include!("../../../guest.rs");
mod root_a {
    txplane_runtime::declare_object_type!(created_type, 7);
    #[txplane_runtime::entry(module = root_a)]
    pub fn run(_argument: u32) -> u32 { txplane_runtime::call::panic(0xe778,b"missing root view") }
    fn run_view(argument: u32, grant: u32, _address: u32, _length: u32) -> ! {
        super::root_effect(argument, grant, created_type())
    }
    txplane_runtime::txplane_domain_entry!(module = "root_a", entries {
        0 => run(txplane_runtime::object_view!(u32 => run_view)),
    });
}
