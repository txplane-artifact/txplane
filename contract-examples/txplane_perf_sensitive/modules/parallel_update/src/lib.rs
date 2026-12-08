#![no_std]
#![no_main]
pub mod parallel_update {
    use txplane_runtime::{call,fail};
    include!("../../state/src/object_update.rs");
    #[txplane_runtime::entry(module = parallel_update)]
    pub fn update(_delta:u32)->u32 { fail(0x9411,b"update requires imported RW object") }
    #[txplane_runtime::entry(module = parallel_update)]
    pub fn read(_mode:u32)->u32 { fail(0x9414,b"read requires imported object") }
    #[txplane_runtime::entry(module = parallel_update)]
    pub fn rw_no_write(_mode:u32)->u32 { fail(0x9414,b"scan requires imported object") }
    fn read_view(_mode:u32,_grant:u32,address:u32,length:u32)->! {
        if address==0 || !address.is_multiple_of(4) || !matches!(length,4096|16384|65536|262144){fail(0x9415,b"scan parameters")}
        let mut sum=0u32;
        for i in 0..length/4 {
            // SAFETY: the Kernel supplies the authorized read projection.
            sum=sum.wrapping_add(unsafe{((address as *const u32).add(i as usize)).read_volatile()});
        }
        call::return_entry(sum)
    }
    txplane_runtime::txplane_domain_entry!(module = "parallel_update", entries {
        0 => update(txplane_runtime::object_view!(u32 => update_view)),
        1 => read(txplane_runtime::object_view!(u32 => read_view)),
        2 => rw_no_write(txplane_runtime::object_view!(u32 => read_view)),
    });
}
