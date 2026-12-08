use txplane_runtime::call;

#[cfg(feature = "root")]
mod exp_root {
    #[txplane_runtime::entry(module = exp_root)]
    pub fn write(_: u32) -> u32 { 0 }
}

#[cfg(not(feature = "root"))]
mod exp_worker {
    #[txplane_runtime::entry(module = exp_worker)]
    pub fn write(_: u32) -> u32 { 0 }
}

fn invalid_request() -> ! {
    call::panic(900, b"writer input")
}

#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _: u32, _: u32) -> ! {
    txplane_runtime::arena_init();
    if ptr == 0 || len < 32 {
        invalid_request();
    }
    // The root envelope may carry the module and entry names before the ABI arguments.
    let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let args = &bytes[bytes.len() - 28..];
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
    let operation = u32::from_le_bytes(args[24..].try_into().unwrap());
    if !view.is_well_formed_view() || view.word3 != 4 || operation > 2 {
        invalid_request();
    }
    #[cfg(feature = "root")]
    {
        let mut request = [0u8; 28];
        let mut result = [0u8; 4];
        request[..24].copy_from_slice(&call::ObjectValueSlotV1::request(view.word0, 3).to_le_bytes());
        request[24..].copy_from_slice(&operation.to_le_bytes());
        if call::invoke(0, &request, &mut result).unwrap_or_else(|_| invalid_request()) != 4 {
            invalid_request();
        }
        if operation == 1 {
            call::panic(101, b"root cancelled");
        }
        call::return_value(&result)
    }
    #[cfg(not(feature = "root"))]
    {
        // The object is a little-endian u32. The diagnostic VM records word stores.
        if view.word2 % 4 != 0 {
            invalid_request();
        }
        let address = view.word2 as *mut u32;
        let next = unsafe { core::ptr::read_volatile(address) }.wrapping_add(1);
        unsafe { core::ptr::write_volatile(address, next) };
        if operation == 2 {
            call::panic(102, b"worker cancelled");
        }
        call::return_value(&next.to_le_bytes())
    }
}
