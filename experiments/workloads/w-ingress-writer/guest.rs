use txplane_runtime::call;

#[cfg(feature = "root")]
mod exp_root {
    #[txplane_runtime::entry(module = exp_root)]
    pub fn bound(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module = exp_root)]
    pub fn owned(_: u32) -> u32 {
        0
    }
}

#[cfg(not(feature = "root"))]
mod exp_worker {
    #[txplane_runtime::entry(module = exp_worker)]
    pub fn write(_: u32) -> u32 {
        0
    }
}

fn invalid() -> ! {
    call::panic(900, b"invalid ingress request")
}

#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr: u32, length: u32, _: u32, _: u32) -> ! {
    txplane_runtime::arena_init();
    if ptr == 0 || length < 32 {
        invalid();
    }
    let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, length as usize) };
    let args = &bytes[bytes.len() - 28..];
    let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
    let operation = u32::from_le_bytes(args[24..].try_into().unwrap());
    if !view.is_well_formed_view() || view.word3 != 4 || operation > 1 {
        invalid();
    }
    #[cfg(feature = "root")]
    {
        let mut request = [0u8; 28];
        request[..24]
            .copy_from_slice(&call::ObjectValueSlotV1::request(view.word0, 3).to_le_bytes());
        request[24..].copy_from_slice(&operation.to_le_bytes());
        let mut result = [0u8; 4];
        if call::invoke(0, &request, &mut result).unwrap_or_else(|_| invalid()) != 4 {
            invalid();
        }
        if operation == 1 {
            call::panic(101, b"settlement cancelled");
        }
        let mut destination = [0u8; 32];
        destination[0] = 77;
        call::object_transfer(view.word0, call::RECIPIENT_ADDRESS, &destination)
            .unwrap_or_else(|_| invalid());
        call::return_value(&result)
    }
    #[cfg(not(feature = "root"))]
    {
        if view.word2 % 4 != 0 {
            invalid();
        }
        let object = view.word2 as *mut u32;
        let next = unsafe { core::ptr::read_volatile(object) }.wrapping_add(1);
        unsafe { core::ptr::write_volatile(object, next) };
        call::return_value(&next.to_le_bytes())
    }
}
