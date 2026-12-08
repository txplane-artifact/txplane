use txplane_runtime::call::{self, ObjectValueSlotV1 as Slot};

#[cfg(feature = "root")]
mod exp_root {
    #[txplane_runtime::entry(module = exp_root)]
    pub fn liquidate(_: u32) -> u32 {
        0
    }
    #[txplane_runtime::entry(module = exp_root)]
    pub fn on_liquidation_settled(_: u32) -> u32 {
        0
    }
}

#[cfg(not(feature = "root"))]
mod exp_worker {
    #[txplane_runtime::entry(module = exp_worker)]
    pub fn execute_sale(_: u32) -> u32 {
        0
    }
}

fn invalid() -> ! {
    call::panic(900, b"settlement input")
}

fn object(bytes: &[u8], size: u32, rights: u32) -> Slot {
    let slot = Slot::from_le_bytes(bytes.try_into().unwrap());
    if !slot.is_well_formed_view()
        || slot.word3 != size
        || slot.word4 != rights
        || slot.word2 % 4 != 0
    {
        invalid();
    }
    slot
}

fn forward(read_slot: usize, grant: u32, operation: u32) -> u32 {
    // The other argument is the callee's own bound object. Its request slot is NONE.
    let mut args = [0u8; 52];
    let offset = read_slot * 24;
    args[offset..offset + 24]
        .copy_from_slice(&Slot::request(grant, call::GRANT_READ).to_le_bytes());
    args[48..].copy_from_slice(&operation.to_le_bytes());
    let mut result = [0u8; 4];
    if call::invoke(0, &args, &mut result).unwrap_or_else(|_| invalid()) != 4 {
        invalid();
    }
    u32::from_le_bytes(result)
}

#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr: u32, length: u32, _: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    let size = if cfg!(feature = "root") && entry == 0 {
        28
    } else {
        52
    };
    if ptr == 0 || length < size {
        invalid();
    }
    // Root dispatch supplies a name prefix; the object's ABI slots and mode are at the tail.
    let args =
        unsafe { core::slice::from_raw_parts((ptr + length - size) as *const u8, size as usize) };
    let mode = u32::from_le_bytes(args[args.len() - 4..].try_into().unwrap());
    if mode > 1 {
        invalid();
    }
    let rw = call::GRANT_READ | call::GRANT_WRITE;
    #[cfg(feature = "root")]
    let result = {
        let position = object(&args[..24], 8, rw);
        let words = position.word2 as *mut u32;
        match entry {
            0 => {
                // The market defines the two-word position and updates its debt.
                let debt = unsafe { words.read_volatile() };
                let next = debt.checked_sub(1).unwrap_or_else(|| invalid());
                unsafe { words.write_volatile(next) };
                forward(0, position.word0, mode)
            }
            1 => {
                let sale = object(&args[24..48], 4, call::GRANT_READ);
                let amount = unsafe { (sale.word2 as *const u32).read_volatile() };
                unsafe { words.add(1).write_volatile(amount) };
                if mode == 1 {
                    call::panic(103, b"settlement cancelled");
                }
                amount
            }
            _ => invalid(),
        }
    };
    #[cfg(not(feature = "root"))]
    let result = {
        if entry != 0 {
            invalid();
        }
        let position = object(&args[..24], 8, call::GRANT_READ);
        let sale = object(&args[24..48], 4, rw);
        let debt = unsafe { (position.word2 as *const u32).read_volatile() };
        let amount = debt.checked_add(1).unwrap_or_else(|| invalid());
        unsafe { (sale.word2 as *mut u32).write_volatile(amount) };
        forward(1, sale.word0, mode)
    };
    call::return_value(&result.to_le_bytes())
}
