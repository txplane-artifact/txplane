// Shared by the state workload and ENG-002 explicit-object BPA.
    fn update_view(delta: u32, _grant: u32, address: u32, length: u32) -> ! {
        if address == 0
            || !address.is_multiple_of(4)
            || !matches!(length, 4096 | 16384 | 65536 | 262144)
            || delta == 0
            || delta > 16
        {
            fail(0x9412, b"update parameters");
        }
        let mut sum = 0_u32;
        for i in 0..length / 4 {
            // SAFETY: the Kernel supplies the RW projection; do not construct
            // this pointer from user payload. Keep stores visible to the VM.
            unsafe {
                let ptr = (address as *mut u32).add(i as usize);
                let value = ptr.read_volatile().wrapping_add(delta);
                ptr.write_volatile(value);
                sum = sum.wrapping_add(value);
            }
        }
        call::return_entry(sum)
    }
