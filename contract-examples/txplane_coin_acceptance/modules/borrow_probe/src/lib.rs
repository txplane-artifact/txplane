#![no_std]
#![no_main]

// Separate correctness fixture: never part of the timed G4 basic_probe bundle.
mod borrow_probe {
    #[txplane_runtime::entry(module = borrow_probe)]
    pub fn register_probe(name_length: u32, mode: u32) -> u32 {
        assert!(name_length <= 1020 && mode <= 7);
        let mut body = txplane_runtime::vector::Vec::new();
        body.push(9);
        let mut left = name_length;
        loop {
            let low = (left & 127) as u8;
            left >>= 7;
            body.push(low | if left != 0 { 128 } else { 0 });
            if left == 0 {
                break;
            }
        }
        let name_start = body.len();
        for i in 0..name_length {
            body.push(b'A' + (i % 26) as u8);
        }
        body.extend_from_slice(&[0, 0, 0]); // symbol, description, no URL
        if mode == 1 {
            assert!(name_length > 0);
            body[name_start] = 0xff;
        }
        let mut request = (body.len() as u32).to_le_bytes().to_vec();
        request.extend_from_slice(&body);
        if mode == 2 {
            request[0] = request[0].wrapping_add(1);
        }
        let length = if mode == 7 { 0 } else { request.len() as u32 };
        request.resize(request.len().max(64), 0);
        let mut result = [0; 64];
        let mut shifted = txplane_runtime::vector::Vec::new();
        shifted.push(0u8);
        shifted.extend_from_slice(&request);
        let input = if mode == 6 {
            shifted.as_ptr() as u32 + 1
        } else if length == 0 {
            0
        } else {
            request.as_ptr() as u32
        };
        let output = if mode == 4 {
            request.as_mut_ptr() as u32
        } else {
            result.as_mut_ptr() as u32
        };
        let capacity = if mode == 3 { 63 } else { 64 };
        let status: u32;
        let written: u32;
        // Raw entry is deliberate: malformed bytes must reach the production
        // boundary instead of being rejected by an SDK encoder.
        unsafe {
            core::arch::asm!("ecall", inlateout("a0") input => status,
                inlateout("a1") length => written, in("a2") output,
                in("a3") capacity, in("a7") 0x434f0102u32);
        }
        assert_eq!(status, 0);
        assert_eq!(written, 64);
        assert_eq!(&request[4..4 + body.len()], &body);
        assert_eq!(&shifted[1..], &request);
        assert_eq!(&request[..4], &(body.len() as u32).to_le_bytes());
        let mut bind = [0; 36];
        bind[..32].copy_from_slice(&result[32..]);
        bind[32..].copy_from_slice(&0x434f0003u32.to_le_bytes());
        let mut view = [0; 24];
        let mut shifted_bind = txplane_runtime::vector::Vec::new();
        shifted_bind.push(0u8);
        shifted_bind.extend_from_slice(&bind);
        let bind_input = if mode == 6 { &shifted_bind[1..] } else { &bind[..] };
        txplane_runtime::call::invoke_function_dynamic(0x434f0101, bind_input, &mut view).unwrap();
        let address = u32::from_le_bytes(view[12..16].try_into().unwrap());
        assert_eq!(
            u32::from_le_bytes(view[16..20].try_into().unwrap()),
            32 + body.len() as u32
        );
        let mut checksum = 0u32;
        for (i, expected) in body.iter().copied().enumerate() {
            let actual =
                unsafe { core::ptr::read_volatile((address + 32 + i as u32) as *const u8) };
            assert_eq!(actual, expected);
            checksum = checksum.wrapping_mul(31).wrapping_add(actual as u32);
        }
        if mode == 5 {
            txplane_runtime::call::panic(0x52313301, b"R13 after metadata write");
        }
        txplane_runtime::println!("R13 metadata source and created object PASS");
        checksum
    }
    txplane_runtime::txplane_domain_entry!(module="borrow_probe",entries {0=>register_probe(u32,u32)});
}
