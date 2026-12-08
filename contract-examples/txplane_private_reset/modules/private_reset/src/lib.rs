//! W-PRIVATE-RESET v1: 128 page-aligned initialized private data pages.
#![no_std]
#![no_main]

mod private_reset {
    use core::ptr::{addr_of_mut, read_volatile, write_volatile};
    use txplane_runtime::call;

    const TEMPLATE: u32 = 0x1357_9bdf;
    const WORDS_PER_PAGE: usize = 1024;
    #[repr(C, align(4096))]
    struct PrivateData([u32; 128 * WORDS_PER_PAGE]);
    // Nonzero initialization makes a mistaken zero-reset observable.
    static mut DATA: PrivateData = PrivateData([TEMPLATE; 128 * WORDS_PER_PAGE]);
    #[repr(C, align(4096))]
    struct PrivateBss([u32; WORDS_PER_PAGE]);
    static mut BSS: PrivateBss = PrivateBss([0; WORDS_PER_PAGE]);

    // Low byte: pages. Next byte: 0 success, 1 user fail, 2 OOG, 3 fault.
    #[txplane_runtime::entry(module = private_reset)]
    pub fn touch(argument: u32) -> u32 {
        let pages = argument & 0xff;
        let terminal = argument >> 8;
        if !matches!(pages, 0 | 1 | 16 | 128) || terminal > 3 {
            call::panic(0xe701, b"private reset input");
        }
        let data = unsafe { addr_of_mut!((*addr_of_mut!(DATA)).0).cast::<u32>() };
        let bss = unsafe { addr_of_mut!((*addr_of_mut!(BSS)).0).cast::<u32>() };
        // Reads are real RV32 loads; the compiler cannot replace the template
        // check with constants. Both edges detect stale data and partial reset.
        for page in 0..128 {
            unsafe {
                if read_volatile(data.add(page * WORDS_PER_PAGE)) != TEMPLATE
                    || read_volatile(data.add((page + 1) * WORDS_PER_PAGE - 1)) != TEMPLATE
                {
                    call::panic(0xe702, b"stale private data");
                }
            }
        }
        unsafe {
            if read_volatile(bss) != 0 {
                call::panic(0xe703, b"stale private bss");
            }
            write_volatile(bss, 0xe707_b550);
        }
        let mut checksum = 0u32;
        for page in 0..pages {
            let word = 0xa700_0000u32 ^ page.wrapping_mul(0x0001_0001) ^ pages;
            unsafe {
                write_volatile(data.add(page as usize * WORDS_PER_PAGE), word);
            }
            checksum = checksum.wrapping_add(word);
        }
        match terminal {
            1 => call::panic(0xe704, b"private reset requested user failure"),
            2 => loop {
                unsafe {
                    core::arch::asm!("nop", options(nomem, nostack));
                }
            },
            3 => unsafe {
                // Deliberately invalid USER address, issued as a real load.
                core::arch::asm!("lw {value}, 0({address})",
                    address = in(reg) 0xffff_f000u32, value = out(reg) _, options(nostack));
                call::panic(0xe705, b"fault unexpectedly returned");
            },
            _ => checksum,
        }
    }

    #[txplane_runtime::entry(module = private_reset)]
    pub fn minimal(_: u32) -> u32 {
        7
    }

    #[txplane_runtime::entry(module = private_reset)]
    pub fn fib10(n: u32) -> u32 {
        if n != 10 {
            call::panic(0xe706, b"expected Fib10");
        }
        let (mut a, mut b) = (0u32, 1u32);
        for _ in 0..n {
            (a, b) = (b, a + b);
        }
        a
    }

    txplane_runtime::txplane_domain_entry!(module = "private_reset", entries {
        0 => touch(u32), 1 => minimal(u32), 2 => fib10(u32),
    });
}
