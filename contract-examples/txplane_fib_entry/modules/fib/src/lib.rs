#![no_std]
#![no_main]

mod fib {
    const MAX_FIBONACCI_U32: u32 = 47;
    const FIBONACCI_OVERFLOW_ERROR: u32 = 0xF010;
    const FIBONACCI_OVERFLOW_MESSAGE: &[u8] = b"Fibonacci result overflows u32";

    /// Compute `F(n)` without recursion or unchecked `u32` arithmetic.
    ///
    /// `F(47)` is the largest Fibonacci value representable by `u32`.  An
    /// input that would require `F(48)` fails the guest call explicitly rather
    /// than wrapping in release builds or growing the guest stack recursively.
    fn fibonacci(n: u32) -> u32 {
        if n <= 1 {
            return n;
        }
        if n > MAX_FIBONACCI_U32 {
            txplane_runtime::fail(FIBONACCI_OVERFLOW_ERROR, FIBONACCI_OVERFLOW_MESSAGE);
        }

        let mut previous = 1u32; // F(1)
        let mut current = 1u32; // F(2)
        let mut index = 2u32;
        while index < n {
            let next = match previous.checked_add(current) {
                Some(next) => next,
                None => {
                    txplane_runtime::fail(FIBONACCI_OVERFLOW_ERROR, FIBONACCI_OVERFLOW_MESSAGE);
                }
            };
            previous = current;
            current = next;
            index += 1;
        }
        current
    }

    #[txplane_runtime::entry(module = fib)]
    fn fib_boot() {
        let result = fibonacci(20);
        txplane_runtime::gr_assert!(result == 6765, "Fibonacci 20 is not 6765");
    }

    #[txplane_runtime::entry(module = fib)]
    fn fib_boot_v1() {
        let result = fibonacci(10);
        txplane_runtime::gr_assert!(result == 55, "Fibonacci 10 is not 55");
        txplane_runtime::println!("Fibonacci 10 is {}", result);
    }

    #[txplane_runtime::entry(module = fib)]
    fn fib_boot_with_params(n: u32) -> u32 {
        let result = fibonacci(n);
        txplane_runtime::println!("Fibonacci {} is {}", n, result);
        result
    }

    #[txplane_runtime::entry(module = fib)]
    fn fib_boot_fresh_id_demo() {
        let mut object_id = [0u8; 32];
        let ret_ptr = object_id.as_mut_ptr() as u32;
        let ret_len = object_id.len() as u32;
        let ret = pool_fresh_id_ecall(ret_ptr, ret_len);
        if ret == 32 && object_id[0] == b'M' && object_id[1] == b'K' {
            txplane_runtime::println!("guest fresh_id demo ok");
        } else {
            txplane_runtime::println!("guest fresh_id demo fail");
        }
    }

    #[inline(always)]
    fn pool_fresh_id_ecall(ret_ptr: u32, ret_len: u32) -> u32 {
        let ret: u32;
        // SAFETY: Host mini-kernel pool window; buffers live across `ecall`.
        unsafe {
            core::arch::asm!(
                "ecall",
                in("a7") 0xF26u32,
                in("a0") 0u32,
                in("a1") 0u32,
                in("a2") ret_ptr,
                in("a3") ret_len,
                lateout("a0") ret,
            );
        }
        ret
    }

    txplane_runtime::txplane_domain_entry!(
        module = "fib",
        entries {
            0 => fib_boot(),
            1 => fib_boot_v1(),
            2 => fib_boot_with_params(u32),
            3 => fib_boot_fresh_id_demo(),
        }
    );
}
