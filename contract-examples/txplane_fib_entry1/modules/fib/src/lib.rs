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
    fn fib_boot_with_argument(n: u32) {
        let result = fibonacci(n);
        txplane_runtime::println!("Fibonacci {} is {}", n, result);
    }

    txplane_runtime::txplane_domain_entry!(
        module = "fib",
        entries {
            0 => fib_boot_with_argument(u32),
        }
    );
}
