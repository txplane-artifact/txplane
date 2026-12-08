//! Same-transaction A -> B -> B forces the real resident restoration path.
#![no_std]
#![no_main]

mod reset_driver {
    use txplane_runtime::call;
    fn invoke_twice(import: u32, argument: u32) -> u32 {
        let mut previous = None;
        for _ in 0..2 {
            let mut output = [0u8; 16];
            let length = call::invoke(import, &argument.to_le_bytes(), &mut output)
                .unwrap_or_else(|_| call::panic(0xe711, b"reset callee failed"));
            let value = match length {
                4 => u32::from_le_bytes([output[0], output[1], output[2], output[3]]),
                6 if output[0] == 1 && output[1] == 4 => {
                    u32::from_le_bytes([output[2], output[3], output[4], output[5]])
                }
                _ => call::panic(0xe712, b"reset callee return encoding"),
            };
            if previous.is_some_and(|old| old != value) {
                call::panic(0xe713, b"reset callee result changed");
            }
            previous = Some(value);
        }
        previous.unwrap_or(0)
    }
    #[txplane_runtime::entry(module = reset_driver)]
    pub fn touch(argument: u32) -> u32 {
        invoke_twice(0, argument)
    }
    #[txplane_runtime::entry(module = reset_driver)]
    pub fn minimal(argument: u32) -> u32 {
        invoke_twice(1, argument)
    }
    #[txplane_runtime::entry(module = reset_driver)]
    pub fn fib10(argument: u32) -> u32 {
        invoke_twice(2, argument)
    }
    txplane_runtime::txplane_domain_entry!(module = "reset_driver", entries {
        0 => touch(u32), 1 => minimal(u32), 2 => fib10(u32),
    });
}
