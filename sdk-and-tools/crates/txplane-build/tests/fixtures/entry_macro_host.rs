//! Host harness for the actual entry macro. KCALL termination is captured at
//! the host boundary; decoding, length checks and handler dispatch are real.

#[path = "../../../txplane-runtime/src/macros.rs"]
#[macro_use]
mod macros;

#[derive(Debug, PartialEq)]
enum Exit {
    Return(Vec<u32>),
    Panic(u32, String),
}

mod call {
    pub use txplane_abi::suite::stable_v1::entry_abi::ObjectValueSlotV1;

    pub const ENTRY_SCALAR_LIMIT: usize =
        txplane_abi::suite::stable_v1::resource_budget::ABI_POSITIONS_PER_DIRECTION as usize;

    pub fn return_entry(value: Vec<u32>) -> ! {
        std::panic::panic_any(super::Exit::Return(value));
    }

    pub fn panic(code: u32, message: &[u8]) -> ! {
        std::panic::panic_any(super::Exit::Panic(
            code,
            String::from_utf8(message.to_vec()).unwrap(),
        ));
    }
}

// The guest envelope pointer is a 32-bit VM address. These host tests enter the
// generated Rust dispatcher after envelope decoding, without fabricating one.
fn arena_init() {
    unreachable!("guest allocator is not used by the host dispatcher test");
}

mod entry_adapter {
    // Use the production decoder, rather than reproducing its validation here.
    include!(concat!(env!("CARGO_MANIFEST_DIR"),
        "/../../../txplane-runtime/src/entry_adapter/input_value.rs"));
    // Routing spies only: distinct slices identify the selected decoder.
    // These do not emulate guest envelope parsing; dispatch below receives
    // ordinary argument bytes and uses the production scalar decoder.
    pub fn arguments<'a>(packet: &'a [u8], _module: &[u8], _function: &[u8]) -> &'a [u8] {
        &packet[..1]
    }
    pub fn projected_arguments(packet: &[u8]) -> &[u8] {
        &packet[1..]
    }
}

macro_rules! entry_mode {
    ($module:ident, $mode:ident, $( $arg:ident : $ty:ident ),+) => {
        mod $module {
            fn two(a: u32, b: u32) -> Vec<u32> { vec![a, b] }
            fn three(a: u32, b: u32, c: u32) -> Vec<u32> { vec![a, b, c] }
            fn four(a: u32, b: u32, c: u32, d: u32) -> Vec<u32> { vec![a, b, c, d] }
            fn five(a: u32, b: u32, c: u32, d: u32, e: u32) -> Vec<u32> { vec![a, b, c, d, e] }
            fn maximum($( $arg: $ty ),+) -> Vec<u32> { vec![$($arg),+] }
            txplane_domain_entry!(module = "probe", mode = $mode, entries {
                0 => four(u32, u32, u32, u32),
                1 => five(u32, u32, u32, u32, u32),
                2 => maximum($($ty),+),
                3 => two(u32, u32),
                4 => three(u32, u32, u32)
            });
            pub fn invoke(id: u32, arguments: &[u8]) -> ! {
                __txplane_generated_invoke_entry(id, arguments, 0xF00A)
            }
            pub fn route_maximum(packet: &[u8]) -> &[u8] {
                txplane_domain_entry!(@arguments ($($ty),+), packet, b"probe", b"maximum")
            }
        }
    };
}
macro_rules! entry_modes {
    ($( $arg:ident : $ty:ident ),+) => {
        entry_mode!(shared, shared, $($arg:$ty),+);
        entry_mode!(independent, independent, $($arg:$ty),+);
    };
}
#[cfg(not(any(excess_arguments, unsupported_type)))]
entry_modes!(
    a0: u32, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32, a6: u32, a7: u32,
    a8: u32, a9: u32, a10: u32, a11: u32, a12: u32, a13: u32, a14: u32, a15: u32,
    a16: u32, a17: u32, a18: u32, a19: u32, a20: u32, a21: u32, a22: u32, a23: u32,
    a24: u32, a25: u32, a26: u32, a27: u32, a28: u32, a29: u32, a30: u32, a31: u32,
    a32: u32, a33: u32, a34: u32, a35: u32, a36: u32, a37: u32, a38: u32, a39: u32,
    a40: u32, a41: u32, a42: u32, a43: u32, a44: u32, a45: u32, a46: u32, a47: u32,
    a48: u32, a49: u32, a50: u32, a51: u32, a52: u32, a53: u32, a54: u32, a55: u32,
    a56: u32, a57: u32, a58: u32, a59: u32, a60: u32, a61: u32, a62: u32, a63: u32,
    a64: u32, a65: u32, a66: u32, a67: u32, a68: u32, a69: u32, a70: u32, a71: u32,
    a72: u32, a73: u32, a74: u32, a75: u32, a76: u32, a77: u32, a78: u32, a79: u32,
    a80: u32, a81: u32, a82: u32, a83: u32, a84: u32, a85: u32, a86: u32, a87: u32,
    a88: u32, a89: u32, a90: u32, a91: u32, a92: u32, a93: u32, a94: u32, a95: u32,
    a96: u32, a97: u32, a98: u32, a99: u32, a100: u32, a101: u32, a102: u32, a103: u32,
    a104: u32, a105: u32, a106: u32, a107: u32, a108: u32, a109: u32, a110: u32, a111: u32,
    a112: u32, a113: u32, a114: u32, a115: u32, a116: u32, a117: u32, a118: u32, a119: u32,
    a120: u32, a121: u32, a122: u32, a123: u32, a124: u32, a125: u32, a126: u32, a127: u32
);
#[cfg(excess_arguments)]
entry_modes!(
    a0: u32, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32, a6: u32, a7: u32,
    a8: u32, a9: u32, a10: u32, a11: u32, a12: u32, a13: u32, a14: u32, a15: u32,
    a16: u32, a17: u32, a18: u32, a19: u32, a20: u32, a21: u32, a22: u32, a23: u32,
    a24: u32, a25: u32, a26: u32, a27: u32, a28: u32, a29: u32, a30: u32, a31: u32,
    a32: u32, a33: u32, a34: u32, a35: u32, a36: u32, a37: u32, a38: u32, a39: u32,
    a40: u32, a41: u32, a42: u32, a43: u32, a44: u32, a45: u32, a46: u32, a47: u32,
    a48: u32, a49: u32, a50: u32, a51: u32, a52: u32, a53: u32, a54: u32, a55: u32,
    a56: u32, a57: u32, a58: u32, a59: u32, a60: u32, a61: u32, a62: u32, a63: u32,
    a64: u32, a65: u32, a66: u32, a67: u32, a68: u32, a69: u32, a70: u32, a71: u32,
    a72: u32, a73: u32, a74: u32, a75: u32, a76: u32, a77: u32, a78: u32, a79: u32,
    a80: u32, a81: u32, a82: u32, a83: u32, a84: u32, a85: u32, a86: u32, a87: u32,
    a88: u32, a89: u32, a90: u32, a91: u32, a92: u32, a93: u32, a94: u32, a95: u32,
    a96: u32, a97: u32, a98: u32, a99: u32, a100: u32, a101: u32, a102: u32, a103: u32,
    a104: u32, a105: u32, a106: u32, a107: u32, a108: u32, a109: u32, a110: u32, a111: u32,
    a112: u32, a113: u32, a114: u32, a115: u32, a116: u32, a117: u32, a118: u32, a119: u32,
    a120: u32, a121: u32, a122: u32, a123: u32, a124: u32, a125: u32, a126: u32, a127: u32,
    a128: u32
);
#[cfg(unsupported_type)]
entry_modes!(a: u64);

fn main() {
    // Default compiler recursion limit, including signatures straddling the
    // eight-scalar chunk boundary and typed values before/after scalar runs.
    let packet: &[u8] = &[11, 22];
    assert_eq!(shared::route_maximum(packet), &[11]);
    assert_eq!(independent::route_maximum(packet), &[11]);
    macro_rules! route {
        (($($types:tt)*), $expected:expr) => {
            assert_eq!(txplane_domain_entry!(@arguments ($($types)*), packet,
                b"probe", b"route"), $expected);
        };
    }
    route!((u32, u32, u32, u32, u32, u32, u32), &[11]);
    route!((u32, u32, u32, u32, u32, u32, u32, u32,), &[11]);
    route!((u32, u32, u32, u32, u32, u32, u32, u32, u32), &[11]);
    route!((Vec<u32>, u32), &[22]);
    route!((u32, String, u32), &[22]);
    route!((u32, u32, u32, u32, u32, u32, u32, u32, Vec<u32>), &[22]);
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !info.payload().is::<Exit>() {
            default_hook(info);
        }
    }));
    // These diagnostics are consumed by the K22 execution gate. Preserve both
    // its rejection code and message while extending scalar argument support.
    let cases: &[(usize, u32, &str)] = &[
        (2, 3, "two expects two u32 arguments"),
        (3, 4, "three expects three u32 arguments"),
        (4, 0, "four expects four u32 arguments"),
        (5, 1, "five has invalid entry argument bytes"),
        (128, 2, "maximum has invalid entry argument bytes"),
    ];
    for invoke in [shared::invoke, independent::invoke] {
        for &(count, id, diagnostic) in cases {
            let expected: Vec<u32> = (0..count)
                .map(|i| 0xfedc_ba98u32.wrapping_add((i as u32) * 0x0102))
                .collect();
            let wire: Vec<u8> = expected
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect();
            let exit = std::panic::catch_unwind(|| invoke(id, &wire)).unwrap_err();
            assert_eq!(*exit.downcast::<Exit>().unwrap(), Exit::Return(expected));
            for length in [
                0,
                4,
                wire.len() - 4,
                wire.len() - 1,
                wire.len() + 1,
                wire.len() + 4,
            ] {
                let arguments = vec![0; length];
                let exit = std::panic::catch_unwind(|| invoke(id, &arguments)).unwrap_err();
                assert_eq!(
                    *exit.downcast::<Exit>().unwrap(),
                    Exit::Panic(0xF00A, diagnostic.to_owned())
                );
            }
        }
    }
}
