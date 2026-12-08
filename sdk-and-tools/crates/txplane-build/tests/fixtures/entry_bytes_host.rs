//! The real entry macro and return encoder, with only KCALL termination captured.
#![recursion_limit = "256"]
#[path = "../../../txplane-runtime/src/macros.rs"]
#[macro_use]
mod macros;
#[derive(Debug, PartialEq)]
enum Exit {
    Return(Vec<u8>),
    Panic(u32),
}
mod call {
    pub use txplane_abi::suite::stable_v1::entry_abi::ObjectValueSlotV1;
    pub const ENTRY_SCALAR_LIMIT: usize = 128;
    pub const ENTRY_FIXED_BYTE_LIMIT: usize =
        txplane_abi::suite::stable_v1::resource_ledger::MAX_CALL_DATA_BYTES as usize / 256;
    pub fn return_value(bytes: &[u8]) -> ! {
        std::panic::panic_any(super::Exit::Return(bytes.to_vec()))
    }
    pub fn panic(code: u32, _: &[u8]) -> ! {
        std::panic::panic_any(super::Exit::Panic(code))
    }
    mod entry_return {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../txplane-runtime/src/call/entry_return.rs"
        ));
    }
    pub use entry_return::EntryReturn;
    pub fn return_entry<T: EntryReturn>(value: T) -> ! {
        value.return_from_entry()
    }
}
fn arena_init() {
    unreachable!()
}
mod entry_adapter {
    // entry_return.rs also defines dynamic-byte returns. This fixture tests
    // fixed-byte dispatch only; never silently emulate that separate path.
    pub fn native_return_bounded_bytes(_: &[u8], _: u32) -> ! {
        unreachable!("dynamic-byte return is outside the fixed-byte fixture")
    }
    pub fn arguments<'a>(_: &'a [u8], _: &[u8], _: &[u8]) -> &'a [u8] {
        unreachable!()
    }
    pub fn projected_arguments(packet: &[u8]) -> &[u8] {
        &packet[4..]
    }
}
fn echo(input: &[u8; 256]) -> [u8; 256] {
    let mut output = *input;
    for b in &mut output {
        *b ^= 0xa5;
    }
    output
}
fn echo_max(input: &[[u8; 256]; 64]) -> [[u8; 256]; 64] {
    let mut output = *input;
    for b in output.as_flattened_mut() {
        *b ^= 0xa5;
    }
    output
}
txplane_domain_entry!(module = "probe", entries { 0 => echo([u8;256]), 1 => echo_max([[u8;256];64]) });
#[cfg(excess_bytes)]
fn too_large() -> ! {
    call::return_entry([[0u8; 256]; 65])
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(excess_bytes)]
    too_large();
    for (id, size) in [(0, 256), (1, 16384)] {
        let input: Vec<u8> = (0..size).map(|i| i as u8).collect();
        for caller in [u32::MAX, 7] {
            let mut packet = caller.to_le_bytes().to_vec();
            packet.extend_from_slice(&input);
            let packet = packet.as_slice();
            let projected = if id == 0 {
                txplane_domain_entry!(@arguments ([u8; 256]), packet, b"ignored", b"ignored")
            } else {
                txplane_domain_entry!(@arguments ([[u8; 256]; 64]), packet, b"ignored", b"ignored")
            };
            assert_eq!(projected, input.as_slice());
        }
        let output = std::panic::catch_unwind(|| __txplane_generated_invoke_entry(id, &input, 0))
            .unwrap_err();
        assert_eq!(
            *output.downcast::<Exit>().unwrap(),
            Exit::Return(input.iter().map(|b| b ^ 0xa5).collect())
        );
        for length in [size - 1, size + 1] {
            let output = std::panic::catch_unwind(|| {
                __txplane_generated_invoke_entry(id, &vec![0; length], 0)
            })
            .unwrap_err();
            assert_eq!(*output.downcast::<Exit>().unwrap(), Exit::Panic(0xF001));
        }
    }
}
