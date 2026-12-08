//! Two callers share one contract-bound [admin: u64, value: u64] object.
//! Build with make; quick-perf drives eight continuous calls without restoring state.
#![no_std]
#![no_main]

mod shared_counter {
    txplane_runtime::declare_object_type!(object_type, 7);
    use txplane_runtime::{call, entry_adapter, fail};

    fn apply(round: u32, increment: bool) -> u32 {
        if round >= 8 {
            fail(950, b"counter round outside fixed sequence");
        }
        let counter = entry_adapter::object_input(0);
        if counter.length() != 16 {
            fail(952, b"counter layout mismatch");
        }
        let mut bytes = [0; 16];
        counter.read_at(0, &mut bytes);
        if u64::from_le_bytes(bytes[..8].try_into().unwrap()) != 42 {
            fail(953, b"counter admin changed");
        }
        let mut value = u64::from_le_bytes(bytes[8..].try_into().unwrap());
        if increment {
            value = value
                .checked_add(1)
                .unwrap_or_else(|| fail(954, b"counter overflow"));
            counter.write_at(8, &value.to_le_bytes());
        }
        if value > u32::MAX as u64 {
            fail(955, b"counter result outside benchmark range");
        }
        let mut event = [0; 12];
        event[..4].copy_from_slice(&round.to_le_bytes());
        event[4..].copy_from_slice(&value.to_le_bytes());
        if call::emit_event(if increment { 1 } else { 2 }, b"shared-counter-v1", &event).is_err() {
            fail(956, b"counter event failed");
        }
        value as u32
    }

    #[txplane_runtime::entry(module = shared_counter)]
    pub fn increment(round: u32) -> u32 {
        apply(round, true)
    }

    #[txplane_runtime::entry(module = shared_counter)]
    pub fn read(round: u32) -> u32 {
        apply(round, false)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "shared_counter",
        entries {
            0 => increment { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
            1 => read { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
        }
    );
}
