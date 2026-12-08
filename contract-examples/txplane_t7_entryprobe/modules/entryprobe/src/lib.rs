//! Minimal T7 contract-side probe.
//!
//! The five exports deliberately keep business logic small so a test can
//! attribute ALLOW, DENY, and fault outcomes to the security-hook boundary.

#![no_std]
#![no_main]

mod entryprobe {
    use txplane_runtime::{call, fail};

    const EFFECT_EVENT_TYPE: u32 = 3;
    const EFFECT_TOPICS: &[u8] = b"t7.entryprobe";

    // Normal return marker verifying that public_noop executed.
    const PUBLIC_NOOP_OK: u32 = 0x7001;
    // Normal return marker verifying that root_only_noop executed.
    const ROOT_ONLY_NOOP_OK: u32 = 0x7002;
    // Normal return marker verifying that caller_set_noop executed.
    const CALLER_SET_NOOP_OK: u32 = 0x7003;
    // Panic code for an effect_probe event emission failure.
    const EFFECT_EVENT_PANIC: u32 = 0x7E01;
    const EFFECT_PROBE_OK: u32 = 0x70E7;
    const CAPABILITY_PROBE_OK: u32 = 0x70C1;
    const GRANT_PAIR_PROBE_OK: u32 = 0x70C2;
    const PERFORMANCE_PROBE_OK: u32 = 7;
    const PERFORMANCE_PROBE_FAILED: u32 = 0x70D1;

    /// Intended deployment visibility: PUBLIC.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn public_noop() -> u32 {
        txplane_runtime::println!("public_noop entry called");
        PUBLIC_NOOP_OK
    }

    /// Deployment visibility: ROOT_ONLY.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn root_only_noop() -> u32 {
        ROOT_ONLY_NOOP_OK
    }

    /// Deployment visibility: CALLER_SET, restricted to CallRouter.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn caller_set_noop() -> u32 {
        CALLER_SET_NOOP_OK
    }

    /// Input for ArgumentConstraintGuard.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn guarded_value(value: u32) -> u32 {
        txplane_runtime::println!("guarded_value entry called");
        value
    }

    /// Produces one canonical demo asset event.
    ///
    /// This entry also issues a non-terminal KCALL_EVENT, so it can become the
    /// KCALL_REQUEST probe when that hook point is connected end to end.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn effect_probe(recipient_id: u32, amount: u32) -> u32 {
        let recipient = recipient_id.to_le_bytes();
        let value = amount.to_le_bytes();
        let payload = [
            recipient[0],
            recipient[1],
            recipient[2],
            recipient[3],
            value[0],
            value[1],
            value[2],
            value[3],
        ];
        if call::emit_event(EFFECT_EVENT_TYPE, EFFECT_TOPICS, &payload).is_err() {
            fail(EFFECT_EVENT_PANIC, b"entryprobe effect event");
        }
        txplane_runtime::println!(
            "effect_probe entry called, recipient_id={}, amount={}",
            recipient_id,
            amount
        );
        EFFECT_PROBE_OK
    }

    /// Object-argument fixture.  The object itself is transported as a
    /// kernel-created VIEW/Grant; `marker` is only ordinary business data.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn capability_probe(marker: u32) -> u32 {
        txplane_runtime::println!("capability_probe entry called, marker={}", marker);
        CAPABILITY_PROBE_OK
    }

    /// Two-object fixture used to prove that GrantShapeGuard rejects excess
    /// authority before this entry obtains control.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn grant_pair_probe(marker: u32) -> u32 {
        txplane_runtime::println!("grant_pair_probe entry called, marker={}", marker);
        GRANT_PAIR_PROBE_OK
    }

    #[txplane_runtime::entry(module = entryprobe)]
    pub fn add_one(value: u32) -> u32 {
        let result = value.saturating_add(1);
        txplane_runtime::println!(
            "t7_cross_domain_add_one argument={} result={}",
            value,
            result
        );
        result
    }

    fn capability_view(marker: u32, grant_id: u32, address: u32, length: u32) -> ! {
        if !matches!(marker, 1 | 8) {
            call::return_entry(capability_probe(marker))
        }
        if grant_id == u32::MAX || address == 0 || !matches!(length, 4 | 4096) {
            fail(PERFORMANCE_PROBE_FAILED, b"invalid performance input");
        }
        let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, length as usize) };
        let mut sum = 0_u32;
        for byte in bytes {
            sum = sum.wrapping_add(unsafe { core::ptr::read_volatile(byte) } as u32);
        }
        if sum != PERFORMANCE_PROBE_OK {
            fail(PERFORMANCE_PROBE_FAILED, b"invalid performance object");
        }
        call::return_entry(PERFORMANCE_PROBE_OK)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "entryprobe",
        entries {
            0 => public_noop(),
            1 => root_only_noop(),
            2 => caller_set_noop(),
            3 => guarded_value(u32),
            4 => effect_probe(u32, u32),
            5 => capability_probe(txplane_runtime::object_view!(u32 => capability_view)),
            6 => grant_pair_probe(u32),
            7 => add_one(u32),
        }
    );
}
