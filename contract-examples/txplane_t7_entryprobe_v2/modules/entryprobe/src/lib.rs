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

    /// Intended deployment visibility: PUBLIC.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn public_noop() -> u32 {
        PUBLIC_NOOP_OK
    }

    /// Intended deployment visibility: ROOT_ONLY.
    ///
    /// The visibility is supplied by the contract-manifest override and is
    /// checked before the module reaches the runtime entry table.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn root_only_noop() -> u32 {
        ROOT_ONLY_NOOP_OK
    }

    /// Intended deployment visibility: CALLER_SET.
    ///
    /// The allowed caller set is supplied by the contract-manifest override;
    /// enforcement still depends on the VM/Kernel cross-domain call path.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn caller_set_noop() -> u32 {
        CALLER_SET_NOOP_OK
    }

    /// Input for ArgumentConstraintGuard.
    #[txplane_runtime::entry(module = entryprobe)]
    pub fn guarded_value(value: u32) -> u32 {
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
        EFFECT_PROBE_OK
    }

    txplane_runtime::txplane_domain_entry!(
        module = "entryprobe",
        entries {
            0 => public_noop(),
            1 => root_only_noop(),
            2 => caller_set_noop(),
            3 => guarded_value(u32),
            4 => effect_probe(u32, u32),
        }
    );
}
