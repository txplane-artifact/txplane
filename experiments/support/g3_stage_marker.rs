// G3 X4 diagnostic marker contract. Never an authorization or guest ABI.
// IDs: 1 mandatory, 2 facts, 3 dispatch, 4 SDK access/decode, 5 rule,
// 6 result, 7 Host request, 8 Host roundtrip, 9 static snapshot, 10 static query.
// These standard RV32 HINTs retain normal instruction/Gas costs in trace builds.
#[must_use]
pub struct StageGuard<const ID: u8>;
impl<const ID: u8> StageGuard<ID> {
    /// Preserve data dependencies across both markers for pure computations.
    /// Off builds call the closure directly, with no black-box barriers.
    #[inline(always)]
    pub fn measure<T>(f: impl FnOnce() -> T) -> T {
        #[cfg(all(feature = "e07-stage-trace", target_arch = "riscv32"))]
        {
            let scope = Self::enter();
            let result = core::hint::black_box(core::hint::black_box(f)());
            drop(scope);
            result
        }
        #[cfg(not(all(feature = "e07-stage-trace", target_arch = "riscv32")))]
        { f() }
    }
    #[inline(always)]
    pub fn enter() -> Self {
        const { assert!(ID >= 1 && ID <= 10); }
        #[cfg(all(feature = "e07-stage-trace", target_arch = "riscv32"))]
        unsafe { core::arch::asm!(".word {word}", word = const (((0x600u32 + ID as u32) << 20) | 0x13), options(nostack)); }
        Self
    }
}
impl<const ID: u8> Drop for StageGuard<ID> {
    #[inline(always)]
    fn drop(&mut self) {
        #[cfg(all(feature = "e07-stage-trace", target_arch = "riscv32"))]
        unsafe { core::arch::asm!(".word {word}", word = const (((0x680u32 + ID as u32) << 20) | 0x13), options(nostack)); }
    }
}

/// Actual producer counts, never scenario-derived estimates. Calls with volatile
/// or side-effectful arguments must be cfg-gated at the producer in off builds.
/// IDs: 1 descriptor write bytes, 2 derived fact rows, 3 derived fact bytes,
/// 4 borrowed argument bytes, 5 static snapshot copied bytes,
/// 6 static query copied bytes, 7 fact clear bytes, 8 legacy projection calls.
#[inline(always)]
pub fn count<const ID: u8>(value: u32) {
    const { assert!(ID >= 1 && ID <= 8); }
    #[cfg(all(feature = "e07-stage-trace", target_arch = "riscv32"))]
    unsafe { core::arch::asm!("addi zero, {value}, {tag}", value=in(reg) value,
        tag=const (0x700u32 + ID as u32), options(nostack)); }
    #[cfg(not(all(feature = "e07-stage-trace", target_arch = "riscv32")))]
    let _ = value;
}
