//! No SEV1 reads, writes or counters in production / probe-off builds.
//!
//! The reserved metadata range and public wire layout are unchanged. Diagnostic
//! builds select security_evidence.rs with the explicit `security-evidence`
//! feature. These entry points never participate in authorization or commit.

#[inline(always)]
pub fn init() {}
#[inline(always)]
pub fn call_enter_begin(_frame_id: u32, _contract_handle: u32, _entry_id: u32) {}
#[inline(always)]
pub fn call_enter_end(_allowed: bool) {}
#[inline(always)]
pub fn memory_view_published() {}
#[inline(always)]
pub fn kcall_request_end(_allowed: bool) {}
#[inline(always)]
pub fn handler_enter() {}
#[inline(always)]
pub fn effect_check_begin(_material_ptr: u32, _material_len: u32) {}
#[inline(always)]
pub fn effect_check_end(_allowed: bool) {}
#[inline(always)]
pub fn effect_stage() {}
