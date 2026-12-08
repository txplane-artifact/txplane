//! Kernel-owned, Host-readable T7 execution evidence.
//!
//! The metadata-page block is diagnostic only: it is never accepted as guest
//! input and is not copied into the transaction effect or receipt.
//!
//! Keep updates word-at-a-time to bound transient stack use in deep hook paths.
//! The current Kernel service stack is 256 KiB; this record remains diagnostic-only.

use kernel_abi::{
    gate::FRAME_ID_NONE,
    wire::hook::{
        SECURITY_EVIDENCE_CALL_ENTER_ALLOW, SECURITY_EVIDENCE_CALL_ENTER_DENY, SECURITY_EVIDENCE_EFFECT_ALLOW,
        SECURITY_EVIDENCE_EFFECT_DENY, SECURITY_EVIDENCE_KCALL_ALLOW, SECURITY_EVIDENCE_KCALL_DENY,
        SECURITY_EXECUTION_EVIDENCE_MAGIC, SECURITY_EXECUTION_EVIDENCE_V1_SIZE, SECURITY_EXECUTION_EVIDENCE_VERSION,
        SecurityExecutionEvidenceV1,
    },
};

const FLAGS: u32 = 3;
const CLOCK: u32 = 4;
const CALL_ENTER_ORDINAL: u32 = 5;
const MEMORY_VIEW_PUBLISH_ORDINAL: u32 = 6;
const KCALL_REQUEST_ORDINAL: u32 = 7;
const HANDLER_ENTER_ORDINAL: u32 = 8;
const TX_EFFECT_CHECK_ORDINAL: u32 = 9;
const EFFECT_STAGE_ORDINAL: u32 = 10;
const CALL_ENTER_COUNT: u32 = 11;
const KCALL_REQUEST_COUNT: u32 = 12;
const TX_EFFECT_CHECK_COUNT: u32 = 13;
const DENY_COUNT: u32 = 14;
const LAST_KCALL_ID: u32 = 15;
const LAST_FRAME_ID: u32 = 16;
const LAST_CONTRACT_HANDLE: u32 = 17;
const LAST_ENTRY_ID: u32 = 18;
const CONTEXT_DIGEST: u32 = 19;
const WORD_COUNT: u32 = (SECURITY_EXECUTION_EVIDENCE_V1_SIZE / 4) as u32;

#[inline(always)]
fn word_address(index: u32) -> u32 {
    SecurityExecutionEvidenceV1::metadata_page_address().wrapping_add(index.wrapping_mul(4))
}

#[inline(always)]
fn read_word(index: u32) -> u32 {
    gkostd::mm::guest::read_u32(word_address(index))
}

#[inline(always)]
fn write_word(index: u32, value: u32) {
    gkostd::mm::guest::write_u32(word_address(index), value)
}

#[inline(always)]
fn tick() -> u32 {
    let next = read_word(CLOCK).saturating_add(1);
    write_word(CLOCK, next);
    next
}

#[inline(always)]
fn increment(index: u32) {
    write_word(index, read_word(index).saturating_add(1));
}

#[inline(always)]
fn set_flag(flag: u32) {
    write_word(FLAGS, read_word(FLAGS) | flag);
}

#[inline(always)]
fn fold_word(hash: u32, word: u32) -> u32 {
    hash.rotate_left(5) ^ word.wrapping_mul(0x9e37_79b1)
}

pub fn init() {
    let mut index = 0;
    while index < WORD_COUNT {
        write_word(index, 0);
        index += 1;
    }
    write_word(0, SECURITY_EXECUTION_EVIDENCE_MAGIC);
    write_word(1, SECURITY_EXECUTION_EVIDENCE_VERSION);
    write_word(2, SECURITY_EXECUTION_EVIDENCE_V1_SIZE as u32);
    write_word(LAST_FRAME_ID, FRAME_ID_NONE);
    write_word(LAST_CONTRACT_HANDLE, u32::MAX);
    write_word(LAST_ENTRY_ID, u32::MAX);
}

#[inline(never)]
pub fn call_enter_begin(frame_id: u32, contract_handle: u32, entry_id: u32) {
    write_word(CALL_ENTER_ORDINAL, tick());
    increment(CALL_ENTER_COUNT);
    write_word(LAST_FRAME_ID, frame_id);
    write_word(LAST_CONTRACT_HANDLE, contract_handle);
    write_word(LAST_ENTRY_ID, entry_id);
    let hash = fold_word(0x811c_9dc5, frame_id);
    let hash = fold_word(hash, contract_handle);
    write_word(CONTEXT_DIGEST, fold_word(hash, entry_id));
}

/// Diagnostic checkpoint for validation without a CALL_ENTER facts consumer.
/// The actual decision and authority publication are observed separately.
#[inline(never)]
pub fn root_validation_begin(contract_handle: u32, entry_id: u32) {
    core::hint::black_box((contract_handle, entry_id));
}

#[inline(never)]
pub fn call_enter_end(allowed: bool) {
    if allowed {
        set_flag(SECURITY_EVIDENCE_CALL_ENTER_ALLOW);
    } else {
        increment(DENY_COUNT);
        set_flag(SECURITY_EVIDENCE_CALL_ENTER_DENY);
    }
}

#[inline(never)]
pub fn memory_view_published() {
    write_word(MEMORY_VIEW_PUBLISH_ORDINAL, tick());
}

#[inline(never)]
pub fn kcall_request_begin(kcall_id: u32, frame_id: u32, contract_handle: u32, entry_id: u32) {
    write_word(KCALL_REQUEST_ORDINAL, tick());
    increment(KCALL_REQUEST_COUNT);
    write_word(LAST_KCALL_ID, kcall_id);
    write_word(LAST_FRAME_ID, frame_id);
    write_word(LAST_CONTRACT_HANDLE, contract_handle);
    write_word(LAST_ENTRY_ID, entry_id);
    let hash = fold_word(0x811c_9dc5, kcall_id);
    let hash = fold_word(hash, frame_id);
    let hash = fold_word(hash, contract_handle);
    write_word(CONTEXT_DIGEST, fold_word(hash, entry_id));
}

#[inline(never)]
pub fn kcall_request_end(allowed: bool) {
    if allowed {
        set_flag(SECURITY_EVIDENCE_KCALL_ALLOW);
    } else {
        increment(DENY_COUNT);
        set_flag(SECURITY_EVIDENCE_KCALL_DENY);
    }
}

#[inline(never)]
pub fn handler_enter() {
    write_word(HANDLER_ENTER_ORDINAL, tick());
}

#[inline(never)]
pub fn effect_check_begin(material_ptr: u32, material_len: u32) {
    write_word(TX_EFFECT_CHECK_ORDINAL, tick());
    increment(TX_EFFECT_CHECK_COUNT);
    let hash = fold_word(0x811c_9dc5, material_ptr);
    write_word(CONTEXT_DIGEST, fold_word(hash, material_len));
}

#[inline(never)]
pub fn effect_check_end(allowed: bool) {
    if allowed {
        set_flag(SECURITY_EVIDENCE_EFFECT_ALLOW);
    } else {
        increment(DENY_COUNT);
        set_flag(SECURITY_EVIDENCE_EFFECT_DENY);
    }
}

#[inline(never)]
pub fn effect_stage() {
    write_word(EFFECT_STAGE_ORDINAL, tick());
}
