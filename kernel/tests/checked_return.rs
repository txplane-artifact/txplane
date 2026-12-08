//! Host harness for the production handoff, with observable ABI/frame providers.
extern crate self as kernel_abi;
pub mod gate {
    pub type FrameID = u32;
}
use std::cell::Cell;
thread_local! {
    static SLOT: Cell<u32> = const { Cell::new(1) };
    static FRAME: Cell<u32> = const { Cell::new(42) };
    static CHECKS: Cell<u32> = const { Cell::new(0) };
}
mod frame_table {
    pub fn slot_frame(_: u32) -> u32 {
        super::FRAME.get()
    }
}
mod pmp {
    pub fn current_active_pid() -> u32 {
        super::SLOT.get()
    }
}
mod entry_abi {
    #[derive(Debug, PartialEq)]
    pub enum EntryAbiError {
        Length,
        MissingFrame,
    }
    #[derive(Debug, PartialEq)]
    pub struct RuntimeEntryPlan(pub u32);
    pub fn check_return_on_slot(_: u32, len: u32) -> Result<RuntimeEntryPlan, EntryAbiError> {
        super::CHECKS.set(super::CHECKS.get() + 1);
        if super::FRAME.get() == 0 {
            Err(EntryAbiError::MissingFrame)
        } else if len != 4 {
            Err(EntryAbiError::Length)
        } else {
            Ok(RuntimeEntryPlan(7))
        }
    }
}
#[path = "../src/syscall/checked_return.rs"]
mod checked_return;

#[test]
fn consumes_exact_payload_after_one_check() {
    let checked = checked_return::CheckedReturn::check(1, 0x1000, 4).unwrap();
    assert_eq!(checked.consume(), Some((1, 0x1000, 4, entry_abi::RuntimeEntryPlan(7))));
    assert_eq!(CHECKS.get(), 1);
}
#[test]
fn rejects_invalid_abi_without_proof() {
    assert!(matches!(
        checked_return::CheckedReturn::check(1, 0x1000, 8),
        Err(entry_abi::EntryAbiError::Length)
    ));
    assert_eq!(CHECKS.get(), 1);
}
#[test]
fn rejects_unbound_frame_without_proof() {
    FRAME.set(0);
    assert!(matches!(
        checked_return::CheckedReturn::check(1, 0x1000, 4),
        Err(entry_abi::EntryAbiError::MissingFrame)
    ));
}
#[test]
fn rejects_context_change_before_consumption() {
    let checked = checked_return::CheckedReturn::check(1, 0x1000, 4).unwrap();
    SLOT.set(2);
    assert_eq!(checked.consume(), None);
}
#[test]
fn rejects_slot_reuse_before_consumption() {
    let checked = checked_return::CheckedReturn::check(1, 0x1000, 4).unwrap();
    FRAME.set(43);
    assert_eq!(checked.consume(), None);
}
