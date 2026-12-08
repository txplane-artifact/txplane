//! Initial guest stack + auxv for the prelink entry.
//!
//! musl-style layout at `sp` (low to high): `argc`, `argv[]` + NULL, `envp[]` +
//! NULL, then auxv pairs terminated by `AT_NULL`. The ABI parallel image is
//! advertised through the custom `AT_ABI_*` tags so the guest can find it
//! without hard-coding [`super::abi::ABI_RESERVATION_BASE`].

use crate::core::guest_memory::GuestMemory;
use crate::core::vm_state::VMState;

use super::PrelinkedRunError;

/// Top of the guest stack (exclusive); the stack grows down from here.
pub const STACK_TOP: u32 = 0x6FF0_0000;

pub const AT_NULL: u32 = 0;
pub const AT_ABI_BASE: u32 = 0x7000_0001;
pub const AT_ABI_SIZE: u32 = 0x7000_0002;
pub const AT_ABI_VERSION: u32 = 0x7000_0003;
pub const AT_ABI_FLAGS: u32 = 0x7000_0004;

/// ABI image coordinates published through auxv; all zero when the gate is off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AbiAuxv {
    pub base: u32,
    pub size: u32,
    pub version: u32,
    pub flags: u32,
}

/// Write `argc`/`argv`/`envp`/auxv at the top of the stack and return the new `sp`.
///
/// `argv` is empty on this path: command-line words are an ND-input concern, not a
/// stack one.
pub fn build_stack(state: &mut VMState, auxv: AbiAuxv) -> Result<u32, PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::build_stack")
        .map_err(PrelinkedRunError::Memory)?;
    let entries: [(u32, u32); 5] = [
        (AT_ABI_BASE, auxv.base),
        (AT_ABI_SIZE, auxv.size),
        (AT_ABI_VERSION, auxv.version),
        (AT_ABI_FLAGS, auxv.flags),
        (AT_NULL, 0),
    ];

    // argc + argv NULL + envp NULL + auxv pairs.
    let words = 3 + entries.len() * 2;
    let bytes = (words as u32).wrapping_mul(4);
    let sp = (STACK_TOP.wrapping_sub(bytes)) & !0xF;

    let mut cursor = sp;
    let mut push = |state: &mut VMState, value: u32| -> Result<(), PrelinkedRunError> {
        state.store_word(cursor, value).map_err(|e| {
            PrelinkedRunError::Memory(format!("stack write at 0x{cursor:08X}: {e}"))
        })?;
        cursor = cursor.wrapping_add(4);
        Ok(())
    };

    push(state, 0)?; // argc
    push(state, 0)?; // argv terminator
    push(state, 0)?; // envp terminator
    for (tag, value) in entries {
        push(state, tag)?;
        push(state, value)?;
    }

    Ok(sp)
}

/// Read back the auxv values written by [`build_stack`] (host-side check / tests).
pub fn read_auxv(memory: &GuestMemory, sp: u32) -> Result<AbiAuxv, PrelinkedRunError> {
    let mut auxv = AbiAuxv::default();
    let mut cursor = sp.wrapping_add(12); // skip argc + argv NULL + envp NULL
    loop {
        let tag = memory
            .load_word(cursor)
            .map_err(|e| PrelinkedRunError::Memory(format!("auxv read at 0x{cursor:08X}: {e}")))?;
        let value = memory
            .load_word(cursor.wrapping_add(4))
            .map_err(|e| PrelinkedRunError::Memory(format!("auxv read at 0x{cursor:08X}: {e}")))?;
        match tag {
            AT_NULL => break,
            AT_ABI_BASE => auxv.base = value,
            AT_ABI_SIZE => auxv.size = value,
            AT_ABI_VERSION => auxv.version = value,
            AT_ABI_FLAGS => auxv.flags = value,
            _ => {}
        }
        cursor = cursor.wrapping_add(8);
    }
    Ok(auxv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_is_16_byte_aligned_below_top() {
        let mut state = VMState::new(1usize << 32);
        let sp = build_stack(&mut state, AbiAuxv::default()).unwrap();
        assert_eq!(sp & 0xF, 0);
        assert!(sp < STACK_TOP);
    }

    #[test]
    fn auxv_roundtrip() {
        let mut state = VMState::new(1usize << 32);
        let auxv = AbiAuxv {
            base: 0x0100_0000,
            size: 0x2000,
            version: 1,
            flags: 1,
        };
        let sp = build_stack(&mut state, auxv).unwrap();

        assert_eq!(state.load_word(sp).unwrap(), 0, "argc");
        assert_eq!(state.load_word(sp + 4).unwrap(), 0, "argv NULL");
        assert_eq!(state.load_word(sp + 8).unwrap(), 0, "envp NULL");
        assert_eq!(read_auxv(&state.memory, sp).unwrap(), auxv);
    }

    #[test]
    fn gate_off_publishes_zero_abi_fields() {
        let mut state = VMState::new(1usize << 32);
        let sp = build_stack(&mut state, AbiAuxv::default()).unwrap();
        assert_eq!(read_auxv(&state.memory, sp).unwrap(), AbiAuxv::default());
    }
}
