//! Minimal readonly ELF for static admission/codec tests; never executed.
pub fn kernel_elf() -> Vec<u8> {
    let note = &txplane_abi::configuration::EXECUTION_CONFIG_NOTE;
    let mut elf = vec![0; 128 + note.len()];
    elf[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    for (offset, value) in [(16, 2u16), (18, 243), (40, 52), (42, 32), (44, 1)] {
        elf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (offset, value) in [
        (20, 1u32),
        (28, 52),
        (52, 1),
        (56, 128),
        (60, 0xfc001000),
        (68, note.len() as u32),
        (72, note.len() as u32),
        (76, 4),
    ] {
        elf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    elf[128..].copy_from_slice(note);
    elf
}
