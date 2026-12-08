//! Synthetic ELF for deployment/codec tests; never an execution backend.

#[must_use]
pub fn stub_rv32_elf() -> Vec<u8> {
    const ELF_HEADER_SIZE: usize = 52;
    const PROGRAM_HEADER_SIZE: usize = 32;
    const SECTION_HEADER_SIZE: usize = 40;
    const TEXT_OFFSET: usize = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE;
    const SECTION_OFFSET: usize = TEXT_OFFSET + 4;

    let mut bytes = vec![0; SECTION_OFFSET + 2 * SECTION_HEADER_SIZE];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    // ET_DYN, because deployment verification requires it and a fixture that took a
    // different route through the gate would not be testing the gate contracts use.
    bytes[16..18].copy_from_slice(&3_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&0x00F3_u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[24..28].copy_from_slice(&0_u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&(ELF_HEADER_SIZE as u32).to_le_bytes());
    bytes[32..36].copy_from_slice(&(SECTION_OFFSET as u32).to_le_bytes());
    bytes[40..42].copy_from_slice(&52_u16.to_le_bytes());
    bytes[42..44].copy_from_slice(&32_u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&1_u16.to_le_bytes());
    bytes[46..48].copy_from_slice(&40_u16.to_le_bytes());
    bytes[48..50].copy_from_slice(&2_u16.to_le_bytes());
    bytes[52..56].copy_from_slice(&1_u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&(TEXT_OFFSET as u32).to_le_bytes());
    bytes[60..64].copy_from_slice(&0_u32.to_le_bytes());
    bytes[64..68].copy_from_slice(&0_u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&4_u32.to_le_bytes());
    bytes[72..76].copy_from_slice(&4_u32.to_le_bytes());
    bytes[76..80].copy_from_slice(&5_u32.to_le_bytes());
    bytes[80..84].copy_from_slice(&4_u32.to_le_bytes());
    bytes[TEXT_OFFSET..TEXT_OFFSET + 4].copy_from_slice(&0x0000_0073_u32.to_le_bytes());

    // Section 0 is the mandatory null section; section 1 describes executable text.
    let text_section = SECTION_OFFSET + SECTION_HEADER_SIZE;
    bytes[text_section + 8..text_section + 12].copy_from_slice(&4_u32.to_le_bytes());
    bytes[text_section + 12..text_section + 16].copy_from_slice(&0_u32.to_le_bytes());
    bytes[text_section + 16..text_section + 20]
        .copy_from_slice(&(TEXT_OFFSET as u32).to_le_bytes());
    bytes[text_section + 20..text_section + 24].copy_from_slice(&4_u32.to_le_bytes());
    bytes
}
