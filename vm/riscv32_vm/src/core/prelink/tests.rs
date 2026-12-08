//! Loader validation independent of retired standalone ABI execution fixtures.
use super::abi::AbiCallInput;
use super::rv32::ECALL;
use super::test_elf::ElfBuilder;
use super::{PrelinkedRunError, parse_libraries, run_prelinked_so_from_memory_with_abi};

const CODE_RVA: u32 = 0x1000;

#[test]
fn empty_library_list_is_rejected() {
    let err =
        run_prelinked_so_from_memory_with_abi(Vec::new(), Vec::new(), AbiCallInput::default())
            .unwrap_err();
    assert!(
        matches!(err, PrelinkedRunError::NoLibraries),
        "unexpected error: {err}"
    );
}

#[test]
fn library_base_above_4gib_is_rejected() {
    let err = parse_libraries(vec![(
        "app.so".to_string(),
        ElfBuilder::new(CODE_RVA).with_code(&[ECALL]).build(),
        1u64 << 33,
    )])
    .unwrap_err();
    assert!(
        matches!(err, PrelinkedRunError::LibraryBaseOutOfRange { .. }),
        "unexpected error: {err}"
    );
}

#[test]
fn non_elf_bytes_are_rejected() {
    let err = parse_libraries(vec![("junk.so".to_string(), vec![0u8; 64], 0)]).unwrap_err();
    assert!(
        matches!(err, PrelinkedRunError::ElfParse { .. }),
        "unexpected error: {err}"
    );
}
