use super::*;
use alloc::{vec, vec::Vec};

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn fixture(dynamic: bool) -> Vec<u8> {
    let mut bytes = vec![0; 384];
    bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&243u16.to_le_bytes());
    for (at, value) in [
        (20, 1),
        (28, 52),
        (32, 128),
        (52, 1),
        (56, 256),
        (68, 128),
        (72, 128),
        (76, 4),
        (172, if dynamic { 11 } else { 2 }),
        (184, 256),
        (188, 32),
        (192, 2),
        (204, 16),
        (212, 3),
        (220, 32),
        (224, 288),
        (228, 5),
        (272, 1),
    ] {
        put(&mut bytes, at, value);
    }
    bytes[40..52].copy_from_slice(&[
        52,
        0,
        32,
        0,
        if dynamic { 2 } else { 1 },
        0,
        40,
        0,
        3,
        0,
        0,
        0,
    ]);
    bytes[286..288].copy_from_slice(&0xfff1u16.to_le_bytes());
    bytes[288..293].copy_from_slice(b"\0foo\0");
    if dynamic {
        for (at, value) in [
            (84, 2),
            (88, 304),
            (100, 40),
            (308, 0),
            (312, 5),
            (316, 32),
            (320, 11),
            (324, 16),
            (328, 10),
            (332, 5),
        ] {
            put(&mut bytes, at, value);
        }
        put(&mut bytes, 304, 6);
    }
    bytes
}

#[test]
fn defined_static_dynamic_and_fully_stripped_modules_are_distinct_legal_forms() {
    for dynamic in [false, true] {
        let bytes = fixture(dynamic);
        let summary = verify_module_linkage(&bytes).unwrap();
        assert_eq!(summary.symbol_tables, 1);
        assert_eq!(summary.symbols, 2);
        assert_eq!(summary.dynamic_records, if dynamic { 5 } else { 0 });
    }
    let mut stripped = fixture(false);
    put(&mut stripped, 32, 0);
    stripped[48..50].fill(0);
    assert_eq!(
        verify_module_linkage(&stripped).unwrap(),
        LinkageSummary::default()
    );
    stripped[44] = 2;
    // In the absence of dynamic metadata, extra nondynamic program headers leave the import set empty.
    verify_module_linkage(&stripped).unwrap();
}

#[test]
fn every_symbol_table_rejects_strong_weak_and_nameless_undefined_symbols() {
    for dynamic in [false, true] {
        for binding in [0, 1, 2] {
            for name in [0, 1] {
                let mut bytes = fixture(dynamic);
                bytes[284] = binding << 4;
                bytes[286..288].fill(0);
                put(&mut bytes, 272, name);
                assert_eq!(
                    verify_module_linkage(&bytes),
                    Err(LinkageError::UndefinedSymbol { table: 1, index: 1 })
                );
            }
        }
        for section in [0xfff2u16, 0xffff, 3] {
            let mut bytes = fixture(dynamic);
            bytes[286..288].copy_from_slice(&section.to_le_bytes());
            assert!(matches!(
                verify_module_linkage(&bytes),
                Err(LinkageError::UnsupportedSymbol { .. })
            ));
        }
    }
}

#[test]
fn later_symbol_tables_are_not_hidden_by_an_earlier_valid_table() {
    let mut bytes = fixture(false);
    bytes.resize(544, 0);
    bytes.copy_within(128..248, 384);
    bytes.copy_within(256..288, 344);
    put(&mut bytes, 32, 384);
    bytes[48] = 4;
    for (at, value) in [(508, 2), (520, 344), (524, 32), (528, 2), (540, 16)] {
        put(&mut bytes, at, value);
    }
    assert_eq!(verify_module_linkage(&bytes).unwrap().symbol_tables, 2);
    bytes[374..376].fill(0);
    assert_eq!(
        verify_module_linkage(&bytes),
        Err(LinkageError::UndefinedSymbol { table: 3, index: 1 })
    );
}

#[test]
fn dynamic_symbols_require_the_same_complete_file_backed_tables() {
    for (at, value) in [
        (308, 4),
        (316, 36),
        (324, 8),
        (332, 4),
        (184, 260),
        (224, 292),
        (56, 252),
    ] {
        let mut bytes = fixture(true);
        put(&mut bytes, at, value);
        assert!(verify_module_linkage(&bytes).is_err(), "at={at}");
    }
    let mut bytes = fixture(true);
    put(&mut bytes, 32, 0);
    bytes[48..50].fill(0);
    assert_eq!(
        verify_module_linkage(&bytes),
        Err(LinkageError::DynamicSymbolTable)
    );
    let mut bytes = fixture(true);
    put(&mut bytes, 320, 6); // Reject duplicate descriptions even when their values agree.
    assert_eq!(verify_module_linkage(&bytes), Err(LinkageError::Layout));
}

#[test]
fn dynamic_dependencies_relocations_and_unterminated_tables_fail_closed() {
    for tag in [1, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff] {
        let mut bytes = fixture(true);
        put(&mut bytes, 304, tag);
        assert_eq!(
            verify_module_linkage(&bytes),
            Err(LinkageError::DynamicDependency { tag })
        );
    }
    for tag in [2, 7, 8, 17, 18, 22, 23, 35, 36] {
        let mut bytes = fixture(true);
        put(&mut bytes, 304, tag);
        put(&mut bytes, 308, 1);
        assert_eq!(
            verify_module_linkage(&bytes),
            Err(LinkageError::Relocations)
        );
    }
    let mut bytes = fixture(true);
    put(&mut bytes, 100, 32); // Remove DT_NULL.
    assert_eq!(verify_module_linkage(&bytes), Err(LinkageError::Layout));
    put(&mut bytes, 100, 39);
    assert_eq!(verify_module_linkage(&bytes), Err(LinkageError::Layout));
}

#[test]
fn malformed_geometry_and_resource_exhaustion_never_panic_or_pass() {
    let bytes = fixture(true);
    for length in 0..344 {
        assert!(
            verify_module_linkage(&bytes[..length]).is_err(),
            "length={length}"
        );
    }
    for (at, value) in [
        (28, u32::MAX),
        (32, u32::MAX),
        (188, 31),
        (192, 3),
        (204, 8),
        (228, 0),
        (272, 5),
    ] {
        let mut bad = bytes.clone();
        put(&mut bad, at, value);
        assert!(verify_module_linkage(&bad).is_err(), "at={at}");
    }
    let mut bad = bytes.clone();
    bad[292] = b'x';
    assert!(verify_module_linkage(&bad).is_err());
    let mut bad = bytes.clone();
    put(&mut bad, 188, ((MAX_SYMBOLS + 1) * 16) as u32);
    assert_eq!(verify_module_linkage(&bad), Err(LinkageError::Limit));
    let mut bad = bytes.clone();
    put(&mut bad, 100, ((MAX_DYNAMIC + 1) * 8) as u32);
    assert_eq!(verify_module_linkage(&bad), Err(LinkageError::Limit));
    let mut bad = bytes;
    bad[48..50].copy_from_slice(&((MAX_HEADERS + 1) as u16).to_le_bytes());
    assert_eq!(verify_module_linkage(&bad), Err(LinkageError::Limit));
}
