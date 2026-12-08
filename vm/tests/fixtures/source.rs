//! Source-built RV32 fixtures shared by the chain and VM test targets.

use std::{path::Path, process::Command, sync::OnceLock};

pub fn build(name: &str) -> Vec<u8> {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vm/tests/fixtures/build.py");
    let python = std::env::var_os("TXPLANE_CONFIG_PYTHON").unwrap_or_else(|| "python3".into());
    let output = Command::new(python)
        .arg(script)
        .arg(name)
        .output()
        .expect("launch RV32 fixture builder");
    assert!(
        output.status.success(),
        "building {name} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[allow(dead_code)] // Used by chain unit tests.
pub fn fib_bundle() -> &'static [u8] {
    static BUNDLE: OnceLock<Vec<u8>> = OnceLock::new();
    BUNDLE.get_or_init(|| build("txplane_fib_entry.bpa"))
}

#[allow(dead_code)] // The prelink unit tests only request the library fixtures.
pub fn contract_bytes() -> &'static [u8] {
    static PIC: OnceLock<Vec<u8>> = OnceLock::new();
    PIC.get_or_init(|| build("basic_fibonacci.txplane.elf"))
}
