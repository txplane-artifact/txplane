//! The standard CLI must handle an explicit backend request before reading artifacts.
#![cfg(feature = "riscv32-vm")]

use std::process::Command;

fn rejection(backend: &str) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_txplane-contract-runner"))
        .env("TXPLANE_MEMORY_BACKEND", backend)
        .arg("--unknown-argument")
        .output()
        .expect("launch contract runner");
    assert!(!output.status.success());
    String::from_utf8(output.stderr).expect("UTF-8 diagnostics")
}

#[test]
fn invalid_backend_is_not_ignored_by_the_ordinary_cli() {
    let error = rejection("not-a-backend");
    assert!(error.contains("invalid memory backend"), "{error}");
    assert!(!error.contains("unknown argument"), "{error}");
}

#[test]
fn supported_backend_reaches_argument_validation() {
    let backend = if cfg!(feature = "host-mmu-only") {
        "host-mmu"
    } else {
        "software-mmu"
    };
    assert!(rejection(backend).contains("unknown argument"));
}

#[cfg(any(feature = "software-mmu-only", feature = "host-mmu-only"))]
#[test]
fn single_backend_artifact_rejects_the_other_backend() {
    let backend = if cfg!(feature = "host-mmu-only") {
        "software-mmu"
    } else {
        "host-mmu"
    };
    let error = rejection(backend);
    assert!(!error.contains("unknown argument"), "{error}");
    assert!(error.contains("backend"), "{error}");
}
