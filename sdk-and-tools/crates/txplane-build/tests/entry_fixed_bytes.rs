use std::{path::PathBuf, process::Command};
#[test]
fn real_sdk_fixed_byte_encoders_and_entry_decoders_share_the_wire() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/Cargo.toml");
    let target = std::env::temp_dir().join(format!("txplane-entry-bytes-{}", std::process::id()));
    let output = Command::new(env!("CARGO"))
        .args(["run", "--offline", "--locked", "--quiet", "--manifest-path"])
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target)
        .args(["--bin", "entry-bytes-host"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = Command::new(env!("CARGO"))
        .args([
            "rustc",
            "--offline",
            "--locked",
            "--quiet",
            "--manifest-path",
        ])
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target)
        .args(["--bin", "entry-bytes-host", "--", "--cfg", "excess_bytes"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "a 16 KiB + 256 B return must fail at compile time"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("evaluation"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::remove_dir_all(target).unwrap();
}
