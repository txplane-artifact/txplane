use std::path::PathBuf;
use std::process::Command;
#[path = "../../../../scripts/txplane_config/build.rs"]
mod configuration;

fn helper(command: &str) -> String {
    // Cargo may reuse this executable after its original checkout is removed.
    // Resolve the helper from the package running the build script now.
    let script = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR")
            .expect("Cargo provides the current package directory"),
    )
    .join("../../../../scripts/build_tools/txplane-compile-id.py");
    let output = Command::new("python3")
        .arg(script)
        .arg(command)
        .output()
        .expect("run txplane-compile-id.py");
    assert!(
        output.status.success(),
        "compile identity: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("compile identity is UTF-8")
}

fn main() {
    configuration::configure("sdk");
    println!("cargo:rerun-if-env-changed=TXPLANE_DEPEND_COMPILE_ID");
    for file in helper("files").lines() {
        println!("cargo:rerun-if-changed={file}");
    }
    println!(
        "cargo:rustc-env=TXPLANE_DEPEND_COMPILE_ID={}",
        helper("id").trim()
    );
}
