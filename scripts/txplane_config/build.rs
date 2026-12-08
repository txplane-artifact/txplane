// Shared thin Cargo bridge: all interpretation remains in the Python resolver.
use std::{env, path::PathBuf, process::Command};

pub fn configure(component: &str) {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest
        .ancestors()
        .find(|p| p.join("scripts/configure.py").is_file())
        .expect("configuration generator missing from source snapshot");
    let python = env::var_os("TXPLANE_CONFIG_PYTHON").unwrap_or_else(|| "python3".into());
    let output = Command::new(python)
        .arg("-B")
        .arg(root.join("scripts/configure.py"))
        .args(["cargo", "--component", component, "--out-dir"])
        .arg(env::var_os("OUT_DIR").unwrap())
        .output()
        .expect("run configuration generator");
    assert!(
        output.status.success(),
        "configuration preparation: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    print!(
        "{}",
        String::from_utf8(output.stdout).expect("UTF-8 configuration bridge")
    );
}
