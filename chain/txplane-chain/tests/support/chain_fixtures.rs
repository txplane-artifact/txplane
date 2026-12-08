use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

/// Acceptance runs supply their recorded build directory. Standalone Cargo tests
/// assemble the same sources once on first use, under Cargo's test output tree.
pub fn read_asset(name: &str) -> Vec<u8> {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| {
        if let Some(dir) = std::env::var_os("TXPLANE_CHAIN_FIXTURE_DIR") {
            return PathBuf::from(dir);
        }
        let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("chain-fixtures");
        let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts");
        for script in ["build-security-hooks.sh", "build-kcall-handler.sh"] {
            let status = Command::new("bash")
                .arg(scripts.join(script))
                .arg(&out)
                .status()
                .expect("start chain fixture builder");
            assert!(status.success(), "{script} failed: {status}");
        }
        out
    });
    let path = dir.join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}
