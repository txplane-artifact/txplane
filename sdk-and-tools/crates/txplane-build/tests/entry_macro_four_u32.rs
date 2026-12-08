use std::{fs, path::PathBuf, process::Command};

#[test]
fn runtime_macros_decode_scalar_words_and_reject_invalid_shapes() {
    // Let Cargo bind compiler, dependency features and artifacts together.
    // The shared SDK target may contain rlibs from several toolchains; newest
    // mtime is not an identity. The fixture uses the SDK consumer edition 2021
    // and compiles the unchanged runtime macro with the real ABI dependency.
    let output_dir = std::env::temp_dir().join(format!(
        "txplane-entry-macro-four-u32-{}",
        std::process::id()
    ));
    fs::create_dir_all(&output_dir).unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/Cargo.toml");
    let compile = |cfg: Option<&str>| {
        let mut command = Command::new(env!("CARGO"));
        command
            .arg(if cfg.is_some() { "rustc" } else { "run" })
            .args(["--offline", "--locked", "--quiet", "--manifest-path"])
            .arg(&fixture)
            .arg("--target-dir")
            .arg(&output_dir)
            .args(["--bin", "entry-macro-host"]);
        if let Some(cfg) = cfg {
            command.args(["--", "--cfg", cfg]);
        }
        command.output().unwrap()
    };
    let result = compile(None);
    assert!(
        result.status.success(),
        "scalar macro build/dispatch failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    for cfg in ["excess_arguments", "unsupported_type"] {
        let result = compile(Some(cfg));
        assert!(!result.status.success(), "macro must reject {cfg}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(if cfg == "excess_arguments" {
                "entry argument budget exceeded"
            } else {
                "u64: InputValue"
            }),
            "unexpected compiler rejection for {cfg}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    fs::remove_dir_all(output_dir).unwrap();
}
