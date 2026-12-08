//! Isolated subprocess tests: never mutate the test process's environment.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn acceptance_does_not_install_or_fall_back_to_path_cargo() {
    let root = std::env::temp_dir().join(format!(
        "txplane-toolchain-selection-{}",
        std::process::id()
    ));
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='probe'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn probe() {}\n").unwrap();
    let rustup = root.join("rustup");
    fs::write(
        &rustup,
        "#!/bin/sh\necho 'test: toolchain unavailable' >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&rustup, fs::Permissions::from_mode(0o755)).unwrap();

    let run = |check_only: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gen_contract_meta"));
        command
            .env("PATH", &root)
            .env("GEN_CONTRACT_META_NO_INSTALL", "1")
            .env_remove("GEN_CONTRACT_META_CARGO")
            .env_remove("GEN_CONTRACT_META_RUSTC");
        if check_only {
            command.args(["--check", "--toolchain", "unavailable"]);
        } else {
            command
                .arg("--dir")
                .arg(&root)
                .env("GEN_CONTRACT_META_RUSTC", "/bin/true");
        }
        command.output().unwrap()
    };
    let missing_toolchain = run(true);
    assert!(!missing_toolchain.status.success());
    let stderr = String::from_utf8_lossy(&missing_toolchain.stderr);
    assert!(
        stderr.contains("automatic toolchain installation is disabled"),
        "{stderr}"
    );
    let missing_cargo = run(false);
    assert!(!missing_cargo.status.success());
    let stderr = String::from_utf8_lossy(&missing_cargo.stderr);
    assert!(stderr.contains("PATH fallback is disabled"), "{stderr}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn check_probes_the_explicit_source_build_tools() {
    let root = std::env::temp_dir().join(format!("txplane-source-tools-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let rustc = root.join("rustc");
    let cargo = root.join("cargo");
    for (name, path) in [("rustc", &rustc), ("cargo", &cargo)] {
        fs::write(path, format!("#!/bin/sh\n[ \"$1\" = '-vV' ] || exit 1\necho '{name} 1.96.1-nightly'\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let check = |selected_rustc: &std::path::Path, selected_cargo: Option<&std::path::Path>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gen_contract_meta"));
        command.arg("--check")
            .env("PATH", &root)
            .env("GEN_CONTRACT_META_RUSTC", selected_rustc)
            .env_remove("GEN_CONTRACT_META_CARGO");
        if let Some(path) = selected_cargo {
            command.env("GEN_CONTRACT_META_CARGO", path);
        }
        command.output().unwrap()
    };
    assert!(check(&rustc, None).status.success());
    assert!(check(&rustc, Some(&cargo)).status.success());
    assert!(!check(&root.join("absent"), Some(&cargo)).status.success());
    assert!(!check(&rustc, Some(&rustc)).status.success());
    assert!(!check(&cargo, Some(&cargo)).status.success());
    fs::remove_dir_all(root).unwrap();
}
