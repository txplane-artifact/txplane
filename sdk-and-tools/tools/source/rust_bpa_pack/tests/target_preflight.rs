use serde_json::{json, Value};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new(ty: &str) -> Self {
        let root = loop {
            let path = std::env::temp_dir().join(format!(
                "txplane-target-preflight-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        };
        fs::create_dir(root.join("out")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"business\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let manifest = json!({"schema":1, "package":"business", "manifest":{
            "schema":1,"member":"business","member_index":0,"domain_id":1,"heap_size":65536,"stack_size":65536,"instruction_budget":100000,"entries":[{"name":"run","entry_id":0,
                "rva_symbol":"run","parameters":[ty,ty,ty,ty],"returns":["u32"]}]
        }});
        let abi = json!([{"self_module_handle_idx":0,"module_handles":[{"name":0}],"identifiers":["business"],
            "metadata":[{"key":txplane_artifact::CONTRACT_MANIFEST_METADATA_KEY,
                "value":serde_json::to_vec(&manifest).unwrap()}]}]);
        fs::write(
            root.join("out/package.abi"),
            serde_json::to_vec(&abi).unwrap(),
        )
        .unwrap();
        Self(root)
    }
    fn run(&self, target: bool) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rust_bpa_pack"));
        cmd.arg("check-module").arg(&self.0).arg("--abi-only");
        if target {
            cmd.args(["--target-profile", "stable-v1"]);
        }
        cmd.output().unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn target_checks_are_explicit_and_keep_generic_format_compatibility() {
    let f = Fixture::new("u64");
    assert!(f.run(false).status.success());
    let rejected = f.run(true);
    assert!(!rejected.status.success());
    let error = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        error.contains("business::run") && error.contains("u64"),
        "{error}"
    );
    let valid = Fixture::new("u32");
    let accepted = valid.run(true);
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    let output = String::from_utf8_lossy(&accepted.stdout);
    assert!(
        output.contains("NOT_RUN") && output.contains("REQUIRES_RESOLVED_TRANSACTION"),
        "{output}"
    );
}

#[test]
fn target_check_requires_one_matching_manifest() {
    let f = Fixture::new("u32");
    let original: Value =
        serde_json::from_slice(&fs::read(f.0.join("out/package.abi")).unwrap()).unwrap();
    for metadata in [
        json!([]),
        json!([
            original[0]["metadata"][0].clone(),
            original[0]["metadata"][0].clone()
        ]),
    ] {
        let mut abi = original.clone();
        abi[0]["metadata"] = metadata;
        fs::write(
            f.0.join("out/package.abi"),
            serde_json::to_vec(&abi).unwrap(),
        )
        .unwrap();
        let output = f.run(true);
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("exactly one contract manifest"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn pack_rejects_incompatible_target_before_writing_output() {
    let f = Fixture::new("u64");
    let output = f.0.join("rejected.bpa");
    let result = Command::new(env!("CARGO_BIN_EXE_rust_bpa_pack"))
        .arg("pack")
        .arg("--module")
        .arg(&f.0)
        .arg("--output")
        .arg(&output)
        .args(["--target-profile", "stable-v1"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("business::run"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!output.exists());
}

#[test]
fn bundle_preflight_checks_integrity_before_target_signatures() {
    let f = Fixture::new("u32");
    let input = f.0.join("invalid.bpa");
    fs::write(&input, b"not a BPA").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_rust_bpa_pack"))
        .arg("preflight")
        .arg("--input")
        .arg(&input)
        .args(["--target-profile", "stable-v1"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("unrecognized subcommand"));
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read(input).unwrap(), b"not a BPA");
}

#[test]
fn verify_accepts_explicit_target_and_checks_integrity_first() {
    let f = Fixture::new("u32");
    let input = f.0.join("invalid.bpa");
    fs::write(&input, b"not a BPA").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_rust_bpa_pack"))
        .arg("verify")
        .arg("--input")
        .arg(&input)
        .args(["--target-profile", "stable-v1"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(!error.contains("unexpected argument"), "{error}");
    assert!(result.stdout.is_empty());
}

#[test]
fn bytes256_returns_and_absent_legacy_budget_follow_the_shared_boundary() {
    let f = Fixture::new("bytes256");
    let path = f.0.join("out/package.abi");
    let mut abi: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut metadata: Value = serde_json::from_slice(
        &serde_json::from_value::<Vec<u8>>(abi[0]["metadata"][0]["value"].clone()).unwrap(),
    )
    .unwrap();
    metadata["manifest"]
        .as_object_mut()
        .unwrap()
        .remove("instruction_budget");
    metadata["manifest"]["entries"][0]["parameters"] = json!(vec!["bytes256"; 64]);
    for count in [1, 64, 65] {
        metadata["manifest"]["entries"][0]["returns"] = json!(vec!["bytes256"; count]);
        abi[0]["metadata"][0]["value"] = json!(serde_json::to_vec(&metadata).unwrap());
        fs::write(&path, serde_json::to_vec(&abi).unwrap()).unwrap();
        let output = f.run(true);
        assert_eq!(
            output.status.success(),
            count <= 64,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
