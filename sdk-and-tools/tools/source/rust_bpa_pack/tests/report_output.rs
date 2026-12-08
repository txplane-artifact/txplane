//! CLI-level safety checks use private, deliberately invalid fixtures. A bad
//! artifact must not bypass output protection or leave a reusable PASS report.
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::{json, Value};

const COMMANDS: [&str; 2] = ["verify-composition", "verify-capacity-handoff"];
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    command: &'static str,
    inputs: Vec<&'static str>,
}

impl Fixture {
    fn new(command: &'static str) -> Self {
        // create_dir is exclusive; never adopt or clean an existing directory.
        let root = loop {
            let path = std::env::temp_dir().join(format!(
                "txplane-report-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create fixture: {e}"),
            }
        };
        let (plan, inputs) = if command == "verify-composition" {
            (
                json!({
                    "schema": 99,
                    "governance": {"bpa":"gov.bpa", "member":"gov", "entry":"extend_security_module"},
                    "businesses": {"business":{"bpa":"business.bpa", "member":"business"}},
                    "security": {"guard": {"txar":"guard.txar", "module_id":2401,
                        "hook_mask":1, "error_codes":[], "configuration":"u32_range",
                        "contract_selectable":true, "activate_at_height":10, "kcall_bindings":[]}},
                    "scenarios":[]
                }),
                vec!["plan.json", "gov.bpa", "business.bpa", "guard.txar"],
            )
        } else {
            (
                json!({"schema":99,"scope":"capacity-contract-handoff", "scenarios":[{
                    "id":"members-at-limit", "bpa":"members.bpa", "root_member":"root",
                    "function":"run", "parameters":[], "expected_members":["root"],
                    "expected_entry_count":1, "expected_domain_count":1, "expected_outcome":"accept",
                    "required_absent_members":[], "required_group_only_members":[]
                }]}),
                vec!["plan.json", "members.bpa"],
            )
        };
        fs::write(root.join("plan.json"), serde_json::to_vec(&plan).unwrap()).unwrap();
        for name in &inputs[1..] {
            fs::write(root.join(name), b"private artifact sentinel").unwrap();
        }
        Self {
            root,
            command,
            inputs,
        }
    }

    fn run(&self, report: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rust_bpa_pack"))
            .current_dir(&self.root)
            .args([self.command, "--input", "plan.json", "--report"])
            .arg(report)
            .output()
            .unwrap()
    }

    fn reject(&self, report: &Path, diagnostic: &str) {
        let before: Vec<_> = self
            .inputs
            .iter()
            .map(|p| fs::read(self.root.join(p)).ok())
            .collect();
        let output = self.run(report);
        assert!(!output.status.success(), "unexpected success");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(diagnostic),
            "expected {diagnostic}: {stderr}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("PASS"));
        for (path, bytes) in self.inputs.iter().zip(before) {
            assert_eq!(
                fs::read(self.root.join(path)).ok(),
                bytes,
                "input changed: {path}"
            );
        }
        assert!(fs::read_dir(&self.root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".txplane-report-")
        }));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn rejects_configuration_and_every_referenced_artifact_before_verification() {
    for command in COMMANDS {
        let f = Fixture::new(command);
        fs::create_dir(f.root.join("child")).unwrap();
        for input in &f.inputs {
            for path in [
                PathBuf::from(input),
                f.root.join(input),
                PathBuf::from("child/..").join(input),
            ] {
                f.reject(&path, "report cannot overwrite");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_hardlinks_and_parent_directory_aliases() {
    use std::os::unix::fs::symlink;
    for command in COMMANDS {
        let f = Fixture::new(command);
        symlink(&f.root, f.root.join("alias-dir")).unwrap();
        fs::create_dir_all(f.root.join("nested/child")).unwrap();
        symlink("nested/child", f.root.join("jump")).unwrap();
        f.reject(Path::new("jump/../../plan.json"), "report cannot overwrite");
        for (index, input) in f.inputs.iter().enumerate() {
            let sym = f.root.join(format!("sym-{index}"));
            symlink(input, &sym).unwrap();
            f.reject(&sym, "must not be a symlink");
            f.reject(
                &PathBuf::from("alias-dir").join(input),
                "report cannot overwrite",
            );
            let hard = f.root.join(format!("hard-{index}"));
            fs::hard_link(f.root.join(input), &hard).unwrap();
            f.reject(&hard, "must not be a hard link");
        }
        symlink("not-created.json", f.root.join("dangling")).unwrap();
        f.reject(Path::new("dangling"), "must not be a symlink");
        assert!(!f.root.join("not-created.json").exists());
    }
}

#[test]
fn missing_referenced_artifact_cannot_be_created_as_a_failure_report() {
    for command in COMMANDS {
        let f = Fixture::new(command);
        let artifact = f.inputs[1];
        fs::remove_file(f.root.join(artifact)).unwrap();
        f.reject(Path::new(artifact), "report cannot overwrite");
        assert!(!f.root.join(artifact).exists());
    }
}

#[test]
fn failed_validation_replaces_stale_pass_without_claiming_execution() {
    for command in COMMANDS {
        let f = Fixture::new(command);
        // Bare filenames must work, too; Path::parent() yields an empty path.
        let report = f.root.join("report.json");
        fs::write(&report, br#"{"artifact_validation":"PASS"}"#).unwrap();
        f.reject(Path::new("report.json"), "unsupported");
        let first = fs::read(&report).unwrap();
        let value: Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(value["artifact_validation"], "FAIL");
        assert_eq!(value["chain_execution"], "NOT_RUN");
        assert_eq!(value["chain_admission"], "NOT_RUN");
        f.reject(Path::new("report.json"), "unsupported");
        assert_eq!(fs::read(&report).unwrap(), first);
        f.reject(Path::new("nested/report.json"), "unsupported");
        assert_eq!(fs::read(f.root.join("nested/report.json")).unwrap(), first);
    }
}

#[test]
fn undecodable_manifest_preserves_unknown_inputs_and_explains_no_report_update() {
    for command in COMMANDS {
        let f = Fixture::new(command);
        fs::write(f.root.join("plan.json"), b"{truncated").unwrap();
        f.reject(Path::new(f.inputs[1]), "report not updated");
        f.reject(Path::new("new-report.json"), "report not updated");
        assert!(!f.root.join("new-report.json").exists());
        fs::remove_file(f.root.join("plan.json")).unwrap();
        f.reject(Path::new("new-report.json"), "report not updated");
        assert!(!f.root.join("new-report.json").exists());
    }
}

#[test]
fn output_directory_and_invalid_parent_fail_without_pass() {
    for command in COMMANDS {
        let f = Fixture::new(command);
        fs::create_dir(f.root.join("directory")).unwrap();
        f.reject(Path::new("directory"), "must be a regular file");
        fs::write(f.root.join("parent-is-file"), b"unchanged").unwrap();
        let result = f.run(Path::new("parent-is-file/report.json"));
        assert!(!result.status.success());
        assert!(!String::from_utf8_lossy(&result.stdout).contains("PASS"));
        assert_eq!(
            fs::read(f.root.join("parent-is-file")).unwrap(),
            b"unchanged"
        );
    }
}

#[cfg(unix)]
#[test]
fn readonly_report_is_not_replaced_via_directory_write_permission() {
    use std::os::unix::fs::PermissionsExt;
    for command in COMMANDS {
        let f = Fixture::new(command);
        let report = f.root.join("report.json");
        fs::write(&report, b"previous report").unwrap();
        fs::set_permissions(&report, fs::Permissions::from_mode(0o444)).unwrap();
        f.reject(Path::new("report.json"), "report output is read-only");
        assert_eq!(fs::read(&report).unwrap(), b"previous report");
    }
}
