use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use txplane_artifact::{ModuleExportArtifactV1, SecurityModuleArtifactManifestV1};
use txplane_kernel_module::artifact::{
    decode_suite4_security_artifact, encode_suite4_security_artifact,
};

const PACK_COMMANDS: [&str; 1] = ["pack"];
const VERIFY_COMMANDS: [&str; 1] = ["verify"];

struct Project(PathBuf);

impl Project {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp");
        fs::create_dir_all(&base).unwrap();
        let path = base.join(format!(
            "txplane-security-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn pack(&self, command: &str, input: &Path, output: &Path, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_txplane-security-pack"))
            .arg(command)
            .arg("--input")
            .arg(input)
            .arg("--output")
            .arg(output)
            .args(["--module-id", "16"])
            .args(extra)
            .output()
            .unwrap()
    }

    fn manifest(&self) -> SecurityModuleArtifactManifestV1 {
        let input = self.write("valid.elf", &elf());
        let output = self.0.join("valid.txar");
        assert_success(&self.pack("pack", &input, &output, &[]));
        decode_suite4_security_artifact(&fs::read(output).unwrap())
            .unwrap()
            .0
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn verify(command: &str, input: &Path) -> Output {
    verify_with(command, input, &[])
}

fn verify_with(command: &str, input: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_txplane-security-pack"))
        .arg(command)
        .arg(input)
        .args(extra)
        .output()
        .unwrap()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_failure(output: &Output, reason: &str) {
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(reason), "expected {reason:?}, got {stderr}");
    assert!(output.stdout.is_empty(), "must not report artifact success");
}

// Minimal ELF32 ET_DYN with one origin-zero RX segment, no relocations.
fn elf() -> Vec<u8> {
    let mut bytes = vec![0; 160];
    bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&243u16.to_le_bytes());
    bytes[40..46].copy_from_slice(&[52, 0, 32, 0, 1, 0]);
    for (offset, value) in [
        (20, 1u32),
        (24, 4),
        (28, 52),
        (52, 1),
        (56, 128),
        (68, 32),
        (72, 32),
        (76, 5),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[132..136].copy_from_slice(&0x00008067u32.to_le_bytes());
    bytes
}

#[test]
fn verifiers_reject_the_other_module_kind() {
    let project = Project::new();
    let input = project.write("module.elf", &elf());
    let security = project.0.join("security.txar");
    let function = project.0.join("function.txar");
    assert_success(&project.pack("pack", &input, &security, &[]));
    assert_success(&project.pack("pack-function", &input, &function, &[]));
    assert_success(&verify("verify", &security));
    assert_success(&verify("verify-function", &function));
    for (command, artifact) in [("verify", &function), ("verify-function", &security)] {
        let before = fs::read(artifact).unwrap();
        let output = verify(command, artifact);
        assert!(!output.status.success(), "wrong module kind must be rejected");
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
        assert_eq!(fs::read(artifact).unwrap(), before);
    }
}

#[test]
fn function_target_static_preflight_rejects_unknown_calls_without_publishing() {
    let p = Project::new();
    let mut image = elf();
    image[132..136].copy_from_slice(&0x00068067u32.to_le_bytes());
    let input = p.write("unknown-call.elf", &image);
    let raw = p.0.join("format-only.txar");
    assert_success(&p.pack("pack-function", &input, &raw, &[]));
    assert_success(&verify("verify-function", &raw));
    let target = ["--target-profile", "stable-v1"];
    assert_failure(
        &verify_with("verify-function", &raw, &target),
        "FUNCTION static preflight",
    );
    let existing = p.write("existing.txar", b"preserve");
    assert_failure(
        &p.pack("pack-function", &input, &existing, &target),
        "FUNCTION static preflight",
    );
    assert_eq!(fs::read(existing).unwrap(), b"preserve");
    let absent = p.0.join("absent.txar");
    assert_failure(
        &p.pack("pack-function", &input, &absent, &target),
        "FUNCTION static preflight",
    );
    assert!(!absent.exists());
}

#[test]
fn security_target_static_preflight_preserves_outputs_on_failure() {
    let p = Project::new();
    let mut image = elf();
    image[132..136].copy_from_slice(&0x00068067u32.to_le_bytes());
    let input = p.write("unknown-security-call.elf", &image);
    let raw = p.0.join("format-security.txar");
    assert_success(&p.pack("pack", &input, &raw, &[]));
    assert_success(&verify("verify", &raw));
    let target = ["--target-profile", "stable-v1"];
    assert_failure(
        &verify_with("verify", &raw, &target),
        "SECURITY static preflight",
    );
    let existing = p.write("security-preserve.txar", b"preserve");
    assert_failure(
        &p.pack("pack", &input, &existing, &target),
        "SECURITY static preflight",
    );
    assert_eq!(fs::read(&existing).unwrap(), b"preserve");
    let absent = p.0.join("missing-dir/absent.txar");
    assert_failure(
        &p.pack("pack", &input, &absent, &target),
        "SECURITY static preflight",
    );
    assert!(!absent.parent().unwrap().exists());

    let valid = p.write("security-valid.elf", &elf());
    let bad_kernel = p.write("not-kernel.elf", b"not an ELF");
    let kernel = bad_kernel.to_str().unwrap();
    assert_failure(
        &p.pack("pack", &valid, &existing, &["--kernel", kernel]),
        "requires --target-profile",
    );
    assert_failure(
        &p.pack(
            "pack",
            &valid,
            &existing,
            &["--target-profile", "stable-v1", "--kernel", kernel],
        ),
        "Kernel ELF",
    );
    assert_eq!(fs::read(existing).unwrap(), b"preserve");
    assert_failure(
        &verify_with("verify", &raw, &["--kernel", kernel]),
        "requires --target-profile",
    );
    assert_failure(
        &verify_with(
            "verify",
            &raw,
            &["--kernel", kernel, "--target-profile", "stable-v1"],
        ),
        "Kernel ELF",
    );
    assert_failure(
        &verify_with("verify", &raw, &["--kernel", kernel, "--kernel", kernel]),
        "usage:",
    );
    let oversized = p.0.join("oversized-kernel.elf");
    fs::File::create(&oversized)
        .unwrap()
        .set_len(u64::from(txplane_abi::support::rv32_verify::MAX_EXECUTABLE_BYTES) + 1)
        .unwrap();
    assert_failure(
        &verify_with(
            "verify",
            &raw,
            &[
                "--target-profile",
                "stable-v1",
                "--kernel",
                oversized.to_str().unwrap(),
            ],
        ),
        "exceeds analysis input limit",
    );
}

#[test]
fn stable_pack_preserves_descriptor_identity_errors_and_round_trip() {
    let p = Project::new();
    let input = p.write("module.elf", &elf());
    let mut artifacts = Vec::new();
    for command in PACK_COMMANDS {
        let output = p.0.join(format!("{command}.txar"));
        assert_success(&p.pack(
            command,
            &input,
            &output,
            &["--error-code", "77", "--error-code", "7"],
        ));
        for verifier in VERIFY_COMMANDS {
            assert_success(&verify(verifier, &output));
        }
        artifacts.push(fs::read(&output).unwrap());
    }
    let (manifest, errors, payload) = decode_suite4_security_artifact(&artifacts[0]).unwrap();
    assert_eq!(errors, [7, 77]);
    assert_eq!(manifest.stack_budget, 1024);
    assert_eq!(manifest.abi_requirement.txplane_abi, (1 << 16) | 7);
    assert_eq!(
        manifest.abi_requirement.hook_abi,
        (1 << 16) | u32::from(txplane_abi::suite::stable_v1::HOOK_VERSION)
    );
    assert_eq!(payload, elf());
    assert_eq!(
        encode_suite4_security_artifact(&manifest, &errors, payload).unwrap(),
        artifacts[0]
    );
}

#[test]
fn both_pack_commands_reject_bad_elf_without_creating_or_overwriting_artifacts() {
    let p = Project::new();
    let mut writable = elf();
    writable[76] = 7;
    let mut bad_entry = elf();
    bad_entry[24] = 32;
    for (bytes, reason) in [
        (elf()[..28].to_vec(), "complete ELF32"),
        (writable, "must not be writable"),
        (bad_entry, "inside executable PT_LOAD"),
    ] {
        let input = p.write("invalid.elf", &bytes);
        for command in PACK_COMMANDS {
            let output = p.0.join(format!("{command}-absent.txar"));
            assert_failure(&p.pack(command, &input, &output, &[]), reason);
            assert!(!output.exists());
            let existing = p.write("existing.txar", b"keep existing artifact");
            assert_failure(&p.pack(command, &input, &existing, &[]), reason);
            assert_eq!(fs::read(existing).unwrap(), b"keep existing artifact");
        }
    }
}

#[test]
fn both_verifiers_check_elf_and_every_export_even_for_wire_valid_artifacts() {
    let p = Project::new();
    let manifest = p.manifest();
    let mut writable = elf();
    writable[76] = 7;
    let mut bad_export = manifest.clone();
    bad_export.exports.push(ModuleExportArtifactV1 {
        export_id: 1,
        entry_offset: 32,
        abi_ref: 0,
        flags: 0,
    });
    for (metadata, payload, reason) in [
        (&manifest, elf()[..28].to_vec(), "complete ELF32"),
        (&manifest, writable, "must not be writable"),
        (&bad_export, elf(), "inside executable PT_LOAD"),
    ] {
        // Wire codecs intentionally do not claim that an ELF is loadable.
        let bytes = encode_suite4_security_artifact(metadata, &[77], &payload).unwrap();
        let input = p.write("wire-only.txar", &bytes);
        for command in VERIFY_COMMANDS {
            assert_failure(&verify(command, &input), reason);
        }
    }
}

#[test]
fn both_pack_commands_reject_zero_and_duplicate_error_codes() {
    let p = Project::new();
    let input = p.write("module.elf", &elf());
    for command in PACK_COMMANDS {
        for errors in [
            vec!["--error-code", "0"],
            vec!["--error-code", "77", "--error-code", "77"],
        ] {
            let output = p.0.join(format!("{command}.txar"));
            assert_failure(
                &p.pack(command, &input, &output, &errors),
                "strictly ascending and non-zero",
            );
            assert!(!output.exists());
        }
    }
}

#[test]
fn target_stack_preflight_is_separate_from_format_verification() {
    let p = Project::new();
    let input = p.write("module.elf", &elf());
    let target = ["--target-profile", "stable-v1"];
    for (packer, verifiers) in [
        ("pack", VERIFY_COMMANDS.as_slice()),
        ("pack-function", ["verify-function"].as_slice()),
    ] {
        for stack in ["1", "1024", "1025", "4096", "4294967295"] {
            let output = p.0.join(format!("{packer}-{stack}.txar"));
            assert_success(&p.pack(packer, &input, &output, &["--stack-budget", stack]));
            for verifier in verifiers {
                assert_success(&verify(verifier, &output));
                let checked = verify_with(verifier, &output, &target);
                if matches!(stack, "1" | "1024") {
                    assert_success(&checked);
                    let stdout = String::from_utf8_lossy(&checked.stdout);
                    assert!(stdout.contains("resource preflight: passed"));
                    assert!(stdout.contains("governance admission not checked"));
                } else {
                    assert_failure(&checked, "stable-v1 resource preflight failed");
                }
            }
        }
        for stack in ["0", "1025", "4294967295"] {
            let output = p.write("unchanged.txar", b"keep existing artifact");
            assert_failure(
                &p.pack(
                    packer,
                    &input,
                    &output,
                    &["--stack-budget", stack, target[0], target[1]],
                ),
                "stable-v1 resource preflight failed",
            );
            assert_eq!(fs::read(&output).unwrap(), b"keep existing artifact");
            let absent = p.0.join(format!("{packer}-{stack}-rejected.txar"));
            assert_failure(
                &p.pack(
                    packer,
                    &input,
                    &absent,
                    &["--stack-budget", stack, target[0], target[1]],
                ),
                "stable-v1 resource preflight failed",
            );
            assert!(!absent.exists());
        }
        let output = p.0.join(format!("{packer}-default.txar"));
        assert_success(&p.pack(packer, &input, &output, &target));
        for verifier in verifiers {
            assert_success(&verify_with(verifier, &output, &target));
            assert_failure(
                &verify_with(verifier, &output, &["--target-profile", "unknown"]),
                "unknown target profile",
            );
        }
        assert_failure(
            &p.pack(packer, &input, &output, &["--target-profile", "unknown"]),
            "unknown target profile",
        );
    }
}

#[test]
fn security_cli_preserves_hcall_requirements_without_claiming_runtime_support() {
    let p = Project::new();
    let input = p.write("module.elf", &elf());
    let mut artifacts = Vec::new();
    for command in PACK_COMMANDS {
        let output = p.0.join(format!("{command}.txar"));
        assert_success(&p.pack(
            command,
            &input,
            &output,
            &[
                "--hcall-id",
                "0x83000002",
                "--hcall-id",
                "0x83000001",
                "--hcall-abi",
                "0x10004",
                "--config-hex",
                "00010203",
                "--error-code",
                "77",
            ],
        ));
        let bytes = fs::read(&output).unwrap();
        let (manifest, errors, _) = decode_suite4_security_artifact(&bytes).unwrap();
        assert_eq!(errors, [77]);
        assert_eq!(manifest.config_bytes, [0, 1, 2, 3]);
        assert_eq!(
            manifest
                .required_hcalls
                .iter()
                .map(|row| (row.hcall_id, row.hcall_abi))
                .collect::<Vec<_>>(),
            [(0x83000001, 0x10004), (0x83000002, 0x10004)]
        );
        for verifier in VERIFY_COMMANDS {
            assert_success(&verify(verifier, &output));
        }
        artifacts.push(bytes);
    }
}

#[test]
fn hcall_declarations_reject_duplicates_zero_abi_and_orphan_abi() {
    let p = Project::new();
    let input = p.write("module.elf", &elf());
    for command in ["pack", "pack-function"] {
        for (extra, reason) in [
            (
                vec!["--hcall-id", "0x83000001", "--hcall-id", "0x83000001"],
                "ascending",
            ),
            (
                vec!["--hcall-id", "0x83000001", "--hcall-abi", "0"],
                "HCALL",
            ),
            (
                vec!["--hcall-abi", "0x10004"],
                "requires at least one --hcall-id",
            ),
        ] {
            let output = p.0.join(format!("{command}-invalid.txar"));
            assert_failure(&p.pack(command, &input, &output, &extra), reason);
            assert!(!output.exists());
        }
    }
}

#[test]
fn retired_commands_and_version_overrides_never_publish_artifacts() {
    let project = Project::new();
    let input = project.write("input.elf", &elf());
    let output = project.write("existing.txar", b"keep-existing");
    for command in ["pack-suite4-security", "pack-suite6-security"] {
        assert_failure(
            &project.pack(command, &input, &output, &[]),
            "unknown command",
        );
        assert_eq!(fs::read(&output).unwrap(), b"keep-existing");
    }
    for command in ["pack", "pack-function"] {
        assert_failure(
            &project.pack(command, &input, &output, &["--abi-version", "65540"]),
            if command == "pack" {
                "SECURITY supports explicit historical ABI3 or borrowed ABI4; --abi-version must be 3 or 4"
            } else {
                "--abi-version"
            },
        );
        assert_eq!(fs::read(&output).unwrap(), b"keep-existing");
    }
}

#[test]
fn target_config_budget_reports_candidates_without_rejecting_publication() {
    let p = Project::new();
    let mut manifest = p.manifest();
    let limit = txplane_abi::suite::stable_v1::execution_profile::PROFILE_MAX_MODULE_CONFIG_BYTES;
    let config_len = limit - 3;
    manifest.config_bytes = vec![7; config_len as usize];
    manifest.config_table = vec![txplane_artifact::ModuleConfigEntryV1 {
        offset: 0,
        length: config_len,
    }];
    let bytes = encode_suite4_security_artifact(&manifest, &[], &elf()).unwrap();
    let path = p.write("large-config.txar", &bytes);
    assert_success(&verify("verify", &path));
    let result = verify_with("verify", &path, &["--target-profile", "stable-v1"]);
    assert_success(&result);
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        stdout.contains("config[0]")
            && stdout.contains(&(limit + 4).to_string())
            && stdout.contains(&limit.to_string())
            && stdout.contains("fits=false"),
        "{stdout}"
    );
}
