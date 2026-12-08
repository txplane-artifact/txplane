//! Exercise the CLI through manifest enrichment. Only the external collect
//! compiler is replaced: the fixture supplies its ABI and ELF symbol outputs.

use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use txplane_artifact::{ContractManifestEnvelopeV1, CONTRACT_MANIFEST_METADATA_KEY};

struct Fixture {
    root: PathBuf,
    raw_abi: Vec<u8>,
}

impl Fixture {
    fn new(case: &str, parameters: &[&str], returns: &[&str]) -> Self {
        let root = std::env::temp_dir().join(format!(
            "gen-contract-meta-preflight-{}-{case}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("out")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn run() {}\n").unwrap();
        let raw_abi = serde_json::to_vec(&json!([{
            "function_defs": [{"function": 0, "visibility": "Public", "is_entry": true}],
            "function_handles": [{"name": 0, "parameters": 0, "return_": 1}],
            "identifiers": ["run"],
            "signatures": [parameters, returns],
            "metadata": []
        }]))
        .unwrap();
        fs::write(root.join("fixture.abi"), &raw_abi).unwrap();
        fs::write(root.join("out/probe.so"), entry_symbols_elf()).unwrap();
        let cargo = root.join("collect-cargo");
        fs::write(
            &cargo,
            "#!/bin/sh\nset -eu\ncase \"$1\" in\nclean) exit 0 ;;\nbuild) printf '%s\\n' \"$@\" > collected-args; /bin/cp fixture.abi out/package.abi ;;\n*) exit 99 ;;\nesac\n",
        )
        .unwrap();
        fs::set_permissions(cargo, fs::Permissions::from_mode(0o755)).unwrap();
        Self { root, raw_abi }
    }

    fn run(&self, profile: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gen_contract_meta"));
        command
            .arg("--dir")
            .arg(&self.root)
            .args(["--target", "riscv32im-unknown-linux-musl"])
            .env("GEN_CONTRACT_META_NO_INSTALL", "1")
            .env("GEN_CONTRACT_META_RUSTC", "/bin/true")
            .env("GEN_CONTRACT_META_CARGO", self.root.join("collect-cargo"));
        if let Some(profile) = profile {
            command.args(["--target-profile", profile]);
        }
        command.output().unwrap()
    }

    fn embedded_manifest(&self) -> ContractManifestEnvelopeV1 {
        let modules: Value =
            serde_json::from_slice(&fs::read(self.root.join("out/package.abi")).unwrap()).unwrap();
        let metadata = modules[0]["metadata"].as_array().unwrap();
        let payload = metadata
            .iter()
            .find(|entry| entry["key"] == json!(CONTRACT_MANIFEST_METADATA_KEY))
            .expect("canonical contract manifest was embedded");
        let bytes: Vec<u8> = serde_json::from_value(payload["value"].clone()).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn compiler_crash_after_writing_abi_fails_even_with_layout_diagnostics() {
    let fixture = Fixture::new("ice", &["U32"], &["U32"]);
    fs::write(
        fixture.root.join("collect-cargo"),
        "#!/bin/sh\ncase \"$1\" in clean) exit 0;; esac\n/bin/cp fixture.abi out/package.abi\necho '[txplane-layout-collect] layout registry incomplete' >&2\necho 'error: the compiler unexpectedly panicked' >&2\nexit 101\n",
    )
    .unwrap();
    let result = fixture.run(None);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("cargo build failed"));
    assert_eq!(fs::read(fixture.root.join("out/package.abi")).unwrap(), fixture.raw_abi);
}

#[test]
fn default_collection_preserves_broader_format_types() {
    let fixture = Fixture::new("default", &["U64"], &["U64"]);
    let result = fixture.run(None);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let manifest = fixture.embedded_manifest().manifest;
    assert_eq!(manifest.entries[0].parameters, ["u64"]);
    assert_eq!(manifest.entries[0].returns, ["u64"]);
    assert!(!fs::read_to_string(fixture.root.join("collected-args")).unwrap().contains("txplane_stable_entry"));
}

#[test]
fn explicit_stable_profile_rejects_before_writing_enriched_abi() {
    for (case, parameters, returns) in [
        ("u64", vec!["U64"], vec!["U32"]),
        ("over-128-inputs", vec!["U32"; 129], vec!["U32"]),
        ("over-128-returns", vec!["U32"], vec!["U32"; 129]),
        ("return-u64", vec!["U32"], vec!["U64"]),
    ] {
        let fixture = Fixture::new(case, &parameters, &returns);
        let result = fixture.run(Some("stable-v1"));
        assert!(!result.status.success());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("stable-v1 preflight probe::run"),
            "{stderr}"
        );
        assert_eq!(
            fs::read(fixture.root.join("out/package.abi")).unwrap(),
            fixture.raw_abi,
            "rejected preflight must leave raw collected ABI unchanged"
        );
    }
}

#[test]
fn stable_profile_accepts_four_u32_and_is_separate_from_rustc_target() {
    let fixture = Fixture::new("four", &["U32"; 4], &["U32"; 4]);
    fs::write(
        fixture.root.join("src/lib.rs"),
        "#[entry]\npub fn run(a: u32, b: u32, c: u32, d: u32) -> (u32, u32, u32, u32) { (a, b, c, d) }\ntxplane_runtime::txplane_domain_entry!(module = \"probe\", entries { 0 => run(u32, u32, u32, u32) });\n",
    )
    .unwrap();
    let result = fixture.run(Some("stable-v1"));
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let manifest = fixture.embedded_manifest().manifest;
    assert_eq!(manifest.entries[0].parameters, ["u32"; 4]);
    assert_eq!(manifest.entries[0].returns, ["u32"; 4]);
    let args = fs::read_to_string(fixture.root.join("collected-args")).unwrap();
    let args: Vec<_> = args.lines().collect();
    assert!(args
        .windows(2)
        .any(|pair| pair == ["--target", "riscv32im-unknown-linux-musl"]));
    assert!(!args.contains(&"--target-profile"));
    assert!(args.windows(2).any(|pair| pair[0] == "--config"
        && pair[1].contains("target.\"riscv32im-unknown-linux-musl\".rustflags=")
        && pair[1].contains("--cfg=txplane_stable_entry")));
}

#[test]
fn unknown_target_profile_is_rejected_by_cli() {
    let fixture = Fixture::new("unknown", &["U32"], &[]);
    let result = fixture.run(Some("future"));
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("invalid value") && stderr.contains("stable-v1"),
        "{stderr}"
    );
    assert!(!fixture.root.join("collected-args").exists());
}

#[test]
fn stable_marker_preserves_entry_manifest_without_legacy_code_export() {
    let fixture = Fixture::new("marker", &["U32"], &["U32"]);
    fs::write(fixture.root.join("src/lib.rs"),
        "#[entry]\npub fn run(a: u32) -> u32 { a }\ntxplane_runtime::txplane_domain_entry!(module = \"probe\", entries { 0 => run(u32) });\n").unwrap();
    fs::write(fixture.root.join("out/probe.so"), symbols_elf(true)).unwrap();
    let result = fixture.run(Some("stable-v1"));
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let manifest = fixture.embedded_manifest().manifest;
    assert_eq!(manifest.entries.len(), 1);
    assert_eq!(manifest.entries[0].name, "run");
    assert_eq!(manifest.entries[0].rva_symbol, "__txplane_domain_entry");
    assert_eq!(manifest.entries[0].returns, ["u32"]);

    for mutation in ["version", "function", "size", "address", "dispatcher"] {
        let mut elf = symbols_elf(true);
        let marker = 52 + 4 * 40 + 16;
        match mutation {
            "version" => *elf.last_mut().unwrap() = 2,
            "function" => elf[marker + 12] = 0x12,
            "size" => elf[marker + 8] = 2,
            "address" => elf[marker + 5] = 0xff,
            "dispatcher" => elf[marker + 16 + 14] = 0,
            _ => unreachable!(),
        }
        fs::write(fixture.root.join("out/probe.so"), elf).unwrap();
        let result = fixture.run(Some("stable-v1"));
        assert!(!result.status.success(), "accepted {mutation}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("marker") || stderr.contains("dispatcher"),
            "{stderr}"
        );
    }
}

#[test]
fn explicit_user_target_does_not_silently_skip_system_catalogues() {
    let fixture = Fixture::new("system", &["U64"], &[]);
    fs::write(fixture.root.join("Cargo.toml"),
        "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n[package.metadata.txplane]\ncollect=true\npackage_id='0x1'\n").unwrap();
    let generic = fixture.run(None);
    assert!(
        generic.status.success(),
        "{}",
        String::from_utf8_lossy(&generic.stderr)
    );
    let result = fixture.run(Some("stable-v1"));
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("user contracts"));
    assert_eq!(
        fs::read(fixture.root.join("out/package.abi")).unwrap(),
        fixture.raw_abi
    );
}

/// Minimal ELF32 dynamic symbol table, read by the production metadata parser.
/// This fixture carries symbol identity only and is never executed as a guest.
fn entry_symbols_elf() -> Vec<u8> {
    symbols_elf(false)
}

fn symbols_elf(marker: bool) -> Vec<u8> {
    let names = [
        if marker {
            "__txplane_entry_marker_v1_probe_run"
        } else {
            "entry_probe_run"
        },
        "__txplane_domain_entry",
    ];
    let sections = if marker { 4 } else { 3 };
    let symbols_offset = 52 + sections * 40;
    let symbols_len = (names.len() + 1) * 16;
    let strings_offset = symbols_offset + symbols_len;
    let mut elf = vec![0; strings_offset];
    elf[..6].copy_from_slice(b"\x7fELF\x01\x01");
    elf[32..36].copy_from_slice(&52u32.to_le_bytes());
    elf[46..48].copy_from_slice(&40u16.to_le_bytes());
    elf[48..50].copy_from_slice(&(sections as u16).to_le_bytes());
    let mut strings = vec![0];
    for (index, name) in names.iter().enumerate() {
        let offset = symbols_offset + (index + 1) * 16;
        elf[offset..offset + 4].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        elf[offset + 12] = 0x12; // STB_GLOBAL | STT_FUNC
        elf[offset + 14..offset + 16].copy_from_slice(&1u16.to_le_bytes());
        if marker && index == 0 {
            elf[offset + 4..offset + 8].copy_from_slice(&0x1000u32.to_le_bytes());
            elf[offset + 8..offset + 12].copy_from_slice(&1u32.to_le_bytes());
            elf[offset + 12] = 0x11; // STB_GLOBAL | STT_OBJECT
            elf[offset + 14..offset + 16].copy_from_slice(&3u16.to_le_bytes());
        }
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    for (field, value) in [
        (4, 11),
        (16, symbols_offset as u32),
        (20, symbols_len as u32),
        (24, 2),
        (36, 16),
    ] {
        elf[92 + field..96 + field].copy_from_slice(&value.to_le_bytes());
    }
    for (field, value) in [
        (4, 3),
        (16, strings_offset as u32),
        (20, strings.len() as u32),
    ] {
        elf[132 + field..136 + field].copy_from_slice(&value.to_le_bytes());
    }
    elf.extend_from_slice(&strings);
    if marker {
        for (field, value) in [
            (4, 1u32),
            (8, 2),
            (12, 0x1000),
            (16, elf.len() as u32),
            (20, 1),
        ] {
            elf[172 + field..176 + field].copy_from_slice(&value.to_le_bytes());
        }
        elf.push(1);
    }
    elf
}

#[test]
fn fixed_byte_source_drives_both_directions_without_mutating_collector_types() {
    for (blocks, spelling) in [(1, "[u8; 256]"), (64, "[[u8; 256]; 64]")] {
        let fixture = Fixture::new(&format!("fixed-bytes-{blocks}"), &["U64"], &["U64"]);
        fs::write(fixture.root.join("src/lib.rs"), format!(
            "#[txplane_runtime::entry(module = probe)] fn run(input: &{spelling}) -> {spelling} {{ *input }}\n\
             txplane_runtime::txplane_domain_entry!(module = \"probe\", entries {{ 0 => run({spelling}) }});\n"
        )).unwrap();
        let output = fixture.run(Some("stable-v1"));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let envelope = fixture.embedded_manifest();
        assert_eq!(
            envelope.manifest.entries[0].parameters,
            vec!["bytes256"; blocks]
        );
        assert_eq!(
            envelope.manifest.entries[0].returns,
            vec!["bytes256"; blocks]
        );
        let enriched: Value =
            serde_json::from_slice(&fs::read(fixture.root.join("out/package.abi")).unwrap())
                .unwrap();
        let original: Value = serde_json::from_slice(&fixture.raw_abi).unwrap();
        assert_eq!(enriched[0]["signatures"], original[0]["signatures"]);
        assert_eq!(envelope.manifest.instruction_budget, 0);
    }
}
