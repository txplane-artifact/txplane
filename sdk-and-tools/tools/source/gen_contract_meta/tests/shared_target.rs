//! Exercise actual subprocess boundaries without invoking a Rust compiler.
#![cfg(unix)]
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

struct Fixture {
    root: PathBuf,
}
impl Fixture {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("meta-shared-{}-{name}", std::process::id()));
        fs::create_dir_all(root.join("a/src")).unwrap();
        fs::create_dir_all(root.join("b/src")).unwrap();
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers=['a','b']\n").unwrap();
        fs::write(root.join("Cargo.lock"), "# fixture\n").unwrap();
        for member in ["a", "b"] {
            fs::write(
                root.join(member).join("Cargo.toml"),
                format!("[package]\nname='{member}'\nversion='0.1.0'\n"),
            )
            .unwrap();
            fs::write(root.join(member).join("src/lib.rs"), "").unwrap();
            fs::create_dir_all(root.join(member).join("out/modules")).unwrap();
            fs::write(root.join(member).join("out/package.abi"), "stale").unwrap();
            fs::write(root.join(member).join("out/package.layouts"), "stale").unwrap();
            fs::write(root.join(member).join("out/modules/stale"), "stale").unwrap();
            fs::write(
                root.join(member).join(format!("out/{member}.so")),
                "keep ELF",
            )
            .unwrap();
        }
        script(
            &root.join("cargo"),
            r#"#!/usr/bin/python3
import json, os, pathlib, subprocess, sys, time
root=pathlib.Path(__file__).parent
if sys.argv[1]=='metadata':
 print(json.dumps({'packages':[{'manifest_path':str(root/m/'Cargo.toml')} for m in ['a','b']]})); sys.exit(0)
with (root/'events').open('a') as f: f.write(sys.argv[1]+' '+str(pathlib.Path.cwd())+'\n')
if sys.argv[1]=='clean': sys.exit(0)
(root/'collect-env.json').write_text(json.dumps({k:v for k,v in os.environ.items() if k.startswith('TXPLANE_RUSTC_')}))
if (root/'selected-rustc').is_symlink():
 env = dict(os.environ, CARGO_PRIMARY_PACKAGE='1', CARGO_MANIFEST_DIR=os.getcwd())
 subprocess.run([env['RUSTC_WRAPPER'],env['RUSTC'],'--crate-name','a','--cfg','cargo_cfg'], env=env, check=True)
assert not pathlib.Path('out/package.abi').exists(), 'stale ABI reached build'
assert not pathlib.Path('out/modules').exists(), 'stale fragments reached build'
(root/'entered').touch()
while (root/'hold').exists(): time.sleep(.01)
print('layout registry incomplete', file=sys.stderr)
sys.exit(42)
"#,
        );
        Self { root }
    }
    fn command(&self, member: &str) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_gen_contract_meta"));
        c.arg("--dir")
            .arg(self.root.join(member))
            .env("PATH", format!("{}:/usr/bin:/bin", self.root.display()))
            .env("GEN_CONTRACT_META_RUSTC", "/bin/true")
            .env("GEN_CONTRACT_META_CARGO", self.root.join("cargo"))
            .env("GEN_CONTRACT_META_NO_INSTALL", "1")
            .env("TXPLANE_BUILD_TOOL_ID", "a".repeat(64))
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .env_remove("CARGO_TARGET_DIR");
        c
    }
    fn shared(&self, member: &str) -> Command {
        let mut c = self.command(member);
        c.arg("--shared-target-dir").arg(self.root.join("shared"));
        c
    }
    fn targets(&self) -> Vec<PathBuf> {
        let mut paths = fs::read_dir(self.root.join("shared"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_dir())
            .collect::<Vec<_>>();
        paths.sort();
        paths
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn script(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}
fn failed(output: Output, expected: &str) {
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(expected),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(Instant::now() < deadline, "timed out: {}", path.display());
        sleep(Duration::from_millis(10));
    }
}

#[test]
fn sharing_is_explicit_and_conflicting_or_unverified_requests_do_not_clean() {
    let f = Fixture::new("opt-in");
    failed(
        f.shared("a")
            .arg("--target-dir")
            .arg("other")
            .output()
            .unwrap(),
        "cannot be used with",
    );
    failed(
        f.shared("a")
            .env_remove("TXPLANE_BUILD_TOOL_ID")
            .output()
            .unwrap(),
        "requires TXPLANE_BUILD_TOOL_ID",
    );
    failed(
        f.shared("a")
            .env("TXPLANE_RUSTC_ABI_COLLECT", "0")
            .output()
            .unwrap(),
        "rejects inherited TXPLANE_RUSTC_ABI_COLLECT",
    );
    failed(
        f.shared("a")
            .env("RUSTC_WRAPPER", "/bin/false")
            .output()
            .unwrap(),
        "cannot be combined",
    );
    assert!(!f.root.join("events").exists());
    failed(
        f.command("a")
            .env_remove("TXPLANE_BUILD_TOOL_ID")
            .output()
            .unwrap(),
        "cargo build failed",
    );
    assert!(!f.root.join("shared").exists());
}

#[test]
fn members_share_dependencies_but_configuration_and_lockfile_changes_partition() {
    let f = Fixture::new("namespace");
    for member in ["a", "b"] {
        failed(f.shared(member).output().unwrap(), "cargo build failed");
    }
    assert_eq!(f.targets().len(), 1);
    for member in ["a", "b"] {
        assert!(!f.root.join(member).join("out/package.abi").exists());
        assert_eq!(
            fs::read_to_string(f.root.join(member).join(format!("out/{member}.so"))).unwrap(),
            "keep ELF"
        );
    }
    failed(
        f.shared("a")
            .arg("--features")
            .arg("different")
            .output()
            .unwrap(),
        "cargo build failed",
    );
    assert_eq!(f.targets().len(), 2);
    fs::write(
        f.root.join("Cargo.lock"),
        "# changed dependency resolution\n",
    )
    .unwrap();
    failed(f.shared("a").output().unwrap(), "cargo build failed");
    assert_eq!(f.targets().len(), 3);
    let events = fs::read_to_string(f.root.join("events")).unwrap();
    assert_eq!(
        events.lines().filter(|s| s.starts_with("clean ")).count(),
        4
    );
}

#[test]
fn different_namespaces_cannot_overlap_output_transaction() {
    let f = Fixture::new("lock");
    fs::write(f.root.join("hold"), "").unwrap();
    let mut first = f
        .shared("a")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&f.root.join("entered"));
    let mut second = f
        .shared("a")
        .args(["--features", "different"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    sleep(Duration::from_millis(150));
    assert!(second.try_wait().unwrap().is_none());
    assert_eq!(
        fs::read_to_string(f.root.join("events"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    // Even after the orchestrator dies, its active Cargo child retains the
    // source lease; a fresh configuration cannot clean underneath that child.
    first.kill().unwrap();
    first.wait().unwrap();
    sleep(Duration::from_millis(100));
    assert!(second.try_wait().unwrap().is_none());
    assert_eq!(
        fs::read_to_string(f.root.join("events"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    fs::remove_file(f.root.join("hold")).unwrap();
    assert!(!second.wait().unwrap().success());
    assert_eq!(
        fs::read_to_string(f.root.join("events"))
            .unwrap()
            .lines()
            .count(),
        4
    );
}

#[test]
fn ordinary_collect_preserves_relative_tool_alias_and_external_wrapper() {
    let f = Fixture::new("tool-alias");
    let alias = f.root.join("selected-rustc");
    let real = f.root.join("multicall");
    script(&real, r#"#!/usr/bin/python3
import json, os, pathlib, sys
if sys.argv[1] == '-vV': print('rustc 1.96.1-nightly')
else:
 pathlib.Path('compiler.json').write_text(json.dumps([sys.argv, os.environ['RUSTC'], os.environ['PRESERVED_WRAPPER']]))
"#);
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let wrapper = f.root.join("external-wrapper");
    script(&wrapper, "#!/bin/sh\nexport PRESERVED_WRAPPER=1\nexec \"$@\"\n");
    failed(
        f.command("a")
            .current_dir(&f.root)
            .env("GEN_CONTRACT_META_RUSTC", "selected-rustc")
            .env("GEN_CONTRACT_META_CARGO", "cargo")
            .env("RUSTC_WRAPPER", &wrapper)
            .output()
            .unwrap(),
        "cargo build failed",
    );
    let actual: serde_json::Value =
        serde_json::from_slice(&fs::read(f.root.join("a/compiler.json")).unwrap()).unwrap();
    assert_eq!(actual, serde_json::json!([
        [alias, "--crate-name", "a", "--cfg", "cargo_cfg", "-Ztrim-diagnostic-paths=no"],
        alias, "1"
    ]));
}

#[test]
fn collector_supplies_controls_for_manifest_and_explicit_collection() {
    let f = Fixture::new("compiler-controls");
    for explicit in [true, false] {
        if !explicit {
            fs::write(f.root.join("a/Cargo.toml"), "[package]\nname='a'\nversion='0.1.0'\n[package.metadata.txplane]\ncollect=true\n").unwrap();
        }
        failed(f.command("a").output().unwrap(), "cargo build failed");
        let env: serde_json::Value =
            serde_json::from_slice(&fs::read(f.root.join("collect-env.json")).unwrap()).unwrap();
        let out = f.root.join("a/out");
        let get = |key: &str| env[format!("TXPLANE_RUSTC_{key}")].as_str();
        assert_eq!(get("COLLECT_ONLY"), Some("1"));
        assert_eq!(get("LAYOUT_BIN"), Some("a"));
        assert_eq!(get("TARGET_CRATE"), explicit.then_some("a"));
        for key in ["ABI_OUT", "LAYOUT_OUT"] {
            assert_eq!(get(key), if explicit { out.to_str() } else { None });
        }
        for key in ["ABI_COLLECT", "LAYOUT_COLLECT", "ABI_COMPILE", "ABI_EMIT_PACKAGE", "LAYOUT_EMIT"] {
            assert_eq!(get(key), explicit.then_some("1"));
        }
    }
}

#[test]
fn wrapper_isolates_dependency_and_probe_environment_and_preserves_compiler_status() {
    let f = Fixture::new("wrapper");
    let compiler = f.root.join("compiler");
    script(&compiler, "#!/usr/bin/python3\nimport os,sys,json\nprint(json.dumps({'env':{k:v for k,v in os.environ.items() if k.startswith('TXPLANE_RUSTC_')},'args':sys.argv[1:]}))\nsys.exit(37)\n");
    let run = |shared: bool, primary: bool, manifest: &str, crate_name: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_gen_contract_meta"));
        if shared {
            c.arg(&compiler);
        }
        c.args(["--crate-name", crate_name, "argument with spaces"])
            .env("TXPLANE_META_INTERNAL_WRAPPER", if shared { "1" } else { "rustc" })
            .env("TXPLANE_META_INTERNAL_PRIMARY_DIR", f.root.join("a"))
            .env("TXPLANE_META_INTERNAL_COMPILER", &compiler)
            .env("CARGO_MANIFEST_DIR", f.root.join(manifest))
            .env("TXPLANE_RUSTC_ABI_COLLECT", "0")
            .env("TXPLANE_RUSTC_LAYOUT_COLLECT", "1")
            .env("TXPLANE_RUSTC_TARGET_CRATE", "a")
            .env("TXPLANE_RUSTC_LAYOUT_BIN", "a")
            .env_remove("CARGO_PRIMARY_PACKAGE");
        if primary {
            c.env("CARGO_PRIMARY_PACKAGE", "1");
        }
        let out = c.output().unwrap();
        assert_eq!(out.status.code(), Some(37));
        let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(value["args"][2], "argument with spaces");
        value
    };
    for value in [
        run(true, false, "a", "a"),
        run(true, true, "b", "a"),
        run(true, true, "a", "build_script_build"),
    ] {
        assert_eq!(
            value["env"],
            serde_json::json!({"TXPLANE_RUSTC_COLLECT_ONLY":"1"})
        );
        assert_eq!(value["args"].as_array().unwrap().len(), 3);
    }
    for shared in [true, false] {
        let primary = run(shared, true, "a", "a");
        assert_eq!(primary["args"][3], "-Ztrim-diagnostic-paths=no");
        assert_eq!(primary["env"]["TXPLANE_RUSTC_ABI_COLLECT"], "0");
        assert_eq!(primary["env"]["TXPLANE_RUSTC_LAYOUT_COLLECT"], "1");
        if shared {
            assert_eq!(primary["env"]["TXPLANE_RUSTC_COLLECT_ONLY"], "1");
        }
    }
}

#[test]
fn corrupt_identity_is_rejected_before_cleaning_or_reusing_outputs() {
    let f = Fixture::new("identity");
    failed(f.shared("a").output().unwrap(), "cargo build failed");
    let before = fs::read(f.root.join("events")).unwrap();
    fs::write(f.targets()[0].join("identity.json"), "{}\n").unwrap();
    fs::write(
        f.root.join("a/out/package.abi"),
        "preserve on rejected request",
    )
    .unwrap();
    failed(f.shared("a").output().unwrap(), "cache identity mismatch");
    assert_eq!(before, fs::read(f.root.join("events")).unwrap());
    assert_eq!(
        fs::read_to_string(f.root.join("a/out/package.abi")).unwrap(),
        "preserve on rejected request"
    );
}
