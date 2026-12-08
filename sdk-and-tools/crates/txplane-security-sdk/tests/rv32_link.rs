//! Opt-in real link test using the maintained T7 v2 toolchain/profile, without
//! building or modifying any contract workspace artifacts.
use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
#[ignore = "requires the T7 v2 pinned Rust toolchain and RV32 musl linker"]
fn typed_guard_slice_equality_links_without_libc() {
    let sdk = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let profile = sdk
        .join("../../../contract-examples/txplane_t7_entryprobe_v2")
        .canonicalize()
        .unwrap();
    let scratch =
        std::env::temp_dir().join(format!("txplane-security-rv32-link-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    let scratch = Scratch(scratch);
    let manifest = scratch.0.join("Cargo.toml");
    fs::write(
        &manifest,
        format!(
            r#"
[package]
name = "security_slice_equality"
version = "0.0.0"
edition = "2021"
[workspace]
[lib]
path = "guard.rs"
crate-type = ["cdylib"]
[dependencies]
txplane-security-sdk = {{ path = {sdk:?} }}
[profile.release]
panic = "abort"
strip = true
opt-level = "z"
lto = true
codegen-units = 1
"#
        ),
    )
    .unwrap();
    fs::write(
        scratch.0.join("guard.rs"),
        include_str!("fixtures/slice_equality.rs"),
    )
    .unwrap();
    let script = profile.join(".platform/txplane-security.ld");
    fs::write(
        scratch.0.join("build.rs"),
        format!(
            "fn main() {{ println!(\"cargo:rustc-link-arg=-T{{}}\", {:?}); }}",
            script.to_str().unwrap()
        ),
    )
    .unwrap();
    let output = Command::new("cargo")
        // Resolve the pinned guest toolchain and .cargo/config.toml here,
        // rather than inheriting the host test runner's Rust toolchain/flags.
        .current_dir(profile.join("security-modules"))
        .env(
            "CARGO_TARGET_RISCV32IM_UNKNOWN_LINUX_MUSL_LINKER",
            sdk.join("../txplane-build/scripts/riscv-linker.sh"),
        )
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("CARGO_TARGET_DIR", scratch.0.join("target"))
        .args(["build", "--offline", "--release", "--manifest-path"])
        .arg(&manifest)
        .arg("--target")
        .arg(profile.join(".platform/riscv32im-unknown-linux-musl.json"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let elf = fs::read(
        scratch
            .0
            .join("target/riscv32im-unknown-linux-musl/release/libsecurity_slice_equality.so"),
    )
    .unwrap();
    assert_eq!(&elf[..7], b"\x7fELF\x01\x01\x01");
    assert_eq!(u16::from_le_bytes([elf[16], elf[17]]), 3, "expected ET_DYN");

    // Inspect instruction boundaries in loaded RX segments only. Debug data and constants can contain the same byte
    // sequence.
    let read32 =
        |offset: usize| u32::from_le_bytes(elf[offset..offset + 4].try_into().unwrap()) as usize;
    let headers = read32(28);
    let stride = u16::from_le_bytes(elf[42..44].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(elf[44..46].try_into().unwrap()) as usize;
    let abort = 0xc0001073u32.to_le_bytes();
    let nop = 0x00000013u32.to_le_bytes();
    assert!(
        (0..count).any(|index| {
            let header = headers + index * stride;
            if read32(header) != 1 || read32(header + 24) & 5 != 5 {
                return false;
            }
            let offset = read32(header + 4);
            let size = read32(header + 16);
            let words: Vec<_> = elf[offset..offset + size].chunks_exact(4).collect();
            words
                .windows(2)
                .any(|pair| pair[0] == nop && pair[1] == abort)
        }),
        "the executable segment must contain a valid NOP entry immediately followed by the panic abort barrier"
    );
}
