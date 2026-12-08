use std::{env, fs, path::PathBuf, process::Command};

const MUSL_EXPORTS: &[&str] = &["bcmp", "memcmp", "memcpy", "memmove", "memset", "strlen"];

fn main() {
    // This SONAME is only for the transitional genesis 0x1 cdylib artifact.
    // Contract dependencies consume the rlib form and therefore cannot retain
    // a DT_NEEDED(libtxplane_runtime.so) edge.
    txplane_build::emit_stable_dylib_soname("txplane_runtime");

    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("riscv32")
        && env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("musl")
    {
        embed_musl_exports();
    }
}

fn embed_musl_exports() {
    println!("cargo:rerun-if-env-changed=RISCV_TOOLCHAIN");
    let toolchain = env::var_os("RISCV_TOOLCHAIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/riscv32g-musl-new"));
    let libc = toolchain.join("riscv32-linux-musl/lib/libc.a");
    let objcopy = toolchain.join("bin/riscv32-linux-musl-objcopy");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo provides OUT_DIR"));
    let archive = output.join("libtxplane_musl.a");

    if !libc.is_file() {
        panic!("missing RISC-V musl archive: {}", libc.display());
    }
    if !objcopy.is_file() {
        panic!("missing RISC-V objcopy: {}", objcopy.display());
    }
    println!("cargo:rerun-if-changed={}", libc.display());

    let mut command = Command::new(&objcopy);
    for symbol in MUSL_EXPORTS {
        command
            .arg("--redefine-sym")
            .arg(format!("{symbol}=__txplane_musl_{symbol}"));
    }
    let status = command
        .arg(&libc)
        .arg(&archive)
        .status()
        .unwrap_or_else(|error| panic!("run {}: {error}", objcopy.display()));
    if !status.success() {
        panic!("{} failed while preparing static musl", objcopy.display());
    }

    // Keep the copied archive private to the final ELF. Public C ABI names are
    // provided by the no_mangle forwarding functions in runtime::memory.
    println!("cargo:rustc-link-search=native={}", output.display());
    println!("cargo:rustc-link-lib=static=txplane_musl");
    println!("cargo:rustc-link-arg=-Wl,--exclude-libs,libtxplane_musl.a");

    // Avoid stale renamed archives if Cargo changes OUT_DIR reuse behaviour.
    let _ = fs::metadata(archive).expect("renamed musl archive was written");
}
