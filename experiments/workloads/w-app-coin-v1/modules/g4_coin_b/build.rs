fn main() {
    txplane_build::emit_build_script_from_manifest().unwrap();
    txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());
    if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a| a == "riscv32") {
        println!(
            "cargo:rustc-link-arg=-T{}/../../.platform/txplane-domain.ld",
            std::env::var("CARGO_MANIFEST_DIR").unwrap()
        );
    }
}
