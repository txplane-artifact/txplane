fn main() {
    txplane_build::emit_build_script_from_manifest().expect("G5 metadata");
    txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());
    if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a| a == "riscv32") {
        let script = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("../../.platform/txplane-domain.ld");
        println!("cargo:rerun-if-changed={}", script.display());
        println!("cargo:rustc-link-arg=-T{}", script.display());
    }
}
