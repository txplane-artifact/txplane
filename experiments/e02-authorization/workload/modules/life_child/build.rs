fn main() {
    txplane_build::emit_build_script_from_manifest().expect("workload metadata");
    txplane_build::emit_stable_dylib_soname("life_child");
    if std::env::var("TARGET").unwrap_or_default().starts_with("riscv32") {
        let script = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../.platform/txplane-domain.ld");
        println!("cargo:rustc-link-arg=-T{}", script.display());
    }
}
