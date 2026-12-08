fn main() {
    txplane_build::emit_build_script_from_manifest().expect("manifest metadata");
    txplane_build::emit_stable_dylib_soname("backend_worker");
    let root = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    println!(
        "cargo:rustc-link-arg=-T{}",
        root.join("../../.platform/txplane-domain.ld").display()
    );
}
