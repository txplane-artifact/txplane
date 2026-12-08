fn main() {
    txplane_build::emit_build_script_from_manifest().expect("E09 contract metadata");
    let directory = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let linker = directory.join("../../.platform/txplane-domain.ld");
    println!("cargo:rustc-link-arg=-T{}", linker.display());
}
