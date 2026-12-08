fn main() {
    txplane_build::emit_build_script_from_manifest().expect("process txplane build metadata");
    if std::env::var("TARGET").is_ok_and(|target| target == "riscv32im-unknown-linux-musl") {
        let script = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("../../.platform/txplane-domain.ld");
        println!("cargo:rerun-if-changed={}", script.display());
        println!("cargo:rustc-link-arg=-T{}", script.display());
        println!("cargo:rustc-link-arg=-Wl,-e,__txplane_domain_entry");
    }
}
