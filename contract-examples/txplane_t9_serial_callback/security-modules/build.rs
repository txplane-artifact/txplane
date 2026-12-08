fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a| a == "riscv32") {
        let script = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("../../../txplane_t7_entryprobe_v2/.platform/txplane-security.ld");
        let package = std::env::var("CARGO_PKG_NAME").unwrap();
        println!("cargo:rerun-if-changed={}", script.display());
        println!("cargo:rustc-link-arg=-T{}", script.display());
        // Override the parent fixture's user-contract entry flag.
        println!("cargo:rustc-link-arg=-Wl,-e,security_hook_entry");
        println!("cargo:rustc-link-arg=-Wl,-soname,lib{package}.so");
    }
}
