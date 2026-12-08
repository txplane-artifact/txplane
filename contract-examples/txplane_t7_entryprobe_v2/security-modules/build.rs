// All T7 Rust guards use the same immutable, relocation-free Suite 4 profile.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|arch| arch == "riscv32") {
        let script = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("../../.platform/txplane-security.ld");
        let package = std::env::var("CARGO_PKG_NAME").unwrap().replace('-', "_");
        println!("cargo:rerun-if-changed={}", script.display());
        println!("cargo:rustc-link-arg=-T{}", script.display());
        // The parent contract build selects __txplane_domain_entry; SECURITY
        // ELF e_entry must name the actual typed entry, not the panic loop at 0.
        println!("cargo:rustc-link-arg=-Wl,-e,security_hook_entry");
        println!("cargo:rustc-link-arg=-Wl,-soname,lib{package}.so");
    }
}
