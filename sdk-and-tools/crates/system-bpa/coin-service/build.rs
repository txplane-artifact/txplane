fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|arch|arch=="riscv32") {
        let script=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("linker.ld");
        println!("cargo:rerun-if-changed={}",script.display());
        println!("cargo:rustc-link-arg=-T{}",script.display());
        println!("cargo:rustc-link-arg=-Wl,-e,tx_coin_bind");
    }
}
