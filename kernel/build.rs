// SPDX-License-Identifier: MPL-2.0

use std::path::PathBuf;
#[path = "../scripts/txplane_config/build.rs"]
mod configuration;

fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("riscv32") {
        return;
    }
    configuration::configure("kernel");
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    println!("cargo:rerun-if-changed=linker/riscv32.ld");
    let script = manifest_dir.join("linker/riscv32.ld");
    println!("cargo:rustc-link-arg=-T{}", script.canonicalize().unwrap().display());
}
