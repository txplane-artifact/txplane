// The standalone ABI helpers build on stable Rust without a Kernel configuration.
#[cfg(feature = "kernel-runtime")]
#[path = "../../scripts/txplane_config/build.rs"]
mod configuration;

fn main() {
    #[cfg(feature = "kernel-runtime")]
    configuration::configure("abi");
}
