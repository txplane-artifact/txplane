#[path = "../../scripts/txplane_config/build.rs"]
mod configuration;
fn main() {
    configuration::configure("abi");
}
