# Pinned nightly for **RISC-V TxPlane builds only** (build-std / no_std targets).
# Must match crates/rust-toolchain.toml. Used via $(CARGO_NIGHTLY) in makefiles under crates/.
#
# Host tools (rust_bpa_pack, gen_contract_meta) use the toolchain selected
# by Cargo in their source directory; they do not use CARGO_NIGHTLY.
#
# Install once:
#   rustup toolchain install nightly-2025-11-25
#
# Do not use bare `cargo +nightly` — that tracks the latest nightly and breaks reproducible builds.

RUST_TOOLCHAIN_CHANNEL ?= nightly-2025-11-25
CARGO_NIGHTLY ?= cargo +$(RUST_TOOLCHAIN_CHANNEL)
