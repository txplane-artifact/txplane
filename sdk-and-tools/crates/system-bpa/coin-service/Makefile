SHELL := /bin/bash
.DEFAULT_GOAL := all
ROOT := $(abspath ../../../..)
TARGET := .platform/riscv32im-unknown-linux-musl.json
OUT := out/coin-function.so
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
export RISCV_TOOLCHAIN
CARGO_MODULE := python3 "$(ROOT)/sdk-and-tools/crates/txplane-build/scripts/cargo_module.py"
.PHONY: all check check-format check-target
all:
	$(CARGO_MODULE) --artifact-name txplane_coin_function --output "$(OUT)" --keep-unchanged -- cargo build --offline --release --target "$(TARGET)"
	@mkdir -p "target"
	cd $(ROOT)/sdk-and-tools && python3 -B "$(ROOT)/scripts/txplane-build.py" run cargo run --offline --quiet -p txplane-kernel-module --example coin-function -- $(abspath $(OUT)) $(abspath target/coin-function.txar)
check: check-format check-target
check-format: all
	cd $(ROOT)/sdk-and-tools && python3 -B "$(ROOT)/scripts/txplane-build.py" run cargo run --offline --quiet -p txplane-kernel-module --bin txplane-security-pack -- verify-function $(abspath target/coin-function.txar)
check-target: all
	cd $(ROOT)/sdk-and-tools && python3 -B "$(ROOT)/scripts/txplane-build.py" run cargo run --offline --quiet -p txplane-kernel-module --bin txplane-security-pack -- verify-function $(abspath target/coin-function.txar) --target-profile stable-v1
