ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
SDK := $(abspath $(ROOT)/../../../sdk-and-tools)
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
export RISCV_TOOLCHAIN
CARGO_MODULE := python3 "$(SDK)/crates/txplane-build/scripts/cargo_module.py"
PACK ?= $(SDK)/target/debug/txplane-security-pack
KERNEL_ELF ?= $(abspath $(SDK)/../kernel/kernel.elf)
.DEFAULT_GOAL := all
.PHONY: all build
build:
	@set -e; for module in cost_guard scale_guard scale_function; do \
		$(CARGO_MODULE) --artifact-name "$$module" --output "out/$$module.elf" --keep-unchanged -- \
			cargo build --release --target .platform/riscv32im-unknown-linux-musl.json -p "$$module"; \
	done
all: build
	$(PACK) pack --input out/cost_guard.elf --output out/early.txar --module-id 48 --hook-mask 1 --stack-budget 1024 --error-code 77 --config-hex 01000000 --target-profile stable-v1 --kernel "$(KERNEL_ELF)"
	$(PACK) pack --input out/cost_guard.elf --output out/late.txar --module-id 49 --hook-mask 4 --stack-budget 1024 --error-code 77 --config-hex 00000000 --target-profile stable-v1 --kernel "$(KERNEL_ELF)"
	$(PACK) verify out/early.txar --target-profile stable-v1 --kernel "$(KERNEL_ELF)"
	$(PACK) verify out/late.txar --target-profile stable-v1 --kernel "$(KERNEL_ELF)"
