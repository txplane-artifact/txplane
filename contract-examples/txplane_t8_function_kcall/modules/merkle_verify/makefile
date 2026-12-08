MODULE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
WORKSPACE_ROOT := $(abspath $(MODULE_DIR)../..)
SDK_ROOT ?= $(abspath $(WORKSPACE_ROOT)/../../sdk-and-tools)
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
RISCV_TARGET := $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),$(MODULE_DIR)/target)
CARGO_MODULE := python3 "$(SDK_ROOT)/crates/txplane-build/scripts/cargo_module.py"
ELF := $(MODULE_DIR)/out/merkle_verify.elf
TXAR := $(MODULE_DIR)/out/merkle_verify.txar
PACK := cd "$(SDK_ROOT)" && python3 -B "$(SDK_ROOT)/../scripts/txplane-build.py" run cargo run --offline --quiet -p txplane-kernel-module --bin txplane-security-pack --
ENSURE_TOOLCHAIN := $(SDK_ROOT)/prebuilt-tools/install-riscv32g-musl.sh
TXAR_PACKER_PREREQS := \
	$(SDK_ROOT)/crates/txplane-kernel-module/src/artifact.rs \
	$(SDK_ROOT)/crates/txplane-kernel-module/src/bin/txplane-security-pack.rs \
	$(SDK_ROOT)/crates/txplane-kernel-module/src/lib.rs \
	$(SDK_ROOT)/../common/txplane_abi/src/protocol/stable_v1/mod.rs \
	$(SDK_ROOT)/../common/txplane_abi/src/protocol/stable_v1/records/artifact/mod.rs

.DEFAULT_GOAL := all

.PHONY: all
all: $(TXAR)

.PHONY: ensure-riscv-toolchain
ensure-riscv-toolchain:
	@RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" "$(ENSURE_TOOLCHAIN)" ensure

$(MODULE_DIR)/out:
	@mkdir -p "$@"

.PHONY: force-cargo
force-cargo:

$(ELF): force-cargo $(MODULE_DIR)/src/lib.rs $(MODULE_DIR)/build.rs $(MODULE_DIR)/makefile $(WORKSPACE_ROOT)/rust-toolchain.toml | ensure-riscv-toolchain $(MODULE_DIR)/out
	@RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" CARGO_TARGET_DIR="$(TARGET_DIR)" $(CARGO_MODULE) --artifact-name merkle_verify --output "$@" --keep-unchanged -- cargo build --offline --release --manifest-path "$(MODULE_DIR)/Cargo.toml" --target "$(RISCV_TARGET)"
	@"$(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-readelf" -h "$@" | grep -Eq 'Type:[[:space:]]+DYN'

$(TXAR): $(ELF) $(TXAR_PACKER_PREREQS)
	$(PACK) pack-function --input "$(abspath $(ELF))" --output "$(abspath $(TXAR))" --module-id 32 --max-request-bytes 96 --max-result-bytes 1 --error-code 0x8301 --error-code 0x8302 --hcall-id 0x83000001

.PHONY: verify
verify: $(TXAR)
	$(PACK) verify-function "$(abspath $(TXAR))"
	@echo "Validated T8 FunctionKCall ELF and TXAR artifact."

.PHONY: check
check: verify

.PHONY: clean
clean:
	cargo clean --manifest-path "$(MODULE_DIR)/Cargo.toml" --target-dir "$(TARGET_DIR)" --package merkle_verify
	@rm -rf "$(MODULE_DIR)/out"
