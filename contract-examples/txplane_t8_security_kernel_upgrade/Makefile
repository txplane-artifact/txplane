RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
RISCV32_READELF ?= $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-readelf
TARGET_JSON := $(abspath ../txplane_t7_entryprobe_v2/.platform/riscv32im-unknown-linux-musl.json)
TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)
OUT_DIR := out
ELF := $(OUT_DIR)/security_upgrade_guard.elf
TXAR := $(OUT_DIR)/security_upgrade_guard.txar
SDK_TOOLS := $(abspath ../../sdk-and-tools)
CARGO_MODULE := python3 "$(SDK_TOOLS)/crates/txplane-build/scripts/cargo_module.py"
PACK := cd "$(SDK_TOOLS)" && python3 -B "$(SDK_TOOLS)/../scripts/txplane-build.py" run cargo run --offline --quiet -p txplane-kernel-module --bin txplane-security-pack --
CONFIG_HEX := 5345433401000000040000000001000040000000

.DEFAULT_GOAL := all
.PHONY: all check clean force-cargo

all: $(TXAR)

force-cargo:

$(OUT_DIR):
	@mkdir -p "$@"

$(ELF): force-cargo src/lib.rs build.rs Cargo.toml | $(OUT_DIR)
	@RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" CARGO_TARGET_DIR="$(TARGET_DIR)" \
		$(CARGO_MODULE) --artifact-name security_upgrade_guard --output "$@" --keep-unchanged -- cargo build --offline --release \
		--target "$(TARGET_JSON)" --manifest-path Cargo.toml

$(TXAR): $(ELF)
	@$(PACK) pack --input "$(abspath $(ELF))" --output "$(abspath $@)" \
		--module-id 40 --hook-mask 7 --stack-budget 1024 --error-code 0x8401 \
		--config-hex "$(CONFIG_HEX)"

check: all
	@"$(RISCV32_READELF)" -h "$(ELF)" | grep -q "Class:[[:space:]]*ELF32"
	@"$(RISCV32_READELF)" -h "$(ELF)" | grep -q "Machine:[[:space:]]*RISC-V"
	@$(PACK) verify "$(abspath $(TXAR))"
	@echo "Validated T8 SECURITY cross-Kernel upgrade fixture."

clean:
	cargo clean --manifest-path Cargo.toml --target-dir "$(TARGET_DIR)" --package security-upgrade-guard
	@rm -rf "$(OUT_DIR)"
