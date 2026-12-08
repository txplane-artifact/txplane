ifndef PROJECT_NAME
$(error module_artifacts.mk: set PROJECT_NAME before include)
endif

APP_NAME ?= $(PROJECT_NAME)
OUT_DIR ?= out
WORKSPACE_ROOT ?= ../..
_MODULE_ARTIFACTS_MK := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
MAKEFILE_DIR ?= $(dir $(abspath $(firstword $(MAKEFILE_LIST))))
include $(_MODULE_ARTIFACTS_MK)config_abi_v2.mk

TARGET_JSON = $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
TARGET_DIR_NAME = riscv32im-unknown-linux-musl
MODULE_SO = $(OUT_DIR)/.cargo/lib$(APP_NAME).so
CARGO_MODULE = python3 "$(SDK_ROOT)/crates/txplane-build/scripts/cargo_module.py"
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
ENSURE_RISCV_TOOLCHAIN := $(SDK_ROOT)/prebuilt-tools/install-riscv32g-musl.sh
STRIP = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-strip
OBJCOPY = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-objcopy
READELF = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-readelf

.PHONY: all artifacts ensure-riscv-toolchain build strip meta abi check-abi-bpa check clean
all: artifacts
include $(SDK_ROOT)/../scripts/txplane-module-reuse.mk

ensure-riscv-toolchain:
	@RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" "$(ENSURE_RISCV_TOOLCHAIN)" ensure

build: ensure-riscv-toolchain
	@echo "Building $(PROJECT_NAME)..."
	RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" $(if $(CARGO_TARGET_DIR),CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)") $(CARGO_MODULE) --artifact-name "$(APP_NAME)" --output "$(MODULE_SO)" -- cargo $(TXPLANE_CARGO_CONFIG) build --offline --release --target "$(TARGET_JSON)"
	@test -f "$(MODULE_SO)" || { echo "missing $(MODULE_SO)" >&2; exit 1; }

strip: build
	@mkdir -p $(OUT_DIR)
	@cp "$(MODULE_SO)" "$(OUT_DIR)/$(APP_NAME).so"
	@"$(OBJCOPY)" --remove-section=.rustc --remove-section=.interp --remove-section=.comment --remove-section=.hash --remove-section=.gnu.hash --remove-section=.riscv.attributes --remove-section=.eh_frame "$(OUT_DIR)/$(APP_NAME).so"
	@"$(STRIP)" --strip-unneeded "$(OUT_DIR)/$(APP_NAME).so"
	@"$(READELF)" -h "$(OUT_DIR)/$(APP_NAME).so" | grep -Eq 'Type:[[:space:]]+DYN'
	@"$(READELF)" -d "$(OUT_DIR)/$(APP_NAME).so" | grep -Fq 'Library soname: [lib$(APP_NAME).so]'
	@if "$(READELF)" -d "$(OUT_DIR)/$(APP_NAME).so" | grep -q '(NEEDED)'; then echo "ERROR: DT_NEEDED is forbidden" >&2; exit 1; fi
	@"$(SDK_ROOT)/../scripts/build_tools/write-txplane-provenance.sh" "$(OUT_DIR)/$(APP_NAME).so"

meta: strip $(MODULE_ABI_PREREQS)
abi: meta
	@echo "ABI written to $(OUT_DIR)/package.abi"
	@echo "Layout written to $(OUT_DIR)/$(PROJECT_NAME)_struct_layouts.yaml"

check-abi-bpa: abi
	$(RUST_BPA_PACK) check-module "$(MAKEFILE_DIR)" --abi-only $(TXPLANE_TARGET_ARGS)

check: artifacts
	@echo "Validated $(PROJECT_NAME) RV32 Logical Module."

clean:
	# Keep shared Cargo caches; clean only this project's generated outputs.
	@rm -rf $(OUT_DIR) deps target-gen-meta
