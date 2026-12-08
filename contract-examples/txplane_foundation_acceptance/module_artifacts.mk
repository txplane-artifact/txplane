ifndef PROJECT_NAME
$(error module_artifacts.mk: set PROJECT_NAME before include)
endif

APP_NAME ?= $(PROJECT_NAME)
OUT_DIR ?= out
WORKSPACE_ROOT ?= ../..
MODULE_ABI_PREREQS ?=

_MODULE_ARTIFACTS_MK := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
MAKEFILE_DIR ?= $(dir $(abspath $(firstword $(MAKEFILE_LIST))))
include $(_MODULE_ARTIFACTS_MK)config_abi_v2.mk

TARGET_JSON ?= $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
TARGET_DIR_NAME = riscv32im-unknown-linux-musl
CARGO_TARGET_DIR ?= $(abspath $(WORKSPACE_ROOT)/target)
MODULE_SO = $(OUT_DIR)/.cargo/lib$(APP_NAME).so
TXPLANE_CONFIG_PYTHON ?= python3
CARGO_MODULE = "$(TXPLANE_CONFIG_PYTHON)" "$(SDK_ROOT)/crates/txplane-build/scripts/cargo_module.py"
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
RISCV_TOOLCHAIN_MODE ?= ensure
ENSURE_RISCV_TOOLCHAIN := $(SDK_ROOT)/prebuilt-tools/install-riscv32g-musl.sh
STRIP = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-strip
OBJCOPY = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-objcopy
READELF = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-readelf
CARGO_FLAGS ?= --offline

.PHONY: all artifacts ensure-riscv-toolchain build strip layout clean check abi meta check-abi-bpa

all: artifacts
# Build and strip the ELF before metadata collection.  gen_contract_meta scans
# the exported entry symbols from out/<module>.so; running it first can inspect
# a stale tracked ELF and reject entries that the current source now exports.
include $(SDK_ROOT)/../scripts/txplane-module-reuse.mk

ensure-riscv-toolchain:
	@RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" "$(ENSURE_RISCV_TOOLCHAIN)" $(RISCV_TOOLCHAIN_MODE)

build: ensure-riscv-toolchain
	RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" $(if $(CARGO_TARGET_DIR),CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)") $(CARGO_MODULE) --artifact-name "$(APP_NAME)" --output "$(MODULE_SO)" -- cargo $(TXPLANE_CARGO_CONFIG) build $(CARGO_FLAGS) --target-dir "$(CARGO_TARGET_DIR)" --release --target "$(TARGET_JSON)"
	@test -f "$(MODULE_SO)" || { echo "ERROR: $(MODULE_SO) not found" >&2; exit 1; }

strip: build
	@mkdir -p $(OUT_DIR)
	@cp "$(MODULE_SO)" "$(OUT_DIR)/$(APP_NAME).so"
	@"$(OBJCOPY)" --remove-section=.rustc --remove-section=.interp --remove-section=.comment \
		--remove-section=.hash --remove-section=.gnu.hash --remove-section=.riscv.attributes \
		--remove-section=.eh_frame "$(OUT_DIR)/$(APP_NAME).so" 2>/dev/null || true
	@"$(STRIP)" --strip-unneeded "$(OUT_DIR)/$(APP_NAME).so" 2>/dev/null || true
	@"$(READELF)" -h "$(OUT_DIR)/$(APP_NAME).so" | grep -Eq 'Type:[[:space:]]+DYN' || \
		{ echo "ERROR: $(APP_NAME).so is not ET_DYN" >&2; exit 1; }
	@"$(READELF)" -d "$(OUT_DIR)/$(APP_NAME).so" | \
		grep -Fq 'Library soname: [lib$(APP_NAME).so]' || \
		{ echo "ERROR: $(APP_NAME).so has no canonical DT_SONAME" >&2; exit 1; }
	@if "$(READELF)" -d "$(OUT_DIR)/$(APP_NAME).so" | grep -q '(NEEDED)'; then \
		echo "ERROR: $(APP_NAME).so must not contain DT_NEEDED" >&2; exit 1; \
	fi
	@if "$(READELF)" -d "$(OUT_DIR)/$(APP_NAME).so" | grep -Eq '\((RPATH|RUNPATH)\)'; then \
		echo "ERROR: $(APP_NAME).so must not contain RPATH/RUNPATH" >&2; exit 1; \
	fi
	@if "$(READELF)" --dyn-syms --wide "$(OUT_DIR)/$(APP_NAME).so" | \
		awk '$$5 == "GLOBAL" && $$7 == "UND" { found=1 } END { exit !found }'; then \
		echo "ERROR: $(APP_NAME).so contains strong undefined dynamic symbols" >&2; exit 1; \
	fi
	@"$(SDK_ROOT)/../scripts/build_tools/write-txplane-provenance.sh" "$(OUT_DIR)/$(APP_NAME).so"

layout: meta
meta: $(MODULE_ABI_PREREQS)
abi: meta

check-abi-bpa: abi
	$(RUST_BPA_PACK) check-module "$(MAKEFILE_DIR)" --abi-only $(TXPLANE_TARGET_ARGS)

check: ensure-riscv-toolchain $(MODULE_ABI_PREREQS)
	RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" $(if $(CARGO_TARGET_DIR),CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)") $(CARGO_MODULE) -- cargo check $(CARGO_FLAGS) --target-dir "$(CARGO_TARGET_DIR)" --target "$(TARGET_JSON)"

clean:
	# Keep shared Cargo caches; clean only this module's generated outputs.
	@rm -rf $(OUT_DIR) deps target-gen-meta
