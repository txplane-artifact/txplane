# CONTRACT_RULES_ROOT is the including example directory, with a trailing slash.
ifndef CONTRACT_RULES_ROOT
$(error set CONTRACT_RULES_ROOT before including this file)
endif

# Shared BPA module build (modules/<name>/makefile).
# Set PROJECT_NAME before including; optional MODULE_ABI_PREREQS (extra phony targets before meta).

ifndef PROJECT_NAME
$(error module_artifacts.mk: set PROJECT_NAME before include)
endif

APP_NAME ?= $(PROJECT_NAME)
# Rust's library target may differ from the published package/module name.
CARGO_ARTIFACT_NAME ?= $(APP_NAME)
LOGICAL_MODULE ?= $(PROJECT_NAME)
OUT_DIR ?= out
WORKSPACE_ROOT ?= ../..
MODULE_ABI_PREREQS ?=
CARGO_FLAGS ?=

_MODULE_ARTIFACTS_MK := $(CONTRACT_RULES_ROOT)
MAKEFILE_DIR ?= $(dir $(abspath $(firstword $(MAKEFILE_LIST))))
include $(_MODULE_ARTIFACTS_MK)config_abi_v2.mk

TARGET_JSON = $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
TARGET_DIR_NAME = riscv32im-unknown-linux-musl
# Cargo JSON identifies the artifact, including configured/external target dirs.
MODULE_SO = $(OUT_DIR)/.cargo/lib$(APP_NAME).so
TXPLANE_CONFIG_PYTHON ?= python3
CARGO_MODULE = "$(TXPLANE_CONFIG_PYTHON)" "$(SDK_ROOT)/crates/txplane-build/scripts/cargo_module.py"
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
ENSURE_RISCV_TOOLCHAIN := $(SDK_ROOT)/prebuilt-tools/install-riscv32g-musl.sh
STRIP = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-strip
OBJCOPY = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-objcopy
READELF = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-readelf

.PHONY: all artifacts ensure-riscv-toolchain build strip layout clean check abi meta check-abi-bpa help

all: artifacts

include $(SDK_ROOT)/../scripts/txplane-module-reuse.mk

ensure-riscv-toolchain:
	@RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" "$(ENSURE_RISCV_TOOLCHAIN)" ensure

build: ensure-riscv-toolchain
	@echo "Building $(PROJECT_NAME)..."
	RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" $(if $(CARGO_TARGET_DIR),CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)") $(CARGO_MODULE) --artifact-name "$(CARGO_ARTIFACT_NAME)" --output "$(MODULE_SO)" -- cargo $(TXPLANE_CARGO_CONFIG) build $(CARGO_FLAGS) --release --target "$(TARGET_JSON)"
	@test -f "$(MODULE_SO)" || (echo "ERROR: $(MODULE_SO) not found"; exit 1)
	@ls -lh "$(MODULE_SO)"

strip: build
	@mkdir -p "$(OUT_DIR)"
	@cp "$(MODULE_SO)" "$(OUT_DIR)/$(APP_NAME).so"
	@"$(OBJCOPY)" \
		--remove-section=.rustc \
		--remove-section=.interp \
		--remove-section=.comment \
		--remove-section=.hash \
		--remove-section=.gnu.hash \
		--remove-section=.riscv.attributes \
		--remove-section=.eh_frame \
		"$(OUT_DIR)/$(APP_NAME).so"
	@"$(STRIP)" --strip-unneeded "$(OUT_DIR)/$(APP_NAME).so"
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
	@echo "Stripped → $(OUT_DIR)/$(APP_NAME).so"
	@"$(SDK_ROOT)/../scripts/build_tools/write-txplane-provenance.sh" "$(OUT_DIR)/$(APP_NAME).so"

# Layout is produced by gen_contract_meta together with ABI.
layout: meta

clean:
	# Keep shared Cargo caches; clean only this project's generated outputs.
	@rm -rf $(OUT_DIR) deps target-gen-meta

check: ensure-riscv-toolchain $(MODULE_ABI_PREREQS)
	RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" $(if $(CARGO_TARGET_DIR),CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)") $(CARGO_MODULE) -- cargo check $(CARGO_FLAGS) --target "$(TARGET_JSON)"

meta: strip $(MODULE_ABI_PREREQS)

abi: meta
	@echo "ABI written to $(OUT_DIR)/package.abi"
	@echo "Layout written to $(OUT_DIR)/$(PROJECT_NAME)_struct_layouts.yaml"

check-abi-bpa: abi
	$(RUST_BPA_PACK) check-module "$(MAKEFILE_DIR)" --abi-only $(TXPLANE_TARGET_ARGS)

help:
	@echo "  make all / artifacts - gen_contract_meta ABI/layout + BPA check + release + strip"
	@echo "  make ensure-riscv-toolchain - install the bundled RISC-V musl linker when missing"
	@echo "  make meta / abi / build / clean / check / help"
