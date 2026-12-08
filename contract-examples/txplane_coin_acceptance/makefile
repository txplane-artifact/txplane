# Umbrella build: build each module's artifacts, then pack a single .bpa bundle.
# Layout aligned with rust-contract/test_bpa_cal (MODULES under modules/, gen_module_dep_rules, pack).
WORKSPACE_ROOT ?= .
TARGET_JSON = $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
OUT_DIR := $(MAKEFILE_DIR)/out
MAKE_STATE_DIR := $(MAKEFILE_DIR)/.make
MODULE_DEP_HELPER := $(abspath $(MAKEFILE_DIR)/../../sdk-and-tools/crates/txplane-build/scripts/gen_module_dep_rules.py)

# The current gate consumes basic_probe. Historical extension probes require
# explicit MODULES selection and must never replace the current gate's bundle.
MODULES ?= modules/basic_probe
# Any selection beyond the canonical current module uses a separate bundle,
# including mixed sets and alternate path spellings for historical modules.
HISTORICAL_MODULES := $(filter-out modules/basic_probe,$(MODULES))

empty :=
space := $(empty) $(empty)
MODULE_DEPS_KEY := $(subst /,_,$(subst $(space),_,$(strip $(MODULES))))
MODULE_DEP_RULES := $(MAKE_STATE_DIR)/module-deps.$(MODULE_DEPS_KEY).mk
MODULE_MANIFESTS := $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/Cargo.toml)

CURRENT_BUNDLE_STEM := $(notdir $(patsubst %/,%,$(MAKEFILE_DIR)))
BUNDLE_STEM ?= $(CURRENT_BUNDLE_STEM)$(if $(HISTORICAL_MODULES),-historical)

BPA_OUTPUT ?= $(OUT_DIR)/$(BUNDLE_STEM).bpa
ifneq ($(strip $(HISTORICAL_MODULES)),)
ifeq ($(abspath $(BPA_OUTPUT)),$(abspath $(OUT_DIR)/$(CURRENT_BUNDLE_STEM).bpa))
$(error $(CURRENT_BUNDLE_STEM).bpa is reserved for basic_probe; choose a separate historical BPA_OUTPUT)
endif
endif

include config_abi_v2.mk

.DEFAULT_GOAL := all

$(MODULE_DEP_RULES): $(MODULE_DEP_HELPER) $(MODULE_MANIFESTS)
	@mkdir -p $(MAKE_STATE_DIR)
	@tmp="$@.tmp"; \
	python3 "$(MODULE_DEP_HELPER)" --workspace-root "$(MAKEFILE_DIR)" --modules $(MODULES) > "$$tmp" && mv "$$tmp" "$@" || { rm -f "$$tmp" "$@"; exit 1; }

-include $(MODULE_DEP_RULES)

.PHONY: all
all: bpa
	@echo ""
	@echo "Bundle written to $(BPA_OUTPUT)."

.PHONY: $(MODULES)
$(MODULES): $(MODULE_DEP_RULES)
	$(MAKE) -C $@ artifacts

.PHONY: $(MODULES:%=check-%)
$(MODULES:%=check-%): check-%: $(MODULE_DEP_RULES)
	$(MAKE) -C $* check

.PHONY: bpa
bpa: $(MODULES)
	@mkdir -p $(OUT_DIR)
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) \
		$(foreach m,$(MODULES),--module "$(MAKEFILE_DIR)/$(m)" )\
		-o "$(BPA_OUTPUT)"

.PHONY: verify-bpa
verify-bpa: bpa
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(BPA_OUTPUT)"

.PHONY: list-bpa
list-bpa: bpa
	$(RUST_BPA_PACK) list -i "$(BPA_OUTPUT)"

.PHONY: clean
clean:
	@echo "Cleaning workspace target + module out/ + bundle out/ + .make/..."
	# Keep shared Cargo caches; clean only this project's generated outputs.
	@rm -rf $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/out $(MAKEFILE_DIR)/$(m)/target-gen-meta $(MAKEFILE_DIR)/$(m)/deps) "$(OUT_DIR)" "$(MAKE_STATE_DIR)"
	@echo "Clean complete."

.PHONY: check
check: $(MODULES:%=check-%)

.PHONY: help
help:
	@echo "TX Coin example: current basic Coin gate and explicit historical probes"
	@echo "  make / make all  - Build MODULES artifacts and pack $(BUNDLE_STEM).bpa"
	@echo "  make <module>    - Build one module (each path in MODULES)"
	@echo "  make bpa         - Pack bundle (depends on all MODULES)"
	@echo "  make verify-bpa  - Pack and verify"
	@echo "  make list-bpa    - Pack and list contents"
	@echo "  make clean       - generated module outputs + $(OUT_DIR); keeps Cargo caches"
	@echo "  make check       - cargo check in each MODULES crate"
	@echo ""
	@echo "Variables:"
	@echo "  MODULES=$(MODULES)"
	@echo "  Default: modules/basic_probe; legacy coin_probe/native_probe require explicit MODULES"
	@echo "  Historical selections default to $(CURRENT_BUNDLE_STEM)-historical.bpa"
	@echo "  BPA_OUTPUT=$(BPA_OUTPUT)"
	@echo "  Cross target: $(TARGET_JSON)"
