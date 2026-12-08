# Umbrella build: build each module's artifacts, then pack a single .bpa bundle.
# Layout aligned with rust-contract/test_bpa_cal (MODULES under modules/, gen_module_dep_rules, pack).
WORKSPACE_ROOT ?= .
TARGET_JSON = $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
OUT_DIR := $(MAKEFILE_DIR)/out
MAKE_STATE_DIR := $(MAKEFILE_DIR)/.make
MODULE_DEP_HELPER := $(abspath $(MAKEFILE_DIR)/../../sdk-and-tools/crates/txplane-build/scripts/gen_module_dep_rules.py)

# Module crate directories (relative to this makefile). Order is resolved via module-deps.mk.
# counter_disabled is a deliberate collect=false workspace example and is not
# included here, so the normal umbrella build does not try to collect it.
MODULES ?= modules/counter modules/counter_observer

empty :=
space := $(empty) $(empty)
MODULE_DEPS_KEY := $(subst /,_,$(subst $(space),_,$(strip $(MODULES))))
MODULE_DEP_RULES := $(MAKE_STATE_DIR)/module-deps.$(MODULE_DEPS_KEY).mk
MODULE_MANIFESTS := $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/Cargo.toml)

BUNDLE_STEM ?= $(notdir $(patsubst %/,%,$(MAKEFILE_DIR)))

BPA_OUTPUT ?= $(OUT_DIR)/$(BUNDLE_STEM).bpa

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
	@echo "txplane_object_handler umbrella makefile (counter + observer; disabled fixture excluded)"
	@echo "  make / make all  - Build MODULES artifacts and pack $(BUNDLE_STEM).bpa"
	@echo "  make <module>    - Build one module (each path in MODULES)"
	@echo "  make bpa         - Pack bundle (depends on all MODULES)"
	@echo "  make verify-bpa  - Pack and verify"
	@echo "  make list-bpa    - Pack and list contents"
	@echo "  make clean       - generated module outputs + $(OUT_DIR); keeps Cargo caches"
	@echo "  make check       - cargo check in each MODULES crate"
	@echo "  counter_disabled - collect=false fixture; not included in the BPA"
	@echo ""
	@echo "Variables:"
	@echo "  MODULES=$(MODULES)"
	@echo "  BPA_OUTPUT=$(BPA_OUTPUT)"
	@echo "  Cross target: $(TARGET_JSON)"
