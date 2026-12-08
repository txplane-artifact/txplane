# T1-T5 two-domain acceptance BPA. Member order is part of the frozen fixture.
WORKSPACE_ROOT ?= .
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
OUT_DIR := $(MAKEFILE_DIR)/out
MAKE_STATE_DIR := $(MAKEFILE_DIR)/.make
MODULE_DEP_HELPER := $(abspath $(MAKEFILE_DIR)/../../sdk-and-tools/crates/txplane-build/scripts/gen_module_dep_rules.py)

MODULES := modules/root_a modules/worker_b
BUNDLE_STEM := txplane_foundation_acceptance
BPA_OUTPUT := $(OUT_DIR)/$(BUNDLE_STEM).bpa

empty :=
space := $(empty) $(empty)
MODULE_DEPS_KEY := $(subst /,_,$(subst $(space),_,$(strip $(MODULES))))
MODULE_DEP_RULES := $(MAKE_STATE_DIR)/module-deps.$(MODULE_DEPS_KEY).mk
MODULE_MANIFESTS := $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/Cargo.toml)

include config_abi_v2.mk

.DEFAULT_GOAL := all

$(MODULE_DEP_RULES): $(MODULE_DEP_HELPER) $(MODULE_MANIFESTS)
	@mkdir -p $(MAKE_STATE_DIR)
	@tmp="$@.tmp"; \
	python3 "$(MODULE_DEP_HELPER)" --workspace-root "$(MAKEFILE_DIR)" --modules $(MODULES) > "$$tmp" && mv "$$tmp" "$@" || { rm -f "$$tmp" "$@"; exit 1; }

-include $(MODULE_DEP_RULES)

.PHONY: all $(MODULES) $(MODULES:%=check-%) bpa verify-bpa verify-metadata list-bpa check clean help

all: bpa
	@echo "Bundle written to $(BPA_OUTPUT)."

$(MODULES): $(MODULE_DEP_RULES)
	$(MAKE) -C $@ artifacts

$(MODULES:%=check-%): check-%: $(MODULE_DEP_RULES)
	$(MAKE) -C $* check

bpa: $(MODULES)
	@mkdir -p $(OUT_DIR)
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) \
		--module "$(MAKEFILE_DIR)/modules/root_a" \
		--module "$(MAKEFILE_DIR)/modules/worker_b" \
		-o "$(BPA_OUTPUT)"

verify-metadata: bpa
	python3 "$(MAKEFILE_DIR)/scripts/verify-artifacts.py" "$(MAKEFILE_DIR)"

verify-bpa: bpa verify-metadata
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(BPA_OUTPUT)"

list-bpa: bpa
	$(RUST_BPA_PACK) list -i "$(BPA_OUTPUT)"

check: $(MODULES:%=check-%)

clean:
	# Keep shared Cargo caches; clean only this project's generated outputs.
	@rm -rf $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/out $(MAKEFILE_DIR)/$(m)/target-gen-meta $(MAKEFILE_DIR)/$(m)/deps) "$(OUT_DIR)" "$(MAKE_STATE_DIR)"

help:
	@echo "  make all         - build root_a/worker_b and pack the fixed two-member BPA"
	@echo "  make verify-bpa  - validate member artifacts, metadata, BPA hashes and layout"
	@echo "  make check       - cross-check both RV32IM members"
	@echo "  make clean       - remove generated target/out state"
