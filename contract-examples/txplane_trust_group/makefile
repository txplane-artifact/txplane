# Minimal T6 fixture: two members in one closed domain plus one isolated member.
WORKSPACE_ROOT ?= .
TARGET_JSON = $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
OUT_DIR := $(MAKEFILE_DIR)/out
MAKE_STATE_DIR := $(MAKEFILE_DIR)/.make
MODULE_DEP_HELPER := $(abspath $(MAKEFILE_DIR)/../../sdk-and-tools/crates/txplane-build/scripts/gen_module_dep_rules.py)

MODULES ?= modules/group_callee modules/group_caller modules/group_isolated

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

.PHONY: all bpa clean check help $(MODULES) $(MODULES:%=check-%) verify-bpa list-bpa

all: bpa
	@echo ""
	@echo "Trust-group bundle written to $(BPA_OUTPUT)."

$(MODULES): $(MODULE_DEP_RULES)
	$(MAKE) -C $@ artifacts

$(MODULES:%=check-%): check-%: $(MODULE_DEP_RULES)
	$(MAKE) -C $* check

bpa: $(MODULES)
	@mkdir -p $(OUT_DIR)
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) \
		$(foreach m,$(MODULES),--module "$(MAKEFILE_DIR)/$(m)" )\
		-o "$(BPA_OUTPUT)"

verify-bpa: bpa
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(BPA_OUTPUT)"

list-bpa: bpa
	$(RUST_BPA_PACK) list -i "$(BPA_OUTPUT)"

clean:
	# Keep shared Cargo caches; clean only this project's generated outputs.
	@rm -rf $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/out $(MAKEFILE_DIR)/$(m)/target-gen-meta $(MAKEFILE_DIR)/$(m)/deps) "$(OUT_DIR)" "$(MAKE_STATE_DIR)"

check: $(MODULES:%=check-%)

help:
	@echo "txplane_trust_group — T6 two-member group plus isolated member"
	@echo "  make / make all  - build all members and pack one BPA"
	@echo "  make verify-bpa  - verify hashes, metadata, ELF and group bindings"
	@echo "  make list-bpa    - list all three BPA members and their domains"
	@echo "  make clean       - remove generated member and bundle artifacts"
