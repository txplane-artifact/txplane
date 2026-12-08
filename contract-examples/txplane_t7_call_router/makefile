# Self-contained umbrella build for this T7 probe workspace.
ENTRYPROBE_MODULE := ../txplane_t7_entryprobe/modules/entryprobe
MODULES := $(ENTRYPROBE_MODULE) modules/call_router
WORKSPACE_ROOT ?= .
TARGET_JSON = $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
MAKEFILE_DIR := $(dir $(abspath $(firstword $(MAKEFILE_LIST))))
OUT_DIR := $(MAKEFILE_DIR)/out
MAKE_STATE_DIR := $(MAKEFILE_DIR)/.make
MODULE_DEP_HELPER := $(abspath $(MAKEFILE_DIR)/../../sdk-and-tools/crates/txplane-build/scripts/gen_module_dep_rules.py)

empty :=
space := $(empty) $(empty)
MODULE_DEPS_KEY := $(subst /,_,$(subst $(space),_,$(strip $(MODULES))))
MODULE_DEP_RULES := $(MAKE_STATE_DIR)/module-deps.$(MODULE_DEPS_KEY).mk
MODULE_MANIFESTS := $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/Cargo.toml)
BUNDLE_STEM ?= $(notdir $(patsubst %/,%,$(MAKEFILE_DIR)))
BPA_OUTPUT ?= $(OUT_DIR)/$(BUNDLE_STEM).bpa

include $(MAKEFILE_DIR)/config_abi_v2.mk

.DEFAULT_GOAL := all

$(MODULE_DEP_RULES): $(MODULE_DEP_HELPER) $(MODULE_MANIFESTS)
	@mkdir -p $(MAKE_STATE_DIR)
	@tmp="$@.tmp"; \
	python3 "$(MODULE_DEP_HELPER)" --workspace-root "$(MAKEFILE_DIR)" --modules $(MODULES) > "$$tmp" && mv "$$tmp" "$@" || { rm -f "$$tmp" "$@"; exit 1; }

-include $(MODULE_DEP_RULES)

.PHONY: all bpa check clean verify-bpa list-bpa help $(MODULES) $(MODULES:%=check-%)

all: bpa
	@echo "BPA written to $(BPA_OUTPUT)."

$(MODULES): $(MODULE_DEP_RULES)
	$(MAKE) -C $@ artifacts

$(MODULES:%=check-%): check-%: $(MODULE_DEP_RULES)
	$(MAKE) -C $* check

bpa: $(MODULES)
	@mkdir -p $(OUT_DIR)
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) \
		$(foreach m,$(MODULES),--module "$(MAKEFILE_DIR)/$(m)" )\
		-o "$(BPA_OUTPUT)"

check: $(MODULES:%=check-%)

verify-bpa: bpa
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(BPA_OUTPUT)"

list-bpa: bpa
	$(RUST_BPA_PACK) list -i "$(BPA_OUTPUT)"

clean:
	# Keep shared Cargo caches; clean only this project's generated outputs.
	@rm -rf $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/out $(MAKEFILE_DIR)/$(m)/target-gen-meta $(MAKEFILE_DIR)/$(m)/deps) "$(OUT_DIR)" "$(MAKE_STATE_DIR)"

help:
	@echo "make              Build all members and pack $(BUNDLE_STEM).bpa"
	@echo "make check        Cross-check every contract member"
	@echo "make verify-bpa   Build and verify this workspace's BPA"
	@echo "make list-bpa     List BPA members"
	@echo "make clean        Remove outputs owned by this workspace"
