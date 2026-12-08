WORKSPACE_ROOT ?= .
TARGET_JSON = $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
OUT_DIR := $(MAKEFILE_DIR)/out
MAKE_STATE_DIR := $(MAKEFILE_DIR)/.make
MODULE_DEP_HELPER := $(abspath $(MAKEFILE_DIR)/../../sdk-and-tools/crates/txplane-build/scripts/gen_module_dep_rules.py)

MODULES ?= modules/entryprobe
empty :=
space := $(empty) $(empty)
MODULE_DEPS_KEY := $(subst /,_,$(subst $(space),_,$(strip $(MODULES))))
MODULE_DEP_RULES := $(MAKE_STATE_DIR)/module-deps.$(MODULE_DEPS_KEY).mk
MODULE_MANIFESTS := $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/Cargo.toml)

BUNDLE_STEM ?= $(notdir $(patsubst %/,%,$(MAKEFILE_DIR)))
BPA_OUTPUT ?= $(OUT_DIR)/$(BUNDLE_STEM).bpa
SECURITY_MODULE_DIR := $(MAKEFILE_DIR)/security-modules
SECURITY_ARTIFACT_NAMES := decision_guard_allow.txar decision_guard_deny.txar argument_constraint_guard.txar effect_commitment_guard.txar kcall_request_guard.txar
T7_FIXTURE_VERIFY := $(MAKEFILE_DIR)/scripts/verify_t7_fixture.py
ENTRYPROBE_ABI := $(MAKEFILE_DIR)/modules/entryprobe/out/package.abi

include config_abi_v2.mk

.DEFAULT_GOAL := all

$(MODULE_DEP_RULES): $(MODULE_DEP_HELPER) $(MODULE_MANIFESTS)
	@mkdir -p $(MAKE_STATE_DIR)
	@tmp="$@.tmp"; \
	python3 "$(MODULE_DEP_HELPER)" --workspace-root "$(MAKEFILE_DIR)" --modules $(MODULES) > "$$tmp" && mv "$$tmp" "$@" || { rm -f "$$tmp" "$@"; exit 1; }

-include $(MODULE_DEP_RULES)

.PHONY: all
all: verify-t7
	@echo ""
	@echo "BPA and security TXAR artifacts written to $(OUT_DIR)."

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

.PHONY: security-modules
security-modules:
	$(MAKE) -C "$(SECURITY_MODULE_DIR)" check
	@mkdir -p "$(OUT_DIR)"
	@set -e; for artifact in $(SECURITY_ARTIFACT_NAMES); do \
		cmp -s "$(SECURITY_MODULE_DIR)/out/$$artifact" "$(OUT_DIR)/$$artifact" || \
		cp -f "$(SECURITY_MODULE_DIR)/out/$$artifact" "$(OUT_DIR)/$$artifact"; \
	done

.PHONY: verify-bpa
verify-bpa: bpa
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(BPA_OUTPUT)"

.PHONY: verify-security
verify-security: security-modules

.PHONY: test-fixture-verifier
test-fixture-verifier:
	python3 -B "$(MAKEFILE_DIR)/scripts/test_verify_t7_fixture.py"

.PHONY: verify-t7
verify-t7: test-fixture-verifier bpa verify-security $(MODULES:%=check-%)
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(BPA_OUTPUT)"
	python3 "$(T7_FIXTURE_VERIFY)" \
		--abi "$(ENTRYPROBE_ABI)" \
		--bpa "$(BPA_OUTPUT)" \
		--security-dir "$(OUT_DIR)"

.PHONY: list-bpa
list-bpa: bpa
	$(RUST_BPA_PACK) list -i "$(BPA_OUTPUT)"

.PHONY: check
check: verify-t7

.PHONY: clean
clean:
	@echo "Cleaning workspace target + module outputs + bundle + security outputs..."
	# Keep shared Cargo caches; clean only this project's generated outputs.
	@rm -rf $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/out $(MAKEFILE_DIR)/$(m)/target-gen-meta $(MAKEFILE_DIR)/$(m)/deps) "$(OUT_DIR)" "$(MAKE_STATE_DIR)"
	$(MAKE) -C "$(SECURITY_MODULE_DIR)" clean
	@echo "Clean complete."

.PHONY: help
help:
	@echo "make              Build the EntryProbe BPA and all security-module TXAR artifacts"
	@echo "make check        Build and validate the complete T7 fixture"
	@echo "make verify-bpa   Build and verify the BPA"
	@echo "make verify-security  Verify all SECURITY TXAR artifacts"
	@echo "make verify-t7    Verify BPA, entry metadata and SECURITY TXAR artifacts"
	@echo "make list-bpa     List BPA members"
	@echo "make clean        Remove outputs owned by this example"
