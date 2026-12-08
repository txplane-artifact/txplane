WORKSPACE_ROOT ?= .
TARGET_JSON := $(WORKSPACE_ROOT)/.platform/riscv32im-unknown-linux-musl.json
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
OUT_DIR := $(MAKEFILE_DIR)/out
MODULES ?= modules/kernel_governance modules/function_kcall_acceptance
MODULE_DEP_HELPER := $(abspath $(MAKEFILE_DIR)/../../sdk-and-tools/crates/txplane-build/scripts/gen_module_dep_rules.py)
GOVERNANCE_BPA := $(OUT_DIR)/txplane_t8_governance.bpa
FUNCTION_KCALL_BPA := $(OUT_DIR)/txplane_function_kcall_acceptance.bpa

include config_abi_v2.mk

.DEFAULT_GOAL := all

.PHONY: all
all: bpa
	@echo "Governance BPA written to $(GOVERNANCE_BPA)"
	@echo "Function KCALL BPA written to $(FUNCTION_KCALL_BPA)"

.PHONY: $(MODULES)
$(MODULES):
	$(MAKE) -C $@ artifacts

.PHONY: bpa governance-bpa function-kcall-bpa
bpa: governance-bpa function-kcall-bpa

governance-bpa: modules/kernel_governance
	@mkdir -p $(OUT_DIR)
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) --module "$(MAKEFILE_DIR)/modules/kernel_governance" -o "$(GOVERNANCE_BPA)"

function-kcall-bpa: modules/function_kcall_acceptance
	@mkdir -p $(OUT_DIR)
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) --module "$(MAKEFILE_DIR)/modules/function_kcall_acceptance" -o "$(FUNCTION_KCALL_BPA)"

.PHONY: verify-bpa check
verify-bpa: bpa
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(GOVERNANCE_BPA)"
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(FUNCTION_KCALL_BPA)"

check: bpa verify-bpa
	@echo "Validated T8 KernelGovernance BPA."

.PHONY: clean
clean:
	$(foreach module,$(MODULES),$(MAKE) -C $(module) clean;)
	@rm -rf $(OUT_DIR)
