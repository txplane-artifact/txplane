MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
FUNCTION_MODULE_DIR := $(MAKEFILE_DIR)modules/merkle_verify
CALLER_MODULE_DIR := $(MAKEFILE_DIR)modules/function_caller
SDK_ROOT ?= $(abspath $(MAKEFILE_DIR)../../sdk-and-tools)
include $(SDK_ROOT)/crates/txplane-build/make/target_profile.mk
RUST_BPA_PACK ?= sh $(SDK_ROOT)/tools/source/rust_bpa_pack/run-in-tree.sh
OUT_DIR := $(MAKEFILE_DIR)out
CALLER_BPA := $(OUT_DIR)/txplane_t8_function_kcall.bpa
FUNCTION_TXAR := $(FUNCTION_MODULE_DIR)/out/merkle_verify.txar

.DEFAULT_GOAL := all

.PHONY: all
all:
	$(MAKE) -C "$(FUNCTION_MODULE_DIR)" all
	$(MAKE) -C "$(CALLER_MODULE_DIR)" artifacts
	@mkdir -p "$(OUT_DIR)"
	@cp "$(FUNCTION_TXAR)" "$(OUT_DIR)/merkle_verify.txar"
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) --module "$(CALLER_MODULE_DIR)" -o "$(CALLER_BPA)"

.PHONY: verify check
verify check:
	$(MAKE) -C "$(FUNCTION_MODULE_DIR)" verify
	$(MAKE) -C "$(CALLER_MODULE_DIR)" check
	@mkdir -p "$(OUT_DIR)"
	@cp "$(FUNCTION_TXAR)" "$(OUT_DIR)/merkle_verify.txar"
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) --module "$(CALLER_MODULE_DIR)" -o "$(CALLER_BPA)"
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(CALLER_BPA)"

.PHONY: clean
clean:
	$(MAKE) -C "$(FUNCTION_MODULE_DIR)" clean
	$(MAKE) -C "$(CALLER_MODULE_DIR)" clean
	@rm -rf "$(OUT_DIR)"

.PHONY: help
help:
	@echo "make / make all - build the T8 FunctionKCall TXAR and ordinary caller BPA"
	@echo "make check    - verify both deterministic artifacts"
	@echo "make clean    - remove module outputs"
