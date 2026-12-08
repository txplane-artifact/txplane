# Artifact/handoff only: no chain, Kernel or VM execution.
.DEFAULT_GOAL := all
WORKSPACE_ROOT ?= .
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
include config_abi_v2.mk
MODULES := modules/members_8 modules/members_9 modules/leaf_1 modules/leaf_2 modules/leaf_3 modules/leaf_4 modules/leaf_5 modules/leaf_6 modules/leaf_7 modules/entries_8 modules/entries_9 modules/entry_bank modules/group_root modules/group_worker modules/group_unused modules/group_tail
BUNDLES := members_8 members_9 entries_16 entries_17 group_hole
OUT_DIR := $(MAKEFILE_DIR)out
COMPILE_ID_HELPER := $(MAKEFILE_DIR)../../scripts/build_tools/txplane-compile-id.py
ifneq ($(realpath $(SDK_ROOT)),$(realpath $(MAKEFILE_DIR)../../sdk-and-tools))
$(error capacity boundaries requires the local sdk-and-tools directory)
endif

define build_bundle
	@set -e; \
	input=$$(python3 "$(COMPILE_ID_HELPER)" bundle-input $(foreach m,$(2),"$(MAKEFILE_DIR)$(m)") \
		--option="bundle=$(1)" --option="packer=$(RUST_BPA_PACK)" --option="TXPLANE_TARGET_PROFILE=$(TXPLANE_TARGET_PROFILE)"); \
	if python3 "$(COMPILE_ID_HELPER)" check "$(OUT_DIR)/$(1).bpa" --input-digest "$$input"; then \
		echo "Reusing $(1).bpa"; \
	else \
		mkdir -p "$(OUT_DIR)"; \
		$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) $(foreach m,$(2),--module "$(MAKEFILE_DIR)$(m)") -o "$(OUT_DIR)/$(1).bpa"; \
		$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(OUT_DIR)/$(1).bpa"; \
		input=$$(python3 "$(COMPILE_ID_HELPER)" bundle-input $(foreach m,$(2),"$(MAKEFILE_DIR)$(m)") \
			--option="bundle=$(1)" --option="packer=$(RUST_BPA_PACK)" --option="TXPLANE_TARGET_PROFILE=$(TXPLANE_TARGET_PROFILE)"); \
		python3 "$(COMPILE_ID_HELPER)" stamp "$(OUT_DIR)/$(1).bpa" --input-digest "$$input"; \
	fi; \
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(OUT_DIR)/$(1).bpa"
endef

.PHONY: all bpa verify-bpa check clean help $(MODULES) $(BUNDLES)
all: verify-bpa

# Complete every module's build -> strip -> meta -> check sequence once.
$(MODULES):
	$(MAKE) -C $@ artifacts

members_8: modules/members_8 modules/leaf_1 modules/leaf_2 modules/leaf_3 modules/leaf_4 modules/leaf_5 modules/leaf_6 modules/leaf_7
	$(call build_bundle,members_8,modules/members_8 modules/leaf_1 modules/leaf_2 modules/leaf_3 modules/leaf_4 modules/leaf_5 modules/leaf_6 modules/leaf_7)

members_9: modules/members_9 modules/members_8 modules/leaf_1 modules/leaf_2 modules/leaf_3 modules/leaf_4 modules/leaf_5 modules/leaf_6 modules/leaf_7
	$(call build_bundle,members_9,modules/members_9 modules/members_8 modules/leaf_1 modules/leaf_2 modules/leaf_3 modules/leaf_4 modules/leaf_5 modules/leaf_6 modules/leaf_7)

entries_16: modules/entries_8 modules/entry_bank
	$(call build_bundle,entries_16,modules/entries_8 modules/entry_bank)

entries_17: modules/entries_9 modules/entry_bank
	$(call build_bundle,entries_17,modules/entries_9 modules/entry_bank)

group_hole: modules/group_root modules/group_worker modules/group_unused modules/group_tail modules/leaf_1
	$(call build_bundle,group_hole,modules/group_root modules/group_worker modules/group_unused modules/group_tail modules/leaf_1)

bpa: $(BUNDLES)
verify-bpa: bpa
	$(RUST_BPA_PACK) verify-capacity-handoff --input "$(MAKEFILE_DIR)handoff.json" --report "$(OUT_DIR)/handoff-report.json"

check:
	@for module in $(MODULES); do $(MAKE) -C "$$module" check || exit $$?; done

clean:
	# Keep shared Cargo caches; clean only this project's generated outputs.
	@for module in $(MODULES); do rm -rf "$$module/out" "$$module/deps" "$$module/target-gen-meta"; done
	@rm -rf "$(OUT_DIR)"

help:
	@echo "make verify-bpa: build five capacity BPA fixtures and validate the handoff inventory"
	@echo "Chain admission / loading / execution remain NOT_RUN."
