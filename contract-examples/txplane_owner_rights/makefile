# Self-contained K23 fixture, using the regular contract artifact pipeline.
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
MODULES := modules/owner_probe modules/recipient_probe
BPA_OUTPUT := $(MAKEFILE_DIR)out/txplane_owner_rights.bpa
include config_abi_v2.mk

.DEFAULT_GOAL := all
.PHONY: all bpa verify-bpa check clean $(MODULES) $(MODULES:%=check-%)
all: verify-bpa
$(MODULES):
	$(MAKE) -C $@ artifacts
bpa: $(MODULES)
	@mkdir -p "$(MAKEFILE_DIR)out"
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) $(foreach m,$(MODULES),--module "$(MAKEFILE_DIR)$(m)") -o "$(BPA_OUTPUT)"
verify-bpa: bpa
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(BPA_OUTPUT)"
check: $(MODULES:%=check-%)
$(MODULES:%=check-%): check-%:
	$(MAKE) -C $* check
clean:
	# Keep shared Cargo caches; clean only this project's generated outputs.
	rm -rf $(foreach m,$(MODULES),$(MAKEFILE_DIR)$(m)/out $(MAKEFILE_DIR)$(m)/target-gen-meta $(MAKEFILE_DIR)$(m)/deps) "$(MAKEFILE_DIR)out"
