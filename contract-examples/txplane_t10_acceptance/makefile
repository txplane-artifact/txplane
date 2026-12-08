# T10 uses the same compiler, metadata generator and packer as Foundation.
SDK_ROOT ?= $(abspath ../../sdk-and-tools)
include $(SDK_ROOT)/crates/txplane-build/make/target_profile.mk
RUST_BPA_PACK ?= sh $(SDK_ROOT)/tools/source/rust_bpa_pack/run-in-tree.sh
BPA_OUTPUT ?= $(CURDIR)/out/txplane_t10_acceptance.bpa

.PHONY: all verify-bpa
all:
	$(MAKE) -C modules/cache_probe artifacts SDK_ROOT="$(SDK_ROOT)"
	@mkdir -p "$(dir $(BPA_OUTPUT))"
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) --module "$(CURDIR)/modules/cache_probe" -o "$(BPA_OUTPUT)"

verify-bpa: all
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(BPA_OUTPUT)"
