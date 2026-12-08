MODULES := market market_burn
ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
include config_abi_v2.mk
.DEFAULT_GOAL := all
.PHONY: all check $(MODULES) verify-bpa
all: verify-bpa
$(MODULES):
	$(MAKE) -C modules/$@ artifacts
verify-bpa: $(MODULES)
	@mkdir -p out
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) $(foreach m,$(MODULES),--module "$(ROOT)modules/$(m)") -o "$(ROOT)out/txplane_perf_market.bpa"
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(ROOT)out/txplane_perf_market.bpa"
check:
	$(foreach m,$(MODULES),$(MAKE) -C modules/$(m) check && ) true
