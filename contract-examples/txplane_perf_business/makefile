# Build one native TXCoin package with entries for payment, batch payment, splitting with change and merging for
# payment. Run make CARGO_FLAGS="--offline --locked" all. See scripts/quick-perf.py --list for benchmarks.
MODULES := business_coin
ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
include config_abi_v2.mk
.DEFAULT_GOAL := all
.PHONY: all check $(MODULES) verify-bpa
all: verify-bpa
$(MODULES):
	$(MAKE) -C modules/$@ artifacts
verify-bpa: $(MODULES)
	@mkdir -p out
	$(foreach m,$(MODULES),$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) --module "$(ROOT)modules/$(m)" -o "$(ROOT)out/$(m).bpa" && $(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(ROOT)out/$(m).bpa" && ) true
check:
	$(foreach m,$(MODULES),$(MAKE) -C modules/$(m) check && ) true
