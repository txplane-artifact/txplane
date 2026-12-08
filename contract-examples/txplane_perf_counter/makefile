# Build the shared-counter benchmark: multiple accounts increment and read one persistently bound object. Run make
# CARGO_FLAGS="--offline --locked" all. List benchmarks with scripts/quick-perf.py --list.
MODULES := shared_counter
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
