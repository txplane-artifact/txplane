# Independent workspace; every member owns its build, ABI and ELF artifacts.
MODULES := bench state depth0 depth1 depth2 depth3
ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
KERNEL_ELF ?= $(abspath $(ROOT)/../../kernel/kernel.elf)
include config_abi_v2.mk
.DEFAULT_GOAL := all
.PHONY: all check $(MODULES) verify-bpa security
all: verify-bpa security
$(MODULES):
	$(MAKE) -C modules/$@ artifacts
verify-bpa: $(MODULES)
	@mkdir -p out
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) $(foreach m,$(MODULES),--module "$(ROOT)modules/$(m)") -o "$(ROOT)out/txplane_perf_sensitive.bpa"
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(ROOT)out/txplane_perf_sensitive.bpa"
check:
	$(foreach m,$(MODULES),$(MAKE) -C modules/$(m) check &&) true
security:
	$(MAKE) -C security-modules KERNEL_ELF="$(KERNEL_ELF)"

.PHONY: parallel-bpa parallel_update
parallel_update:
	$(MAKE) -C modules/parallel_update artifacts
parallel-bpa: parallel_update
	@mkdir -p out
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) --module "$(ROOT)modules/parallel_update" -o "$(ROOT)out/txplane_parallel_update.bpa"
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(ROOT)out/txplane_parallel_update.bpa"
