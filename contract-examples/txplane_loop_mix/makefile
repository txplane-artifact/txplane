# Reuse the Logical Module build and BPA tools with the existing link layout.
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
include config_abi_v2.mk
.DEFAULT_GOAL := all
.PHONY: all bpa verify-bpa test-algorithm
all: bpa
bpa:
	$(MAKE) -C modules/loop_mix artifacts
	mkdir -p out
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) --module "$(MAKEFILE_DIR)modules/loop_mix" -o "$(MAKEFILE_DIR)out/txplane_loop_mix.bpa"
verify-bpa: bpa
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(MAKEFILE_DIR)out/txplane_loop_mix.bpa"
test-algorithm:
	mkdir -p target
	rustc --edition=2021 --test tests/algorithm.rs -o target/algorithm-tests
	./target/algorithm-tests
