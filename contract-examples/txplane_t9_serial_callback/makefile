MODULES := \
	modules/lending_market \
	modules/lending_market_peer \
	modules/liquidation_adapter \
	modules/liquidation_adapter_alt_contract \
	modules/liquidation_adapter_alt_domain
MAKEFILE_DIR := $(dir $(abspath $(firstword $(MAKEFILE_LIST))))
WORKSPACE_ROOT := $(abspath $(MAKEFILE_DIR)/../..)
T9_PERF_METHOD = $$(python3 -B "$(WORKSPACE_ROOT)/scripts/acceptance/t9_suite_inventory.py" "$(MAKEFILE_DIR)contracts/acceptance-map.json" --selector performance_method)
OUT_DIR := $(MAKEFILE_DIR)/out
BPA_OUTPUT := $(OUT_DIR)/txplane_t9_serial_callback.bpa
SDK_ROOT ?= $(abspath $(MAKEFILE_DIR)/../../sdk-and-tools)
include $(SDK_ROOT)/crates/txplane-build/make/target_profile.mk
RUST_BPA_PACK ?= sh $(SDK_ROOT)/tools/source/rust_bpa_pack/run-in-tree.sh
# Native host tests only; never move a guest Make target away from its out/ contract.
T9_HOST_TARGET := $(if $(TXPLANE_ACCEPTANCE_HOST_TARGET),$(TXPLANE_ACCEPTANCE_HOST_TARGET),$(WORKSPACE_ROOT)/target)
# The Stable entrypoint selects this from TXPLANE_MEMORY_BACKEND. Keep the
# default software-only so direct T9 runs retain the historical behavior.
T9_CHAIN_FEATURES ?= foundation-e2e
# All performance cases use the stable runtime composition.
TXPLANE_T9_SUITE ?= 7
ifneq ($(TXPLANE_T9_SUITE),7)
$(error TXPLANE_T9_SUITE must be 7)
endif

.DEFAULT_GOAL := all

.PHONY: all bpa check verify-bpa verify-t9-components verify-t9-chain-smoke verify-t9-acceptance measure-t9-diagnostic check-t9-formal-args measure-t9-formal verify-t9-performance-report list-bpa clean $(MODULES) $(MODULES:%=check-%)
all: bpa

$(MODULES):
	$(MAKE) -C $@ artifacts

$(MODULES:%=check-%): check-%:
	$(MAKE) -C $* check

.PHONY: build-members
build-members:
	bash "$(WORKSPACE_ROOT)/vm/scripts/build-t9-modules.sh" "$(MAKEFILE_DIR)" $(MODULES)

bpa: build-members
	@mkdir -p $(OUT_DIR)
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) $(foreach m,$(MODULES),--module "$(MAKEFILE_DIR)/$(m)") -o "$(BPA_OUTPUT)"

check: $(MODULES:%=check-%)

verify-bpa: bpa
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(BPA_OUTPUT)"
	bash scripts/verify-entry-metadata.sh

list-bpa: bpa
	$(RUST_BPA_PACK) list -i "$(BPA_OUTPUT)"

# Host tests run from the repository root to avoid inheriting RV32 build-std.
verify-t9-components: verify-bpa
	cd $(MAKEFILE_DIR)/../.. && python3 -B "$(WORKSPACE_ROOT)/scripts/txplane-build.py" run cargo test --release --offline --manifest-path $(MAKEFILE_DIR)/contracts/Cargo.toml
	$(MAKE) -C security-modules check

verify-t9-chain-smoke: verify-bpa
	$(MAKE) -C security-modules all
	$(MAKE) -C $(MAKEFILE_DIR)/../../kernel
	cd $(MAKEFILE_DIR)/../../chain && python3 -B "$(WORKSPACE_ROOT)/scripts/txplane-build.py" run cargo test --release --offline -p txplane-chain --features $(T9_CHAIN_FEATURES) --test serial_callbacks -- --nocapture

verify-t9-acceptance:
	cd $(WORKSPACE_ROOT) && scripts/acceptance/e2e-t9-acceptance.sh $(TXPLANE_T9_ACCEPTANCE_ARGS)

# Explicit diagnostic collection only. The ignored test keeps timing workloads
# out of ordinary correctness runs; callers may override both count variables.
measure-t9-diagnostic: verify-bpa
	$(MAKE) -C security-modules all
	$(MAKE) -C $(MAKEFILE_DIR)/../../kernel ABI_SUITE=$(TXPLANE_T9_SUITE)
	method="$(T9_PERF_METHOD)" && cd $(MAKEFILE_DIR)/../../chain && TXPLANE_T9_SUITE=$(TXPLANE_T9_SUITE) python3 -B "$(WORKSPACE_ROOT)/scripts/txplane-build.py" run cargo test --release --offline -p txplane-chain --features $(T9_CHAIN_FEATURES) --test serial_callbacks "$$method" -- --exact --ignored --nocapture

# A formal-candidate run must name a single CPU and a new output path. The Rust
# gate independently verifies the inherited affinity and refuses to overwrite.
check-t9-formal-args:
	@test -n "$(TXPLANE_T9_PERF_CPU)" || (echo "TXPLANE_T9_PERF_CPU is required" >&2; exit 2)
	@test -n "$(TXPLANE_T9_PERF_OUTPUT)" || (echo "TXPLANE_T9_PERF_OUTPUT is required" >&2; exit 2)
	@test ! -e "$(TXPLANE_T9_PERF_OUTPUT)" || (echo "output already exists: $(TXPLANE_T9_PERF_OUTPUT)" >&2; exit 2)

measure-t9-formal: check-t9-formal-args verify-bpa
	$(MAKE) -C security-modules all
	bash "$(WORKSPACE_ROOT)/vm/scripts/build-toolchain-preflight.sh" --kernel "$(WORKSPACE_ROOT)"
	# Compile without CPU affinity; only the actual measurements are pinned below.
	cd $(MAKEFILE_DIR)/../../chain && TXPLANE_T9_SUITE=$(TXPLANE_T9_SUITE) python3 -B "$(WORKSPACE_ROOT)/scripts/txplane-build.py" run cargo test --release --target-dir "$(T9_HOST_TARGET)" --offline -p txplane-chain --features $(T9_CHAIN_FEATURES) --test serial_callbacks --no-run
	method="$(T9_PERF_METHOD)" && cd $(MAKEFILE_DIR)/../../chain && taskset -c "$(TXPLANE_T9_PERF_CPU)" env TXPLANE_T9_SUITE=$(TXPLANE_T9_SUITE) TXPLANE_T9_PERF_REQUIRE_PINNED=1 TXPLANE_T9_PERF_WARMUP="$${TXPLANE_T9_PERF_WARMUP:-3}" TXPLANE_T9_PERF_REPETITIONS="$${TXPLANE_T9_PERF_REPETITIONS:-20}" TXPLANE_T9_PERF_OUTPUT="$(abspath $(TXPLANE_T9_PERF_OUTPUT))" python3 -B "$(WORKSPACE_ROOT)/scripts/txplane-build.py" run cargo test --release --target-dir "$(T9_HOST_TARGET)" --offline -p txplane-chain --features $(T9_CHAIN_FEATURES) --test serial_callbacks "$$method" -- --exact --ignored --nocapture
	python3 "$(MAKEFILE_DIR)scripts/verify-performance-report.py" --expected-suite $(TXPLANE_T9_SUITE) --current-artifacts-root "$(WORKSPACE_ROOT)" "$(abspath $(TXPLANE_T9_PERF_OUTPUT))"

verify-t9-performance-report:
	@test -n "$(TXPLANE_T9_PERF_OUTPUT)" || (echo "TXPLANE_T9_PERF_OUTPUT is required" >&2; exit 2)
	python3 "$(MAKEFILE_DIR)scripts/verify-performance-report.py" "$(abspath $(TXPLANE_T9_PERF_OUTPUT))"

clean:
	# Keep shared Cargo caches; clean only this project's generated outputs.
	@rm -rf $(foreach m,$(MODULES),$(MAKEFILE_DIR)/$(m)/out $(MAKEFILE_DIR)/$(m)/target-gen-meta $(MAKEFILE_DIR)/$(m)/deps) "$(OUT_DIR)"
