CONFIG_ABI_V2_MK := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
SDK_ROOT ?= $(abspath $(CONFIG_ABI_V2_MK)../../sdk-and-tools)
include $(SDK_ROOT)/crates/txplane-build/make/target_profile.mk
RUST_BPA_PACK ?= sh $(SDK_ROOT)/tools/source/rust_bpa_pack/run-in-tree.sh
ABI_DEPS_0X1 ?= $(SDK_ROOT)/crates/abi-deps/0x1
RUNTIME_OUT ?= $(SDK_ROOT)/crates/txplane-runtime/out
GEN_CONTRACT_META ?= sh $(SDK_ROOT)/tools/source/gen_contract_meta/run-in-tree.sh
META_TOOLCHAIN ?= rustc_contract_meta
META_TARGET ?= riscv32im-unknown-none-elf

.PHONY: abi-sync-runtime ensure-gen-contract-meta abi-v2
abi-sync-runtime:
	@src=""; \
	if [ -f "$(ABI_DEPS_0X1)/package.abi" ]; then src="$(ABI_DEPS_0X1)"; \
	elif [ -f "$(RUNTIME_OUT)/package.abi" ]; then src="$(RUNTIME_OUT)"; \
	else echo "missing 0x1 ABI" >&2; exit 1; fi; \
	mkdir -p "$(MAKEFILE_DIR)deps/0x1"; \
	cp "$$src/package.abi" "$(MAKEFILE_DIR)deps/0x1/package.abi"; \
	if [ -f "$$src/package.layouts" ]; then cp "$$src/package.layouts" "$(MAKEFILE_DIR)deps/0x1/package.layouts"; \
	elif [ -f "$$src/txplane-runtime_struct_layouts.yaml" ]; then cp "$$src/txplane-runtime_struct_layouts.yaml" "$(MAKEFILE_DIR)deps/0x1/package.layouts"; fi

ensure-gen-contract-meta:
	$(GEN_CONTRACT_META) --check --toolchain "$(META_TOOLCHAIN)"

abi-v2: ensure-gen-contract-meta abi-sync-runtime
