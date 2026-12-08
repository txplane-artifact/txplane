# CONTRACT_RULES_ROOT is the including example directory, with a trailing slash.
ifndef CONTRACT_RULES_ROOT
$(error set CONTRACT_RULES_ROOT before including this file)
endif

# ABI + layout via gen_contract_meta (same path as sdk-and-tools/reference-build).
_CONFIG_ABI_V2_MK := $(CONTRACT_RULES_ROOT)
SDK_ROOT ?= $(abspath $(_CONFIG_ABI_V2_MK)../../sdk-and-tools)
include $(SDK_ROOT)/crates/txplane-build/make/target_profile.mk
RUST_BPA_PACK ?= sh $(SDK_ROOT)/tools/source/rust_bpa_pack/run-in-tree.sh
ABI_DEPS_0X1 ?= $(SDK_ROOT)/crates/abi-deps/0x1
RUNTIME_OUT ?= $(SDK_ROOT)/crates/txplane-runtime/out
GEN_CONTRACT_META ?= sh $(SDK_ROOT)/tools/source/gen_contract_meta/run-in-tree.sh
META_TOOLCHAIN ?= rustc_contract_meta
# Align collect with reference-build. `.so` still uses TARGET_JSON (musl).
META_TARGET ?= riscv32im-unknown-none-elf
# Explicit opt-in; omitted by ordinary contract builds.
GEN_CONTRACT_META_SHARED_TARGET_DIR ?=
GEN_CONTRACT_META_PREFER_MEMBER_CACHE ?= 0
# Directory selection only: Cargo still validates dependencies and the collector
# always cleans/recollects the selected package. Do not migrate a warm member.
_GEN_CONTRACT_META_MEMBER_DIR = $(MAKEFILE_DIR)/target-gen-meta
_GEN_CONTRACT_META_TARGET_NAME = $(basename $(notdir $(META_TARGET)))
_GEN_CONTRACT_META_MEMBER_CACHE = $(and $(filter 1,$(GEN_CONTRACT_META_PREFER_MEMBER_CACHE)),$(wildcard $(_GEN_CONTRACT_META_MEMBER_DIR)/.rustc_info.json),$(wildcard $(_GEN_CONTRACT_META_MEMBER_DIR)/$(_GEN_CONTRACT_META_TARGET_NAME)/release/deps/lib*.rlib $(_GEN_CONTRACT_META_MEMBER_DIR)/$(_GEN_CONTRACT_META_TARGET_NAME)/release/deps/lib*.rmeta))
GEN_CONTRACT_META_TARGET_ARGS = $(if $(strip $(GEN_CONTRACT_META_SHARED_TARGET_DIR)),$(if $(_GEN_CONTRACT_META_MEMBER_CACHE),,--shared-target-dir "$(GEN_CONTRACT_META_SHARED_TARGET_DIR)"))

# Materialize PackageId 0x1 ABI/type metadata for fork rustc collect.
.PHONY: abi-sync-runtime meta abi-v2
abi-sync-runtime:
	@src=""; \
	if [ -f "$(ABI_DEPS_0X1)/package.abi" ]; then \
		src="$(ABI_DEPS_0X1)"; \
	elif [ -f "$(RUNTIME_OUT)/package.abi" ]; then \
		src="$(RUNTIME_OUT)"; \
	else \
		echo "missing 0x1 ABI; run: make -C $(SDK_ROOT)/crates runtime-abi" >&2; exit 1; \
	fi; \
	mkdir -p "$(MAKEFILE_DIR)deps/0x1"; \
	cp "$$src/package.abi" "$(MAKEFILE_DIR)deps/0x1/package.abi"; \
	if [ -f "$$src/package.layouts" ]; then \
		cp "$$src/package.layouts" "$(MAKEFILE_DIR)deps/0x1/package.layouts"; \
	elif [ -f "$$src/txplane-runtime_struct_layouts.yaml" ]; then \
		cp "$$src/txplane-runtime_struct_layouts.yaml" "$(MAKEFILE_DIR)deps/0x1/package.layouts"; \
	fi; \
	if [ -d "$$src/modules" ]; then \
		rm -rf "$(MAKEFILE_DIR)deps/0x1/modules"; \
		cp -a "$$src/modules" "$(MAKEFILE_DIR)deps/0x1/modules"; \
	fi

.PHONY: ensure-gen-contract-meta
ensure-gen-contract-meta:
	$(GEN_CONTRACT_META) --check --toolchain "$(META_TOOLCHAIN)"

# ABI + layout via gen_contract_meta (fork rustc collect). Not rust_abi_v2 / rust_struct_layout.
meta: ensure-gen-contract-meta abi-sync-runtime	
	@echo "Generating ABI/layout with gen_contract_meta..."
	$(GEN_CONTRACT_META) \
		--dir "$(MAKEFILE_DIR)" \
		--toolchain "$(META_TOOLCHAIN)" \
		--target "$(META_TARGET)" \
		$(GEN_CONTRACT_META_TARGET_ARGS) \
		--des both $(TXPLANE_TARGET_ARGS)
	@test -f "$(OUT_DIR)/package.abi" || (echo "missing $(OUT_DIR)/package.abi" >&2; exit 1)
	@test -f "$(OUT_DIR)/$(PROJECT_NAME)_struct_layouts.yaml" || \
		(echo "missing $(OUT_DIR)/$(PROJECT_NAME)_struct_layouts.yaml" >&2; exit 1)

abi-v2: meta
