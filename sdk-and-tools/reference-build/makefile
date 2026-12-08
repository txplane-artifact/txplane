# Reference build: reproduce the transitional genesis PackageId 0x1 member.
# Ordinary contracts consume txplane-runtime as an rlib and do not load this ELF.

include ../crates/toolchain.mk

TARGET_JSON = .platform/riscv32im-unknown-linux-musl.json
TARGET_DIR_NAME = riscv32im-unknown-linux-musl
PREBUILT_DIR = prebuilt
CARGO_MODULE = python3 ../crates/txplane-build/scripts/cargo_module.py

RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
OBJCOPY = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-objcopy
STRIP = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-strip
READELF = $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-readelf
RUNTIME_SO = out/.cargo/libtxplane_runtime.so

RUNTIME_CRATE = ../crates/txplane-runtime
RUNTIME_ABI = $(RUNTIME_CRATE)/out/package.abi
RUNTIME_LAYOUT = $(RUNTIME_CRATE)/out/txplane-runtime_struct_layouts.yaml
RUNTIME_MODULES = $(RUNTIME_CRATE)/out/modules
ABI_DEPS_0X1 = ../crates/abi-deps/0x1
GEN_CONTRACT_META ?= sh "$(abspath ../tools/source/gen_contract_meta/run-in-tree.sh)"
# A caller may supply the already-built metadata binary. Prepare its nested
# Cargo builds here as well as in the default source-tool wrapper.
TXPLANE_META_RUN = python3 -B "$(abspath ../../scripts/txplane-build.py)" run
META_TOOLCHAIN ?= rustc_contract_meta
# Align ABI collect with rust_abi_v2 ABI_BUILD_TARGET (im). `.so` still uses TARGET_JSON.
META_TARGET ?= riscv32im-unknown-none-elf

.PHONY: all build meta clean
all: meta build

build:
	@echo "Building transitional genesis 0x1 runtime member..."
	RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" $(if $(CARGO_TARGET_DIR),CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)") $(CARGO_MODULE) \
		--artifact-name txplane_runtime --output "$(RUNTIME_SO)" -- $(CARGO_NIGHTLY) build \
		--release --target "$(TARGET_JSON)" \
		-p txplane-runtime --features governance --lib
	@test -f "$(RUNTIME_SO)" || { echo "missing runtime library: $(RUNTIME_SO)" >&2; exit 1; }
	@rm -rf "$(PREBUILT_DIR)"
	@mkdir -p "$(PREBUILT_DIR)"
	@cp "$(RUNTIME_SO)" "$(PREBUILT_DIR)/libtxplane_runtime.so"
	@"$(OBJCOPY)" --remove-section=.rustc "$(PREBUILT_DIR)/libtxplane_runtime.so"
	@"$(STRIP)" --strip-unneeded "$(PREBUILT_DIR)/libtxplane_runtime.so"
	@../../scripts/build_tools/write-txplane-provenance.sh "$(PREBUILT_DIR)/libtxplane_runtime.so"
	@"$(READELF)" -d "$(PREBUILT_DIR)/libtxplane_runtime.so" | \
		grep -Fq 'Library soname: [libtxplane_runtime.so]' || \
		{ echo "runtime is missing DT_SONAME(libtxplane_runtime.so)" >&2; exit 1; }
	@if "$(READELF)" -d "$(PREBUILT_DIR)/libtxplane_runtime.so" | grep -q '(NEEDED)'; then \
		echo "runtime must not retain a DT_NEEDED edge" >&2; exit 1; \
	fi
	@set -eu; for symbol in bcmp memcmp memcpy memmove memset strlen; do \
		"$(READELF)" --dyn-syms --wide "$(PREBUILT_DIR)/libtxplane_runtime.so" | \
		awk -v symbol="$$symbol" '$$5 == "GLOBAL" && $$7 != "UND" && $$8 == symbol { found=1 } END { exit !found }' || \
		{ echo "runtime is missing embedded musl export $$symbol" >&2; exit 1; }; \
	done

# ABI + layout via gen_contract_meta (fork rustc collect). Not rust_gen_abi / rust_struct_layout.
# --dir must be the runtime crate, not the rust-sdk workspace root.
meta:
	$(TXPLANE_META_RUN) $(GEN_CONTRACT_META) --check --toolchain "$(META_TOOLCHAIN)"
	@echo "Generating runtime ABI/layout with gen_contract_meta..."
	$(TXPLANE_META_RUN) $(GEN_CONTRACT_META) \
		--dir "$(RUNTIME_CRATE)" \
		--toolchain "$(META_TOOLCHAIN)" \
		--target "$(META_TARGET)" \
		--features governance \
		--des both
	@test -f "$(RUNTIME_ABI)" || { echo "missing ABI: $(RUNTIME_ABI)" >&2; exit 1; }
	@test -f "$(RUNTIME_LAYOUT)" || { echo "missing layout: $(RUNTIME_LAYOUT)" >&2; exit 1; }
	@test -d "$(RUNTIME_MODULES)" || { echo "missing modules: $(RUNTIME_MODULES)" >&2; exit 1; }
	@mkdir -p "$(ABI_DEPS_0X1)"
	@cp "$(RUNTIME_ABI)" "$(ABI_DEPS_0X1)/package.abi"
	@cp "$(RUNTIME_LAYOUT)" "$(ABI_DEPS_0X1)/package.layouts"
	@rm -rf "$(ABI_DEPS_0X1)/modules"
	@cp -a "$(RUNTIME_MODULES)" "$(ABI_DEPS_0X1)/modules"
	@echo "Runtime ABI: $(RUNTIME_ABI)"
	@echo "Runtime layout: $(RUNTIME_LAYOUT)"
	@echo "Published 0x1 slot: $(ABI_DEPS_0X1)/package.abi $(ABI_DEPS_0X1)/package.layouts $(ABI_DEPS_0X1)/modules"

clean:
	# Cargo caches belong to the shared SDK workspace (or external target dir).
	# Only remove outputs owned by this reference/metadata build.
	@rm -rf "$(PREBUILT_DIR)" out "$(RUNTIME_CRATE)/out" "$(RUNTIME_CRATE)/target-gen-meta"
