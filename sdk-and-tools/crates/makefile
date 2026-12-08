# Build static SDK metadata plus the transitional genesis PackageId 0x1 BPA.

REFERENCE_BUILD_DIR = ../reference-build
REFERENCE_PREBUILT_DIR = $(REFERENCE_BUILD_DIR)/prebuilt
PREBUILT_DIR = prebuilt
RUNTIME_LIB = libtxplane_runtime.so
RUNTIME_ABI = txplane-runtime/out/package.abi
RUNTIME_LAYOUT = txplane-runtime/out/txplane-runtime_struct_layouts.yaml
RUNTIME_META_TARGET = txplane-runtime/target-gen-meta
ABI_DEPS_0X1 = abi-deps/0x1
SYSTEM_BPA_ROOT = system-bpa
SYSTEM_BPA_ASSET = assets/0x1.bpa
SYSTEM_RUNTIME_ROOT = $(SYSTEM_BPA_ROOT)/runtime
RUST_BPA_PACK_DIR = $(abspath ../tools/source/rust_bpa_pack)

.PHONY: all build runtime-abi system-bpa verify-system-bpa verify-callgate-only verify-runtime-symbols regression clean help
all: system-bpa

verify-callgate-only:
	@../scripts/check-callgate-only.sh

build: verify-callgate-only
	$(MAKE) -C "$(REFERENCE_BUILD_DIR)" build
	@test -f "$(REFERENCE_PREBUILT_DIR)/$(RUNTIME_LIB)"
	@rm -rf "$(PREBUILT_DIR)"
	@mkdir -p "$(PREBUILT_DIR)"
	@cp "$(REFERENCE_PREBUILT_DIR)/$(RUNTIME_LIB)" "$(PREBUILT_DIR)/$(RUNTIME_LIB)"
	@../../scripts/build_tools/write-txplane-provenance.sh "$(PREBUILT_DIR)/$(RUNTIME_LIB)"
	@echo "Prebuilt Txplane runtime library:"
	@ls -lh "$(PREBUILT_DIR)/$(RUNTIME_LIB)"

runtime-abi:
	$(MAKE) -C "$(REFERENCE_BUILD_DIR)" meta
	@test -f "$(RUNTIME_ABI)" || \
		{ echo "missing generated runtime ABI: $(RUNTIME_ABI)" >&2; exit 1; }
	@test -f "$(RUNTIME_LAYOUT)" || \
		{ echo "missing generated runtime layout: $(RUNTIME_LAYOUT)" >&2; exit 1; }
	@test -f "$(ABI_DEPS_0X1)/package.abi" || \
		{ echo "missing published 0x1 ABI: $(ABI_DEPS_0X1)/package.abi" >&2; exit 1; }
	@test -f "$(ABI_DEPS_0X1)/package.layouts" || \
		{ echo "missing published 0x1 layout: $(ABI_DEPS_0X1)/package.layouts" >&2; exit 1; }
	@test -d "$(ABI_DEPS_0X1)/modules" || \
		{ echo "missing published 0x1 modules: $(ABI_DEPS_0X1)/modules" >&2; exit 1; }
	@echo "Runtime ABI written to $(RUNTIME_ABI)"
	@echo "Runtime layout written to $(RUNTIME_LAYOUT)"
	@echo "Published 0x1 slot: $(ABI_DEPS_0X1)/package.abi $(ABI_DEPS_0X1)/package.layouts $(ABI_DEPS_0X1)/modules"

# Genesis system package. This staging root feeds the normal rust_bpa_pack
# interface; assets/0x1.bpa is the single chain-consumed artifact.
system-bpa: verify-callgate-only build runtime-abi
	@mkdir -p "$(SYSTEM_RUNTIME_ROOT)/out" "$(dir $(SYSTEM_BPA_ASSET))"
	@cp "$(ABI_DEPS_0X1)/package.abi" "$(SYSTEM_RUNTIME_ROOT)/out/package.abi"
	@cp "$(ABI_DEPS_0X1)/package.layouts" "$(SYSTEM_RUNTIME_ROOT)/out/txplane_runtime_struct_layouts.yaml"
	@cp "$(PREBUILT_DIR)/$(RUNTIME_LIB)" "$(SYSTEM_RUNTIME_ROOT)/out/txplane_runtime.so"
	@../../scripts/build_tools/write-txplane-provenance.sh "$(SYSTEM_RUNTIME_ROOT)/out/txplane_runtime.so"
	cd "$(RUST_BPA_PACK_DIR)" && python3 -B "$(abspath ../../scripts/txplane-build.py)" run cargo run --offline -- pack \
		--module "$(abspath $(SYSTEM_RUNTIME_ROOT))" \
		--local-package-id 0x1 \
		-o "$(abspath $(SYSTEM_BPA_ASSET))"
	cd "$(RUST_BPA_PACK_DIR)" && python3 -B "$(abspath ../../scripts/txplane-build.py)" run cargo run --offline -- verify \
		-i "$(abspath $(SYSTEM_BPA_ASSET))"

verify-system-bpa: system-bpa
	cd "$(PREBUILT_DIR)" && sha256sum -c "$(abspath $(SYSTEM_BPA_ROOT)/runtime.sha256)"
	cd "$(RUST_BPA_PACK_DIR)" && python3 -B "$(abspath ../../scripts/txplane-build.py)" run cargo run --offline -- list \
		-i "$(abspath $(SYSTEM_BPA_ASSET))"

# Stable entry point for the SDK/contract regression runner. Keep this target
# limited to checks owned by sdk-and-tools/crates; contract-example builds are
# orchestrated by scripts/regression-sdk-contracts.sh.
regression: verify-system-bpa
	@echo "SDK crates regression passed."

verify-runtime-symbols: build
	@test -n "$(CONTRACT_RUNTIME)" || { echo "set CONTRACT_RUNTIME to a contract-built libtxplane_runtime.so" >&2; exit 2; }
	@test -f "$(CONTRACT_RUNTIME)" || { echo "missing contract runtime: $(CONTRACT_RUNTIME)" >&2; exit 2; }
	@set -eu; export LC_ALL=C; \
	sdk_symbols=$$(mktemp); contract_symbols=$$(mktemp); trap 'rm -f "$$sdk_symbols" "$$contract_symbols"' EXIT; \
	readelf --dyn-syms --wide "$(PREBUILT_DIR)/$(RUNTIME_LIB)" | \
		awk '$$5 == "GLOBAL" && $$7 != "UND" && $$7 != "ABS" { print $$8 }' | \
		sed -E 's/C[A-Za-z0-9_]+_15txplane_runtime/C<runtime>_15txplane_runtime/g' | sort -u > "$$sdk_symbols"; \
	readelf --dyn-syms --wide "$(CONTRACT_RUNTIME)" | \
		awk '$$5 == "GLOBAL" && $$7 != "UND" && $$7 != "ABS" { print $$8 }' | \
		sed -E 's/C[A-Za-z0-9_]+_15txplane_runtime/C<runtime>_15txplane_runtime/g' | sort -u > "$$contract_symbols"; \
	missing=$$(comm -23 "$$contract_symbols" "$$sdk_symbols" | awk '!/^rust_metadata_txplane_runtime_/ { count++ } END { print count + 0 }'); \
	test "$$missing" -eq 0 || { echo "$$missing contract runtime symbols are missing from the SDK runtime" >&2; exit 1; }; \
	echo "SDK runtime exports every contract runtime symbol."

clean:
	@rm -rf "$(PREBUILT_DIR)" "$(RUNTIME_META_TARGET)"
	$(MAKE) -C "$(REFERENCE_BUILD_DIR)" clean

help:
	@echo "Usage:"
	@echo "  make       - build runtime with embedded musl, publish ABI/layout, and pack assets/0x1.bpa"
	@echo "  make system-bpa - reproducibly pack the genesis PackageId 0x1 BPA"
	@echo "  make verify-system-bpa - rebuild, verify, and list the genesis BPA"
	@echo "  make regression - run the SDK crates/system BPA regression entry point"
	@echo "  make verify-callgate-only - reject legacy Host/pool syscall paths in txplane-runtime"
	@echo "  make runtime-abi - generate txplane-runtime ABI/layout via gen_contract_meta and publish abi-deps/0x1"
	@echo "  make verify-runtime-symbols CONTRACT_RUNTIME=/path/to/libtxplane_runtime.so"
	@echo "  make clean - remove prebuilt/, runtime metadata outputs and reference-build outputs (keeps Cargo caches and abi-deps/0x1)"
