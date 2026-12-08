# SPDX-License-Identifier: MPL-2.0
# Build the single RV32 TxPlane guest kernel.elf.

TARGET := riscv32im-unknown-none-elf
CONFIGURE := $(abspath ../scripts/configure.py)
CONFIG_PYTHON := $(or $(TXPLANE_CONFIG_PYTHON),python3)
PROFILE ?= $(shell $(CONFIG_PYTHON) -B $(CONFIGURE) value --field build.kernel_profile)
# Optional non-ABI Cargo features are passed through explicitly.
FUNCTION_LOCATION ?= $(shell $(CONFIG_PYTHON) -B $(CONFIGURE) value --field kernel.function_location)
# An explicit Make selector is a registered recipe; inherited environment
# selectors remain compatibility requests and must agree with the resolver.
ifeq ($(origin FUNCTION_LOCATION),command line)
TXPLANE_CONFIG_RECIPES += $(if $(filter host-reference,$(FUNCTION_LOCATION)),coin-host,$(if $(filter kernel-builtin,$(FUNCTION_LOCATION)),coin-builtin,$(if $(filter kernel-module,$(FUNCTION_LOCATION)),coin-module)))
endif
COIN_FEATURE := $(if $(filter host-reference,$(FUNCTION_LOCATION)),coin-host,$(if $(filter kernel-builtin,$(FUNCTION_LOCATION)),coin-builtin,$(if $(filter kernel-module,$(FUNCTION_LOCATION)),coin-module,invalid-coin-location)))
FEATURES ?=
# Coin location is a build choice; Kernel release selection is independent.
empty :=
space := $(empty) $(empty)
comma := ,
REQUESTED_FEATURES := $(strip $(subst $(comma),$(space),$(FEATURES)))
ifneq ($(filter capacity-observation security-evidence e07-stage-trace opt011-borrowed-audit e07-context-missing e07-context-corrupt e07-context-stale e07-static-context-missing e07-static-context-corrupt,$(REQUESTED_FEATURES)),)
TXPLANE_CONFIG_RECIPES += diagnostic
endif
export TXPLANE_CONFIG_RECIPES
ACTIVE_FEATURES := $(REQUESTED_FEATURES) $(COIN_FEATURE)
CARGO_EXTRA_FEATURES := $(subst $(space),$(comma),$(ACTIVE_FEATURES))
KERNEL_RELEASE := $(if $(filter kernel-release-v2,$(ACTIVE_FEATURES)),2,1)
# Suite selection changes the protocol, never the address-space layout.
ABI_SUITE ?= 7
ABI_FEATURE := stable-v1
ROOT := $(abspath .)
KERNEL_TOOLCHAIN := $(shell sed -n 's/^channel = "\(.*\)"/\1/p' '$(ROOT)/rust-toolchain.toml')
KERNEL_SYSROOT := $(shell rustup run '$(KERNEL_TOOLCHAIN)' rustc --print sysroot 2>/dev/null)
KERNEL_HOST_TRIPLE := $(shell rustup run '$(KERNEL_TOOLCHAIN)' rustc -vV 2>/dev/null | sed -n 's/^host: //p')
KERNEL_LLVM_BIN := $(KERNEL_SYSROOT)/lib/rustlib/$(KERNEL_HOST_TRIPLE)/bin
# llvm-tools-preview is pinned with the Kernel toolchain. Its binaries live
# outside rustup's proxy directory, so publish them to every check recipe.
export TXPLANE_CONFIG_SOURCE_ROOT := $(abspath ..)
export PATH := $(KERNEL_LLVM_BIN):$(PATH)
CARGO_TARGET_DIR ?= $(ROOT)/target
SHARED_ABI_ROOT ?= $(abspath $(CARGO_TARGET_DIR))/shared-source
OUT_DIR := $(CARGO_TARGET_DIR)/$(TARGET)/$(PROFILE)
BIN := $(OUT_DIR)/minikernel
KERNEL_ELF := kernel.elf
# Keep in sync with .cargo/config.toml (T1-B1: static reloc; Guest ISA = RV32IM, no C/A).
RUSTFLAGS ?= -C relocation-model=static -C link-arg=--no-relax -C link-arg=-zmax-page-size=4096
# Absolute checkout/sysroot paths must not change a published Kernel image.
KERNEL_REMAP_FLAGS := --remap-path-prefix=$(abspath $(ROOT)/..)=/txplane --remap-path-prefix=$(KERNEL_SYSROOT)=/rust-toolchain \
	--remap-path-prefix=$(ROOT)/target/shared-source=/txplane --remap-path-prefix=target/shared-source=/txplane
KERNEL_REMAP_FLAGS += --remap-path-prefix=$(SHARED_ABI_ROOT)=/txplane

OBJCOPY := $(KERNEL_LLVM_BIN)/llvm-objcopy

STRIP := $(or $(wildcard $(KERNEL_LLVM_BIN)/llvm-strip),$(shell command -v llvm-strip 2>/dev/null || command -v riscv32-unknown-elf-strip 2>/dev/null || true))

.PHONY: all stable-release1 stable-release2 clean check-layout check-reloc check-release check-retired check-selection check-suite check-terminal check-toolchain check-unsafe prepare-shared-abi cargo-build

all: check-selection check-retired check-unsafe $(KERNEL_ELF)

check-selection:
	@$(CONFIG_PYTHON) -B $(CONFIGURE) check >/dev/null
	@if [ "$(COIN_FEATURE)" = invalid-coin-location ]; then echo "ERROR: unsupported FUNCTION_LOCATION=$(FUNCTION_LOCATION)" >&2; exit 2; fi
	@if [ '$(ABI_SUITE)' != 7 ]; then \
		echo 'ERROR: Stable ABI V1 requires ABI_SUITE=7; historical Kernel builds are retired' >&2; \
		exit 2; \
	fi

stable-release1:
	$(MAKE) ABI_SUITE=7 FEATURES= KERNEL_ELF='$(CARGO_TARGET_DIR)/kernel-stable-release1.elf' all

stable-release2:
	$(MAKE) ABI_SUITE=7 FEATURES=kernel-release-v2 KERNEL_ELF='$(CARGO_TARGET_DIR)/kernel-stable-release2.elf' all

check-reloc:
	@bash scripts/check-kernel-reloc.sh

check-layout: check-selection $(KERNEL_ELF)
	@bash scripts/check-kernel-layout.sh $(KERNEL_ELF)

check-terminal: check-selection $(KERNEL_ELF)
	@bash scripts/check-kernel-terminal.sh $(BIN)

check-suite: check-selection $(KERNEL_ELF)
	@bash scripts/check-kernel-suite.sh $(BIN) $(ABI_SUITE)

check-release: check-selection $(KERNEL_ELF)
	@bash scripts/check-kernel-release.sh $(BIN) $(KERNEL_RELEASE)

check-retired:
	@bash scripts/check-retired-interfaces.sh

check-unsafe:
	@bash scripts/check-unsafe-boundary.sh --final

$(KERNEL_ELF): check-selection cargo-build
	@mkdir -p '$(dir $(KERNEL_ELF))'
	@bash scripts/check-kernel-reloc.sh
	@bash scripts/check-kernel-layout.sh '$(BIN)'
	@bash scripts/check-kernel-terminal.sh '$(BIN)'
	@bash scripts/check-kernel-suite.sh '$(BIN)' '$(ABI_SUITE)'
	@bash scripts/check-kernel-release.sh '$(BIN)' '$(KERNEL_RELEASE)'
	@$(CONFIG_PYTHON) -B ../scripts/acceptance/check-kernel-config.py '$(BIN)'
# LLD retains the maximum input alignment (16) in the section header even
# when the explicit BSS start is only word-aligned. Correct that declaration;
# input symbol addresses/alignment and every PT_LOAD byte stay unchanged.
	@set -eu; temporary="$$(mktemp '$@.tmp.XXXXXX')"; trap 'rm -f "$$temporary"' EXIT HUP INT TERM; \
		if [ -n '$(STRIP)' ]; then \
			'$(STRIP)' -w --keep-symbol='*discard_failed_effects*' -o "$$temporary" '$(BIN)'; \
		else cp '$(BIN)' "$$temporary"; fi; \
		'$(OBJCOPY)' --set-section-alignment .bss=4 "$$temporary"; \
		$(CONFIG_PYTHON) -B ../scripts/acceptance/check-kernel-config.py "$$temporary"; \
		if cmp -s "$$temporary" '$@'; then \
			echo 'Reused unchanged TxPlane guest $(KERNEL_ELF) ($(PROFILE))'; \
		else mv "$$temporary" '$@'; echo 'Built TxPlane guest $(KERNEL_ELF) ($(PROFILE))'; fi
	@wc -c '$@' | awk '{print "  size:", $$1, "B"}'

ifneq ($(CARGO_EXTRA_FEATURES),)
CARGO_FEATURE_ARGS := --no-default-features --features '$(ABI_FEATURE),$(CARGO_EXTRA_FEATURES)'
else
CARGO_FEATURE_ARGS := --no-default-features --features '$(ABI_FEATURE)'
endif

# PHONY on purpose: cargo owns freshness, otherwise a stale $(BIN) is never relinked.
check-toolchain:
	@test -n '$(KERNEL_SYSROOT)' || { echo 'Install the pinned Kernel toolchain: rustup toolchain install $(KERNEL_TOOLCHAIN) --component rust-src,llvm-tools-preview' >&2; exit 2; }
	@rustup run '$(KERNEL_TOOLCHAIN)' rustc --version --verbose
	@rustup run '$(KERNEL_TOOLCHAIN)' cargo --version --verbose

# Cargo hashes absolute paths for dependencies outside its workspace. A fresh
# build-only mirror gives the shared crate a stable workspace-relative identity.
# Its source and inherited package metadata still come from the repository root.
prepare-shared-abi:
	python3 -B scripts/prepare-shared-abi.py '$(abspath $(ROOT)/..)' '$(SHARED_ABI_ROOT)'

cargo-build: check-selection check-toolchain prepare-shared-abi
	cd '$(ROOT)' && CARGO_TARGET_DIR='$(CARGO_TARGET_DIR)' RUSTFLAGS='$(RUSTFLAGS) $(KERNEL_REMAP_FLAGS)' \
		$(CONFIG_PYTHON) -B ../scripts/txplane-build.py cargo +$(KERNEL_TOOLCHAIN) build --locked \
		--config 'paths=["$(SHARED_ABI_ROOT)/common/txplane_abi","$(SHARED_ABI_ROOT)/common/txplane_coin"]' \
		-Z build-std=core,alloc \
		--target '$(TARGET)' \
		-p minikernel \
		--bin minikernel \
		--profile '$(PROFILE)' \
		$(CARGO_FEATURE_ARGS)

clean:
	cd '$(ROOT)' && CARGO_TARGET_DIR='$(CARGO_TARGET_DIR)' cargo clean -p minikernel
	rm -f '$(KERNEL_ELF)' '$(CARGO_TARGET_DIR)/kernel-stable-release1.elf' \
		'$(CARGO_TARGET_DIR)/kernel-stable-release2.elf' '$(BIN)'
