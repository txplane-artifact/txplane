# Independent Rust -> immutable RV32 ET_DYN -> Suite4 TXAR build.
ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
SDK_ROOT ?= $(abspath $(ROOT)/../../../sdk-and-tools)
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
CARGO_MODULE := python3 "$(SDK_ROOT)/crates/txplane-build/scripts/cargo_module.py"
KERNEL_ELF ?= $(abspath $(SDK_ROOT)/../kernel/kernel.elf)
TARGET := $(abspath $(ROOT)/../.platform/riscv32im-unknown-linux-musl.json)
SECURITY_PACK ?= cd "$(SDK_ROOT)" && python3 -B "$(SDK_ROOT)/../scripts/txplane-build.py" run cargo run --quiet -p txplane-kernel-module --bin txplane-security-pack --
PACK_PREREQS := Makefile $(SDK_ROOT)/crates/txplane-kernel-module/src/artifact.rs $(SDK_ROOT)/crates/txplane-kernel-module/src/bin/txplane-security-pack.rs $(SDK_ROOT)/crates/txplane-kernel-module/src/elf.rs $(SDK_ROOT)/crates/txplane-artifact/src/lib.rs $(SDK_ROOT)/../common/txplane_abi/src/protocol/stable_v1/records/artifact/mod.rs
PACK_PREREQS += $(KERNEL_ELF) $(SDK_ROOT)/crates/txplane-kernel-module/src/module_analysis.rs
ARTIFACTS := out/range_guard.txar out/kcall_guard.txar out/kcall_guard_deny.txar
.DEFAULT_GOAL := all
.PHONY: all check force ensure
all: $(ARTIFACTS)
force:
ensure:
	@RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" "$(SDK_ROOT)/prebuilt-tools/install-riscv32g-musl.sh" ensure

out/%.elf: force | ensure
	RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" $(CARGO_MODULE) --artifact-name "$*" --output "$@" --keep-unchanged -- cargo build --release --target "$(TARGET)" -p $*

# Cargo checks freshness once per ELF; byte-identical outputs keep timestamps.
define pack
	@set -e; changed=0; test -f "$@" || changed=1; \
	for dep in $^; do test ! "$$dep" -nt "$@" || changed=1; done; \
	if test "$$changed" = 1; then \
	  $(SECURITY_PACK) pack --input "$(abspath $<)" --output "$(abspath $@)" --target-profile stable-v1 --kernel "$(abspath $(KERNEL_ELF))" $(1); \
	else \
	  $(SECURITY_PACK) verify "$(abspath $@)" --target-profile stable-v1 --kernel "$(abspath $(KERNEL_ELF))"; \
	fi
endef

out/range_guard.txar: out/range_guard.elf $(PACK_PREREQS)
	$(call pack,--module-id 2401 --hook-mask 1 --error-code 0x8401)

out/kcall_guard.txar: out/kcall_guard.elf $(PACK_PREREQS)
	$(call pack,--module-id 2402 --hook-mask 3 --error-code 0x8402 --config-hex 0400000000100000)

out/kcall_guard_deny.txar: out/kcall_guard.elf $(PACK_PREREQS)
	$(call pack,--module-id 2403 --hook-mask 3 --error-code 0x8402 --config-hex 0400000000000000)

.SECONDARY: out/range_guard.elf out/kcall_guard.elf
check: all
	@for artifact in $(ARTIFACTS); do $(SECURITY_PACK) verify "$(ROOT)/$$artifact" --target-profile stable-v1 --kernel "$(abspath $(KERNEL_ELF))" || exit 1; done
