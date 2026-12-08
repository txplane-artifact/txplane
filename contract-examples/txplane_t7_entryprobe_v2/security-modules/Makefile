# Build T7 SECURITY modules from Rust source through txplane-security-sdk.
# Users write a no_std Rust handler; this Makefile owns the RV32 ET_DYN
# target, the fixed entry symbol, and TXAR packaging details.
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
SECURITY_RUSTC ?= cargo
RISCV32_READELF ?= $(RISCV_TOOLCHAIN)/bin/riscv32-linux-musl-readelf
SECURITY_MODULE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
SECURITY_PACK_ROOT ?= $(abspath $(SECURITY_MODULE_DIR)/../../../sdk-and-tools)
SECURITY_PACK ?= cd "$(SECURITY_PACK_ROOT)" && python3 -B "$(SECURITY_PACK_ROOT)/../scripts/txplane-build.py" run cargo run --offline --quiet -p txplane-kernel-module --bin txplane-security-pack --
SECURITY_TARGET_JSON ?= $(abspath $(SECURITY_MODULE_DIR)/../.platform/riscv32im-unknown-linux-musl.json)
SECURITY_TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR)/txplane-entryprobe-security,$(SECURITY_MODULE_DIR)/target)
CARGO_MODULE := python3 "$(SECURITY_PACK_ROOT)/crates/txplane-build/scripts/cargo_module.py"
ENSURE_RISCV_TOOLCHAIN ?= $(SECURITY_PACK_ROOT)/prebuilt-tools/install-riscv32g-musl.sh

OUT_DIR := out

ELFS := \
	$(OUT_DIR)/decision_guard_allow.elf \
	$(OUT_DIR)/decision_guard_deny.elf \
	$(OUT_DIR)/cross_domain_guard.elf \
	$(OUT_DIR)/argument_constraint_guard.elf \
	$(OUT_DIR)/effect_commitment_guard.elf \
	$(OUT_DIR)/kcall_request_guard.elf \
	$(OUT_DIR)/kcall_function_guard.elf

ARTIFACTS := \
	$(OUT_DIR)/decision_guard_allow.txar \
	$(OUT_DIR)/decision_guard_deny.txar \
	$(OUT_DIR)/cross_domain_guard.txar \
	$(OUT_DIR)/argument_constraint_guard.txar \
	$(OUT_DIR)/effect_commitment_guard.txar \
	$(OUT_DIR)/kcall_request_guard.txar \
	$(OUT_DIR)/kcall_function_guard.txar

STABLE_SECURITY_ARTIFACT := $(OUT_DIR)/decision_guard_deny_stable.txar

SDK := $(SECURITY_PACK_ROOT)/crates/txplane-security-sdk
# Cargo remains responsible for dependency/cfg/build-script freshness.
.PHONY: force-cargo-check
force-cargo-check:
$(ELFS) $(OUT_DIR)/decision_guard_deny_stable.elf: force-cargo-check
# Packaging also depends on the host packer's transitive ABI dependencies.
# An unchanged guest ELF does not imply unchanged TXAR metadata. Let Cargo
# check the complete packer dependency graph instead of duplicating it here.
.PHONY: force-security-pack
force-security-pack:
TXAR_PACKER_PREREQS := force-security-pack

.DEFAULT_GOAL := all

.PHONY: all
all: $(ARTIFACTS)

.PHONY: ensure-riscv-toolchain
ensure-riscv-toolchain:
	@RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" "$(ENSURE_RISCV_TOOLCHAIN)" ensure

$(OUT_DIR):
	@mkdir -p "$@"

# Each Rust module gets its own Cargo target directory. This is important for
# the two decision_guard variants, whose feature sets intentionally differ.
define build_security_module
	@RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" \
		CARGO_TARGET_DIR="$(SECURITY_TARGET_DIR)/$(2)" \
		$(CARGO_MODULE) --artifact-name "$(1)" --output "$@" --keep-unchanged -- \
		$(SECURITY_RUSTC) build --offline --release \
			--target "$(SECURITY_TARGET_JSON)" \
			--manifest-path "$(SECURITY_MODULE_DIR)/$(1)/Cargo.toml" $(if $(3),--features "$(3)")
endef

# Publish only successful output, preserving timestamps when bytes match.
define pack_security_module
	@set -e; temporary=$$(mktemp "$(abspath $@).tmp.XXXXXX"); \
	trap 'rm -f "$$temporary"' EXIT HUP INT TERM; \
	( $(SECURITY_PACK) pack --input "$(abspath $<)" --output "$$temporary" $(1) ); \
	cmp -s "$$temporary" "$(abspath $@)" || mv -f "$$temporary" "$(abspath $@)"
endef

$(OUT_DIR)/decision_guard_allow.elf: $(SECURITY_MODULE_DIR)/decision_guard/src/lib.rs $(SDK)/src/lib.rs | ensure-riscv-toolchain $(OUT_DIR)
	$(call build_security_module,decision_guard,decision-allow,)

$(OUT_DIR)/decision_guard_deny.elf: $(SECURITY_MODULE_DIR)/decision_guard/src/lib.rs $(SDK)/src/lib.rs | ensure-riscv-toolchain $(OUT_DIR)
	$(call build_security_module,decision_guard,decision-deny,deny)

$(OUT_DIR)/cross_domain_guard.elf: $(SECURITY_MODULE_DIR)/cross_domain_guard/src/lib.rs $(SDK)/src/lib.rs | ensure-riscv-toolchain $(OUT_DIR)
	$(call build_security_module,cross_domain_guard,cross-domain,)

$(OUT_DIR)/decision_guard_deny_stable.elf: $(SECURITY_MODULE_DIR)/decision_guard/src/lib.rs $(SECURITY_MODULE_DIR)/build.rs $(SECURITY_MODULE_DIR)/../.platform/txplane-security.ld $(SDK)/src/lib.rs | ensure-riscv-toolchain $(OUT_DIR)
	$(call build_security_module,decision_guard,decision-deny-stable,deny profile-error)

$(OUT_DIR)/argument_constraint_guard.elf: $(SECURITY_MODULE_DIR)/argument_constraint_guard/src/lib.rs $(SDK)/src/lib.rs | ensure-riscv-toolchain $(OUT_DIR)
	$(call build_security_module,argument_constraint_guard,argument-constraint,)

$(OUT_DIR)/effect_commitment_guard.elf: $(SECURITY_MODULE_DIR)/effect_commitment_guard/src/lib.rs $(SDK)/src/lib.rs | ensure-riscv-toolchain $(OUT_DIR)
	$(call build_security_module,effect_commitment_guard,effect-commitment,)

$(OUT_DIR)/kcall_request_guard.elf: $(SECURITY_MODULE_DIR)/kcall_request_guard/src/lib.rs $(SDK)/src/lib.rs | ensure-riscv-toolchain $(OUT_DIR)
	$(call build_security_module,kcall_request_guard,kcall-request,)

$(OUT_DIR)/kcall_function_guard.elf: $(SECURITY_MODULE_DIR)/kcall_request_guard/src/lib.rs $(SDK)/src/lib.rs | ensure-riscv-toolchain $(OUT_DIR)
	$(call build_security_module,kcall_request_guard,kcall-function-borrowed,borrowed-function)

$(OUT_DIR)/decision_guard_allow.txar: $(OUT_DIR)/decision_guard_allow.elf $(TXAR_PACKER_PREREQS)
	$(call pack_security_module,--module-id 16 --hook-mask 1 --stack-budget 1024)

$(OUT_DIR)/decision_guard_deny.txar: $(OUT_DIR)/decision_guard_deny.elf $(TXAR_PACKER_PREREQS)
	$(call pack_security_module,--module-id 17 --hook-mask 1 --stack-budget 1024 --error-code 77)

$(OUT_DIR)/cross_domain_guard.txar: $(OUT_DIR)/cross_domain_guard.elf $(TXAR_PACKER_PREREQS)
	$(call pack_security_module,--module-id 21 --hook-mask 1 --stack-budget 1024 --error-code 78)

$(OUT_DIR)/argument_constraint_guard.txar: $(OUT_DIR)/argument_constraint_guard.elf $(TXAR_PACKER_PREREQS)
	$(call pack_security_module,--module-id 18 --hook-mask 1 --stack-budget 1024 --error-code 77)

$(OUT_DIR)/effect_commitment_guard.txar: $(OUT_DIR)/effect_commitment_guard.elf $(TXAR_PACKER_PREREQS)
	$(call pack_security_module,--module-id 19 --hook-mask 4 --stack-budget 1024 --error-code 77)

$(OUT_DIR)/kcall_request_guard.txar: $(OUT_DIR)/kcall_request_guard.elf $(TXAR_PACKER_PREREQS)
	$(call pack_security_module,--module-id 20 --hook-mask 2 --stack-budget 1024 --error-code 77)

$(OUT_DIR)/kcall_function_guard.txar: $(OUT_DIR)/kcall_function_guard.elf $(TXAR_PACKER_PREREQS)
	$(call pack_security_module,--module-id 20 --hook-mask 2 --abi-version 4 --stack-budget 1024 --error-code 77)

$(STABLE_SECURITY_ARTIFACT): $(OUT_DIR)/decision_guard_deny_stable.elf $(TXAR_PACKER_PREREQS)
	$(call pack_security_module,--module-id 33 --hook-mask 1 --stack-budget 1024 --error-code 0x8303)

.PHONY: stable check-stable
stable: $(STABLE_SECURITY_ARTIFACT) $(OUT_DIR)/kcall_function_guard.txar

check-stable: stable
	$(SECURITY_PACK) verify "$(abspath $(STABLE_SECURITY_ARTIFACT))"
	$(SECURITY_PACK) verify "$(abspath $(OUT_DIR)/kcall_function_guard.txar)" --target-profile stable-v1
	@echo "Validated Stable V1 typed SECURITY ELF and TXAR artifact."

.PHONY: check
check: all
	@for elf in $(ELFS); do \
		"$(RISCV32_READELF)" -h "$$elf" | grep -q "Class:[[:space:]]*ELF32" || exit 1; \
		"$(RISCV32_READELF)" -h "$$elf" | grep -q "Machine:[[:space:]]*RISC-V" || exit 1; \
		"$(RISCV32_READELF)" -h "$$elf" | grep -q "Type:[[:space:]]*DYN" || exit 1; \
	done
	@for artifact in $(foreach artifact,$(ARTIFACTS),$(abspath $(artifact))); do \
		$(SECURITY_PACK) verify "$$artifact" || exit 1; \
	done
	@echo "Validated $(words $(ELFS)) Rust RV32 security ELFs and TXAR artifacts."

.PHONY: check-execution
check-execution: all
	cd "$(SECURITY_PACK_ROOT)" && T7_SECURITY_OUT="$(abspath $(OUT_DIR))" \
		python3 -B "$(SECURITY_PACK_ROOT)/../scripts/txplane-build.py" run cargo test --offline --manifest-path "$(SECURITY_MODULE_DIR)/../security-tests/Cargo.toml"

.PHONY: clean
clean:
	@rm -rf "$(OUT_DIR)" "$(SECURITY_TARGET_DIR)"
