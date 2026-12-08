RISCV32_AS ?= riscv64-unknown-elf-as
# The bare-metal GNU linker cannot emit ET_DYN. Use the pinned Rust toolchain's
# LLD, as the other immutable module producers do.
RISCV32_LD ?= $(shell rustc --print sysroot)/lib/rustlib/$(shell rustc -vV | sed -n 's/^host: //p')/bin/rust-lld
RISCV32_READELF ?= riscv64-unknown-elf-readelf
CARGO ?= cargo
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
CARGO_MODULE := python3 "$(abspath ../crates/txplane-build/scripts/cargo_module.py)"

OUT_DIR := out
GENERATED_DIR := generated
ABI_INC := $(GENERATED_DIR)/security_hook_abi_v4.inc
ABI_GENERATOR := tools/generate_security_hook_abi_v4.rs
ABI_GENERATOR_MANIFEST := Cargo.toml
ABI_GENERATOR_PACKAGE := txplane-security-hook-abi-generator
ABI_RUST_SOURCES := \
	../../common/txplane_abi/src/protocol/stable_v1/records/hook/typed.rs \
	../../common/txplane_abi/src/protocol/stable_v1/records/hook/helpers.rs \
	../../common/txplane_abi/src/suite/mod.rs
V4_ASM_SOURCES := \
	fault_guard.S \
	decision_guard.S \
	argument_constraint_guard.S \
	no_reentry.S \
	entry_form_guard.S \
	caller_relation_guard.S \
	required_capability_guard.S \
	grant_shape_guard.S \
	callback_topology_guard.S \
	event_schema_guard.S \
	kcall_caller_guard.S
ASM_SOURCES := $(sort $(wildcard *.S))
ASFLAGS := -march=rv32im -mabi=ilp32
LDFLAGS := -flavor gnu -m elf32lriscv -shared -Bsymbolic --no-relax -T module.ld

SUITE4_ELFS := \
	$(OUT_DIR)/decision_guard_allow.elf \
	$(OUT_DIR)/decision_guard_deny.elf \
	$(OUT_DIR)/argument_constraint_guard.elf \
	$(OUT_DIR)/argument_constraint_entryprobe.elf \
	$(OUT_DIR)/argument_constraint_fib.elf \
	$(OUT_DIR)/invalid_decision.elf \
	$(OUT_DIR)/invalid_error_code.elf \
	$(OUT_DIR)/stack_overflow.elf \
	$(OUT_DIR)/gas_loop.elf \
	$(OUT_DIR)/event_schema_guard.elf \
	$(OUT_DIR)/no_reentry.elf \
	$(OUT_DIR)/entry_form_guard.elf \
	$(OUT_DIR)/caller_relation_guard.elf \
	$(OUT_DIR)/required_capability_guard.elf \
	$(OUT_DIR)/grant_shape_guard.elf \
	$(OUT_DIR)/callback_topology_guard.elf \
	$(OUT_DIR)/kcall_caller_guard.elf



PROVENANCE_SH := ../../scripts/build_tools/write-txplane-provenance.sh
EFFECT_GUARD_ELFS := \
	$(OUT_DIR)/event_obligation_guard.elf \
	$(OUT_DIR)/system_effect_quota_guard.elf \
	$(OUT_DIR)/asset_recipient_guard.elf \
	$(OUT_DIR)/recipient_guard.elf \
	$(OUT_DIR)/global_transfer_policy_guard.elf \
	$(OUT_DIR)/grant_lineage_object_invariant_guard.elf

.DEFAULT_GOAL := all

.PHONY: all asm-offset stamp-provenance
all: asm-offset $(SUITE4_ELFS) stable-effect-guards stamp-provenance

stamp-provenance: $(SUITE4_ELFS) stable-effect-guards
	@set -e; for elf in $(SUITE4_ELFS) $(EFFECT_GUARD_ELFS); do \
		test -f "$$elf"; \
		$(PROVENANCE_SH) "$$elf"; \
	done

# The six retired ECR1 fixtures are rebuilt from one typed Rust implementation.
# Each feature produces a distinct immutable ELF; no runtime ABI guessing.
.PHONY: stable-effect-guards
stable-effect-guards: | $(OUT_DIR)
	@set -e; cache="$(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),$(CURDIR)/../../contract-examples/txplane_t7_entryprobe_v2/security-modules/target)"; \
	case "$$cache" in /*) ;; *) cache="$(CURDIR)/$$cache" ;; esac; \
	cd ../../contract-examples/txplane_t7_entryprobe_v2; \
	for pair in event-obligation:event_obligation_guard effect-quota:system_effect_quota_guard \
		asset-recipient:asset_recipient_guard recipient:recipient_guard \
		global-transfer:global_transfer_policy_guard grant-lineage:grant_lineage_object_invariant_guard; do \
		RISCV_TOOLCHAIN="$(RISCV_TOOLCHAIN)" CARGO_TARGET_DIR="$$cache" \
		$(CARGO_MODULE) --artifact-name effect_guards --output "$(CURDIR)/$(OUT_DIR)/$${pair#*:}.elf" --keep-unchanged -- $(CARGO) build --offline --manifest-path security-modules/Cargo.toml --release \
			--target "$(CURDIR)/../../contract-examples/txplane_t7_reentry_pair/.platform/riscv32im-unknown-linux-musl.json" \
			-p effect_guards --features "$${pair%%:*}"; \
	done


asm-offset: $(ABI_INC)

$(GENERATED_DIR):
	@mkdir -p $@

$(ABI_INC): $(ABI_GENERATOR) $(ABI_RUST_SOURCES) | $(GENERATED_DIR)
	python3 -B "$(abspath ../../scripts/txplane-build.py)" run $(CARGO) run --quiet --manifest-path $(ABI_GENERATOR_MANIFEST) \
		--bin generate_security_hook_abi_v4 -- $@

$(OUT_DIR):
	@mkdir -p $@

$(SUITE4_ELFS:.elf=.o): $(ABI_INC)
$(SUITE4_ELFS): module.ld

$(OUT_DIR)/decision_guard_allow.o: decision_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) \
		--defsym TXPLANE_DECISION_GUARD_RESULT=0 \
		-o $@ $<

$(OUT_DIR)/decision_guard_deny.o: decision_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) \
		--defsym TXPLANE_DECISION_GUARD_RESULT=1 \
		-o $@ $<

$(OUT_DIR)/decision_guard_allow.elf: $(OUT_DIR)/decision_guard_allow.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_decision_guard -o $@ $<

$(OUT_DIR)/decision_guard_deny.elf: $(OUT_DIR)/decision_guard_deny.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_decision_guard -o $@ $<

$(OUT_DIR)/argument_constraint_guard.o: argument_constraint_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) \
		--defsym TXPLANE_ARGUMENT_MIN=0 \
		--defsym TXPLANE_ARGUMENT_MAX=100 \
		-o $@ $<

$(OUT_DIR)/argument_constraint_guard.elf: $(OUT_DIR)/argument_constraint_guard.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_argument_constraint_guard -o $@ $<

$(OUT_DIR)/argument_constraint_entryprobe.o: argument_constraint_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) --defsym TXPLANE_ARGUMENT_MIN=0 \
		--defsym TXPLANE_ARGUMENT_MAX=100 --defsym TXPLANE_ARGUMENT_SELECTOR=1 -o $@ $<

$(OUT_DIR)/argument_constraint_fib.o: argument_constraint_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) --defsym TXPLANE_ARGUMENT_MIN=0 \
		--defsym TXPLANE_ARGUMENT_MAX=20 --defsym TXPLANE_ARGUMENT_SELECTOR=2 -o $@ $<

$(OUT_DIR)/argument_constraint_entryprobe.elf: $(OUT_DIR)/argument_constraint_entryprobe.o
	"$(RISCV32_LD)" $(LDFLAGS) --entry=security_hook_argument_constraint_guard -o $@ $<

$(OUT_DIR)/argument_constraint_fib.elf: $(OUT_DIR)/argument_constraint_fib.o
	"$(RISCV32_LD)" $(LDFLAGS) --entry=security_hook_argument_constraint_guard -o $@ $<

$(OUT_DIR)/invalid_decision.o: fault_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) --defsym TXPLANE_FAULT_KIND=1 -o $@ $<
$(OUT_DIR)/invalid_error_code.o: fault_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) --defsym TXPLANE_FAULT_KIND=2 -o $@ $<
$(OUT_DIR)/stack_overflow.o: fault_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) --defsym TXPLANE_FAULT_KIND=3 -o $@ $<
$(OUT_DIR)/gas_loop.o: fault_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) --defsym TXPLANE_FAULT_KIND=4 -o $@ $<
$(OUT_DIR)/invalid_decision.elf $(OUT_DIR)/invalid_error_code.elf $(OUT_DIR)/stack_overflow.elf $(OUT_DIR)/gas_loop.elf: %.elf: %.o
	"$(RISCV32_LD)" $(LDFLAGS) --entry=security_hook_fault_guard -o $@ $<

$(OUT_DIR)/event_schema_guard.o: event_schema_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) -o $@ $<

$(OUT_DIR)/event_schema_guard.elf: $(OUT_DIR)/event_schema_guard.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_event_schema_guard -o $@ $<

$(OUT_DIR)/no_reentry.o: no_reentry.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) -o $@ $<

$(OUT_DIR)/no_reentry.elf: $(OUT_DIR)/no_reentry.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_no_reentry -o $@ $<

$(OUT_DIR)/entry_form_guard.o: entry_form_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) -o $@ $<

$(OUT_DIR)/entry_form_guard.elf: $(OUT_DIR)/entry_form_guard.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_entry_form_guard -o $@ $<

$(OUT_DIR)/caller_relation_guard.o: caller_relation_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) \
		--defsym TXPLANE_TRUSTED_CALLER_SUBJECT_ID=0 \
		-o $@ $<

$(OUT_DIR)/caller_relation_guard.elf: $(OUT_DIR)/caller_relation_guard.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_caller_relation_guard -o $@ $<

$(OUT_DIR)/required_capability_guard.o: required_capability_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) \
		--defsym TXPLANE_REQUIRED_GRANT_COUNT=1 \
		-o $@ $<

$(OUT_DIR)/required_capability_guard.elf: $(OUT_DIR)/required_capability_guard.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_required_capability_guard -o $@ $<

$(OUT_DIR)/grant_shape_guard.o: grant_shape_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) \
		--defsym TXPLANE_EXPECTED_GRANT_COUNT=1 \
		-o $@ $<

$(OUT_DIR)/grant_shape_guard.elf: $(OUT_DIR)/grant_shape_guard.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_grant_shape_guard -o $@ $<

$(OUT_DIR)/callback_topology_guard.o: callback_topology_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) \
		--defsym TXPLANE_MAX_CALLBACK_ANCESTORS=1 \
		-o $@ $<

$(OUT_DIR)/callback_topology_guard.elf: $(OUT_DIR)/callback_topology_guard.o
	"$(RISCV32_LD)" $(LDFLAGS) \
		--entry=security_hook_callback_topology_guard -o $@ $<

$(OUT_DIR)/kcall_caller_guard.o: kcall_caller_guard.S | $(OUT_DIR)
	"$(RISCV32_AS)" $(ASFLAGS) \
		--defsym TXPLANE_ALLOWED_KCALL_ID=0x104 \
		--defsym TXPLANE_ALLOWED_CALLER_DOMAIN_ID=0 \
		-o $@ $<

$(OUT_DIR)/kcall_caller_guard.elf: $(OUT_DIR)/kcall_caller_guard.o
	"$(RISCV32_LD)" $(LDFLAGS) --entry=security_hook_kcall_caller_guard -o $@ $<

.PHONY: check check-asm-offset check-assembly-offsets check-output-isolation test-security-hooks
check: check-asm-offset check-assembly-offsets check-output-isolation all
	@for elf in $(SUITE4_ELFS); do \
		"$(RISCV32_READELF)" -h "$$elf" | grep -q "Class:[[:space:]]*ELF32" || exit 1; \
		"$(RISCV32_READELF)" -h "$$elf" | grep -q "Machine:[[:space:]]*RISC-V" || exit 1; \
	done
	@echo "Validated $(words $(SUITE4_ELFS)) Hook V4 RV32 security ELF fixtures."

check-asm-offset: $(ABI_INC)
	python3 -B "$(abspath ../../scripts/txplane-build.py)" run $(CARGO) run --quiet --manifest-path $(ABI_GENERATOR_MANIFEST) \
		--bin generate_security_hook_abi_v4 -- --check $(ABI_INC)

check-assembly-offsets: $(ABI_INC)
	@bash tools/check_v4_assembly_offsets.sh \
		--v4 $(V4_ASM_SOURCES) \
		--all $(ASM_SOURCES)

check-output-isolation: stable-effect-guards
	@for name in event_obligation_guard system_effect_quota_guard asset_recipient_guard recipient_guard global_transfer_policy_guard grant_lineage_object_invariant_guard; do \
		"$(RISCV32_READELF)" --dyn-syms "$(OUT_DIR)/$$name.elf" | grep -q security_hook_entry || exit 1; \
	done

# SDK-scoped smoke/regression gate. Typed-envelope policy tests remain in the
# complete T7 target until its runner binds migrated modules with Hook ABI V2.
test-security-hooks: check
	@bash tools/test_security_hooks.sh

.PHONY: clean
clean:
	@echo "Cleaning security ELF/object files, generated ABI include, and ABI generator binary..."
	@rm -rf "$(OUT_DIR)"
	@rm -f "$(ABI_INC)"
	$(CARGO) clean --manifest-path $(ABI_GENERATOR_MANIFEST) \
		--package $(ABI_GENERATOR_PACKAGE)
	@echo "Security-module clean complete."
