ROOT := $(abspath ../../..)
RISCV_TOOLCHAIN ?= /opt/riscv32g-musl-new
export RISCV_TOOLCHAIN
CARGO_MODULE := python3 "$(ROOT)/sdk-and-tools/crates/txplane-build/scripts/cargo_module.py"
TARGET := $(ROOT)/contract-examples/txplane_t7_reentry_pair/.platform/riscv32im-unknown-linux-musl.json
MODULES := callback_topology_guard no_reentry grant_shape_guard effect_commitment_guard
PACK := cd $(ROOT)/sdk-and-tools && python3 -B "$(ROOT)/scripts/txplane-build.py" run cargo run --offline --quiet -p txplane-kernel-module --bin txplane-security-pack --
.PHONY: all check $(MODULES)
all: $(MODULES) fault-probe

# N17 is isolated from the four production-example security artifacts.
.PHONY: fault-probe
fault-probe:
	$(CARGO_MODULE) --artifact-name fault_probe --output out/fault_probe.elf --keep-unchanged -- cargo build --offline --release --target "$(TARGET)" -p fault_probe
	$(PACK) pack --input $(CURDIR)/out/fault_probe.elf --output $(CURDIR)/out/fault_probe.txar --module-id 92 --hook-mask 1 --stack-budget 1024
	$(PACK) verify $(CURDIR)/out/fault_probe.txar
$(MODULES):
	$(CARGO_MODULE) --artifact-name "$@" --output "out/$@.elf" --keep-unchanged -- cargo build --offline --release --target "$(TARGET)" -p $@
	$(PACK) pack --input $(CURDIR)/out/$@.elf --output $(CURDIR)/out/$@.txar --module-id $(if $(filter no_reentry,$@),91,$(if $(filter callback_topology_guard,$@),92,$(if $(filter grant_shape_guard,$@),93,94))) --hook-mask $(if $(filter effect_commitment_guard,$@),4,1) --stack-budget 1024 --error-code $(if $(filter grant_shape_guard,$@),78 --error-code 79 --error-code 80,$(if $(filter effect_commitment_guard,$@),81 --error-code 82 --error-code 83,77))
	$(PACK) verify $(CURDIR)/out/$@.txar
check: all
	cd $(ROOT) && T9_SECURITY_OUT=$(CURDIR)/out python3 -B "$(ROOT)/scripts/txplane-build.py" run cargo test --offline --locked --manifest-path $(CURDIR)/../security-tests/Cargo.toml
