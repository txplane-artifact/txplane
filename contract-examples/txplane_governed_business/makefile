# Each business member is a separate BPA; the invalid selection fixture must
# never be bundled into the positive transaction's entry metadata.
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
MODULES := guarded_business kcall_business forbidden_entry
OUT_DIR := $(MAKEFILE_DIR)out
GOVERNANCE_BUILD ?= 1
include config_abi_v2.mk

.DEFAULT_GOAL := all
.PHONY: all bpa check verify-bpa verify-composition governance security $(MODULES)
all: verify-composition

$(MODULES):
	$(MAKE) -C modules/$@ artifacts
	@mkdir -p "$(OUT_DIR)"
	$(RUST_BPA_PACK) pack $(TXPLANE_TARGET_ARGS) --module "$(MAKEFILE_DIR)modules/$@" -o "$(OUT_DIR)/$@.bpa"

bpa: $(MODULES)

governance:
ifeq ($(GOVERNANCE_BUILD),1)
	$(MAKE) -C ../txplane_t8_governance governance-bpa
else
	$(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(MAKEFILE_DIR)../txplane_t8_governance/out/txplane_t8_governance.bpa"
endif

security:
	$(MAKE) -C security-modules check

check: bpa security
verify-bpa: bpa
	@for member in $(MODULES); do $(RUST_BPA_PACK) verify $(TXPLANE_TARGET_ARGS) -i "$(OUT_DIR)/$$member.bpa" || exit 1; done

verify-composition: verify-bpa governance security
	$(RUST_BPA_PACK) verify-composition --input "$(MAKEFILE_DIR)composition.json" --report "$(OUT_DIR)/composition-report.json"
