PROJECT_NAME = call_router
ifeq ($(CALL_ROUTER_ACCEPTANCE),1)
# CARGO_FLAGS is part of the shared finished-module reuse input digest.
CARGO_FLAGS += --features call-args-acceptance
endif
include ../../module_artifacts.mk
