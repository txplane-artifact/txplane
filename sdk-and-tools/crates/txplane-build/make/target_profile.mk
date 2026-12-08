# Ordinary builds select a runtime target explicitly. Generic tool format checks
# remain available for intentionally incompatible/negative fixture production.
TXPLANE_CONFIG_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../../../..)
TXPLANE_CONFIG_PYTHON ?= python3
ifeq ($(TXPLANE_TARGET_PROFILE),format-only)
TXPLANE_CONFIG_RECIPES += format-only
export TXPLANE_CONFIG_RECIPES
endif
TXPLANE_TARGET_PROFILE ?= $(shell $(TXPLANE_CONFIG_PYTHON) -B $(TXPLANE_CONFIG_ROOT)/scripts/configure.py value --field toolchain.target_profile)
export TXPLANE_TARGET_PROFILE
TXPLANE_PREPARED_ABI := $(shell $(TXPLANE_CONFIG_PYTHON) -B $(TXPLANE_CONFIG_ROOT)/scripts/configure.py generate --component abi)
TXPLANE_PREPARED_SDK := $(shell $(TXPLANE_CONFIG_PYTHON) -B $(TXPLANE_CONFIG_ROOT)/scripts/configure.py generate --component sdk)
export TXPLANE_PREPARED_ABI TXPLANE_PREPARED_SDK
ifeq ($(TXPLANE_TARGET_PROFILE),stable-v1)
TXPLANE_TARGET_ARGS := --target-profile stable-v1
else ifeq ($(TXPLANE_TARGET_PROFILE),format-only)
TXPLANE_TARGET_ARGS :=
else
$(error TXPLANE_TARGET_PROFILE must be stable-v1 or format-only)
endif
