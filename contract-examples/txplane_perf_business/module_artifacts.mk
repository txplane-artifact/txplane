# Shared rules; retain this example as the root for local configuration.
CONTRACT_RULES_ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
include $(CONTRACT_RULES_ROOT)../../sdk-and-tools/crates/txplane-build/make/module_artifacts.mk
