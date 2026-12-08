# Shared finished-module reuse gate. Included after a module defines its paths.
TXPLANE_REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
COMPILE_ID_HELPER := $(TXPLANE_REPO_ROOT)/scripts/build_tools/txplane-compile-id.py
TXPLANE_CONFIG_PYTHON ?= python3

ifneq ($(realpath $(SDK_ROOT)),$(realpath $(TXPLANE_REPO_ROOT)/sdk-and-tools))
$(error module artifact reuse requires the local sdk-and-tools directory)
endif

.PHONY: artifacts
artifacts:
	@set -e; \
	input=$$("$(TXPLANE_CONFIG_PYTHON)" "$(COMPILE_ID_HELPER)" module-input "$(MAKEFILE_DIR)" \
		--option="CARGOFLAGS=$(CARGOFLAGS)" --option="CARGO_FLAGS=$(CARGO_FLAGS)" \
		--option="TARGET_JSON=$(TARGET_JSON)" --target-json="$(TARGET_JSON)" \
		--option="META_TOOLCHAIN=$(META_TOOLCHAIN)" --option="META_TARGET=$(META_TARGET)" \
		--option="RISCV_TOOLCHAIN=$(RISCV_TOOLCHAIN)" --option="RISCV_TOOLCHAIN_MODE=$(RISCV_TOOLCHAIN_MODE)" \
		--option="CARGO_ARTIFACT_NAME=$(CARGO_ARTIFACT_NAME)" --option="APP_NAME=$(APP_NAME)" --option="PROJECT_NAME=$(PROJECT_NAME)" \
		--option="CARGO_TARGET_DIR=$(CARGO_TARGET_DIR)" --option="TXPLANE_TARGET_PROFILE=$(TXPLANE_TARGET_PROFILE)" \
		--option="TXPLANE_BUILD_TOOL_ID=$${TXPLANE_BUILD_TOOL_ID:-}" \
		--option="RUSTFLAGS=$${RUSTFLAGS:-}" --option="CARGO_ENCODED_RUSTFLAGS=$${CARGO_ENCODED_RUSTFLAGS:-}" \
		--option="OBJCOPY=$(OBJCOPY)" --option="STRIP=$(STRIP)" \
		--abi-input="$(ABI_DEPS_0X1)" --runtime-input="$(RUNTIME_OUT)"); \
	if "$(TXPLANE_CONFIG_PYTHON)" "$(COMPILE_ID_HELPER)" check "$(OUT_DIR)/$(APP_NAME).so" --input-digest "$$input" \
		--related "$(OUT_DIR)/package.abi" \
		--related "$(OUT_DIR)/$(PROJECT_NAME)_struct_layouts.yaml"; then \
		echo "Reusing $(PROJECT_NAME) artifacts"; \
	else \
		id=$$("$(TXPLANE_CONFIG_PYTHON)" "$(COMPILE_ID_HELPER)" id); \
		"$(TXPLANE_CONFIG_PYTHON)" "$(COMPILE_ID_HELPER)" cargo-config "$(OUT_DIR)/txplane-depend-compile.toml" \
			--target-json "$(TARGET_JSON)"; \
		( if [ -n "$${RUSTFLAGS:-}" ]; then \
			RUSTFLAGS="$$RUSTFLAGS --cfg=txplane_depend_compile_id=\"$$id\""; export RUSTFLAGS; \
		  fi; \
		  if [ -n "$${CARGO_ENCODED_RUSTFLAGS:-}" ]; then \
			CARGO_ENCODED_RUSTFLAGS="$${CARGO_ENCODED_RUSTFLAGS}$$(printf '\037')--cfg=txplane_depend_compile_id=\"$$id\""; export CARGO_ENCODED_RUSTFLAGS; \
		  fi; \
		  TXPLANE_CARGO_CONFIG="--config=$(OUT_DIR)/txplane-depend-compile.toml" \
			"$(TXPLANE_CONFIG_PYTHON)" -B "$(TXPLANE_REPO_ROOT)/scripts/txplane-build.py" run \
			$(MAKE) -f "$(abspath $(firstword $(MAKEFILE_LIST)))" build strip meta check-abi-bpa ); \
		current_id=$$("$(TXPLANE_CONFIG_PYTHON)" "$(COMPILE_ID_HELPER)" id); \
		if [ "$$current_id" != "$$id" ]; then \
			echo "compile inputs changed during build; rerun make artifacts" >&2; exit 1; \
		fi; \
		input=$$("$(TXPLANE_CONFIG_PYTHON)" "$(COMPILE_ID_HELPER)" module-input "$(MAKEFILE_DIR)" \
			--option="CARGOFLAGS=$(CARGOFLAGS)" --option="CARGO_FLAGS=$(CARGO_FLAGS)" \
			--option="TARGET_JSON=$(TARGET_JSON)" --target-json="$(TARGET_JSON)" \
			--option="META_TOOLCHAIN=$(META_TOOLCHAIN)" --option="META_TARGET=$(META_TARGET)" \
			--option="RISCV_TOOLCHAIN=$(RISCV_TOOLCHAIN)" --option="RISCV_TOOLCHAIN_MODE=$(RISCV_TOOLCHAIN_MODE)" \
			--option="CARGO_ARTIFACT_NAME=$(CARGO_ARTIFACT_NAME)" --option="APP_NAME=$(APP_NAME)" --option="PROJECT_NAME=$(PROJECT_NAME)" \
			--option="CARGO_TARGET_DIR=$(CARGO_TARGET_DIR)" --option="TXPLANE_TARGET_PROFILE=$(TXPLANE_TARGET_PROFILE)" \
		--option="TXPLANE_BUILD_TOOL_ID=$${TXPLANE_BUILD_TOOL_ID:-}" \
			--option="RUSTFLAGS=$${RUSTFLAGS:-}" --option="CARGO_ENCODED_RUSTFLAGS=$${CARGO_ENCODED_RUSTFLAGS:-}" \
			--option="OBJCOPY=$(OBJCOPY)" --option="STRIP=$(STRIP)" \
			--abi-input="$(ABI_DEPS_0X1)" --runtime-input="$(RUNTIME_OUT)"); \
		"$(TXPLANE_CONFIG_PYTHON)" "$(COMPILE_ID_HELPER)" stamp "$(OUT_DIR)/$(APP_NAME).so" --input-digest "$$input" \
			--related "$(OUT_DIR)/package.abi" \
			--related "$(OUT_DIR)/$(PROJECT_NAME)_struct_layouts.yaml"; \
	fi
