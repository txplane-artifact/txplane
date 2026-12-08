# Self-contained PIC Logical Module using framework Move types (object::UID, etc.).
PROJECT_NAME = fib
include ../../module_artifacts.mk

# Keep the release guest reproducible across checkout locations.
build: private CARGO_MODULE = "$(TXPLANE_CONFIG_PYTHON)" "$(MAKEFILE_DIR)/build_guest.py"
