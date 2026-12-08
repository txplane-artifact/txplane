#!/bin/sh
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
exec python3 -B "$script_dir/../../scripts/environment/install_musl_toolchain.py" "$@"
