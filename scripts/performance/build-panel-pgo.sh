#!/usr/bin/env bash
# Compile and train after pgo_panel.py prepare; output is required.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ "${1-}" == --refine ]]; then
    shift
    exec python3 -B "$script_dir/pgo_refine.py" build "$@"
fi
exec python3 -B "$script_dir/pgo_panel.py" build "$@"
