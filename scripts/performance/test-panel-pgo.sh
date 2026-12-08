#!/usr/bin/env bash
# Six passes with fresh processes and independent business/Gas/state validation.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ "${1-}" == --refine ]]; then
    shift
    exec python3 -B "$script_dir/pgo_refine.py" test "$@"
fi
exec python3 -B "$script_dir/pgo_panel.py" test "$@"
