#!/bin/bash
# Write <artifact>.provenance.json beside a finished guest artifact.
# The dependency identity is computed from the current local ABI and SDK sources.

set -euo pipefail

if [[ $# -ne 1 || -z "${1:-}" ]]; then
    echo "usage: write-txplane-provenance.sh <artifact>" >&2
    exit 2
fi

artifact=$1
if [[ ! -f "$artifact" ]]; then
    echo "provenance: missing artifact $artifact" >&2
    exit 1
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec "${TXPLANE_CONFIG_PYTHON:-python3}" -B "$script_dir/txplane-compile-id.py" stamp "$artifact"
