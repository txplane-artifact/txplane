#!/usr/bin/env bash
# Public entry point for the shared TxPlane verification scheduler.
set -eu
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/environment/load-build-env.sh"
load_txplane_build_env "$script_dir/.."
exec "$script_dir/made_script/verify.sh" --public "$@"
