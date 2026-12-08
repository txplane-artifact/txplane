#!/usr/bin/env bash
# The chain group's entry point for the repository-wide regression run.
#
# The work is done by the crate's own check script, which builds and tests both feature
# configurations. Keeping the real script next to the crate means a developer working on
# the chain runs exactly what the regression run does, rather than a second, thinner
# version of it that drifts.

set -euo pipefail

exec "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/txplane-chain/scripts/check.sh" "$@"
