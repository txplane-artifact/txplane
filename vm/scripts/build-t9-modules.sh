#!/usr/bin/env bash
# Separate members may overlap; build/strip/meta within each member stay ordered.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$REPO_ROOT/vm/scripts/acceptance-build-jobs.sh"
configure_acceptance_build_jobs
project="$(realpath "$1")"; shift
[[ $# -gt 0 ]] || exit 2
declare -A seen=()
members=("$@")
for member in "${members[@]}"; do
  [[ "$member" =~ ^modules/[a-z0-9_]+$ && -d "$project/$member" && -z "${seen[$member]:-}" ]] || exit 2
  seen[$member]=1
done
root="${TXPLANE_T9_BUILD_LOGS:-$project/target/module-builds}"
mkdir -p "$root"
logs="$(mktemp -d "$root/run-XXXXXX")"
trap 'acceptance_build_drain' EXIT
build_member() {
  local started=$SECONDS rc=0
  mkdir -p "$logs/${1##*/}.tmp" || return
  export TMPDIR="$(cd "$logs/${1##*/}.tmp" && pwd)"
  make -C "$project/$1" artifacts || rc=$?
  printf 'BUILD_TIMING task=%s seconds=%s exit=%s\n' "$1" "$((SECONDS-started))" "$rc"
  return "$rc"
}
for member in "${members[@]}"; do
  acceptance_build_submit "$logs/${member##*/}.log" build_member "$member"
done
failed=0
for member in "${members[@]}"; do
  rc=0
  acceptance_build_execute "$logs/${member##*/}.log" false || rc=$?
  cat "$logs/${member##*/}.log"
  printf '%s\t%s\n' "$member" "$rc" >>"$logs/status.tsv"
  [[ "$rc" == 0 ]] || failed=1
done
exit "$failed"
