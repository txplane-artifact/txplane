#!/usr/bin/env bash
# Keep the closed minikernel unsafe boundary at zero.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:---ratchet}"

case "${MODE}" in
  --ratchet|--final) ;;
  *)
    echo "usage: check-unsafe-boundary.sh [--ratchet|--final]" >&2
    exit 2
    ;;
esac

scope=("${ROOT}/src" "${ROOT}/kernel_abi/src" "${ROOT}/kernel_abi/tests"
       "${ROOT}/../common/txplane_abi/src" "${ROOT}/../common/txplane_abi/tests")

count_files() {
  local pattern="$1" matches rc
  if matches="$(rg -l --glob '*.rs' -- "${pattern}" "${scope[@]}")"; then
    printf '%s\n' "${matches}" | wc -l | tr -d '[:space:]'
  else
    rc=$?
    [[ ${rc} == 1 ]] || return "${rc}"
    printf '0'
  fi
}

allow_count="$(count_files '#!?\[(allow|expect)\(unsafe_code\)\]')"
direct_count="$(count_files 'unsafe[[:space:]]*\{|unsafe[[:space:]]+(fn|extern|impl|trait)|#\[unsafe\(|(^|[^[:alnum:]_])(global_asm|asm)!|static[[:space:]]+mut|read_volatile|write_volatile|from_raw_parts(_mut)?|copy_nonoverlapping')"

echo "minikernel unsafe boundary: allow_files=${allow_count} direct_files=${direct_count}"

if [[ "${MODE}" == --final ]]; then
  if [[ "${allow_count}" != 0 || "${direct_count}" != 0 ]]; then
    echo "ERROR: final minikernel boundary requires zero unsafe openings" >&2
    exit 1
  fi
elif ((allow_count > 0 || direct_count > 0)); then
  echo "ERROR: minikernel unsafe boundary grew beyond the closed ratchet (zero allow / zero direct)" >&2
  exit 1
fi
