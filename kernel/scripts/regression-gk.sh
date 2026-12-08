#!/usr/bin/env bash
# Regression for Stable ABI V1 and its two ABI-compatible Kernel releases.
# plus Kernel-private adapters.
set -euo pipefail

KERNEL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "${KERNEL_ROOT}/.." && pwd)"
RELEASE1_ELF="${KERNEL_ROOT}/target/kernel-stable-release1.elf"
RELEASE2_ELF="${KERNEL_ROOT}/target/kernel-stable-release2.elf"
KERNEL_RUST_TOOLCHAIN="$(sed -n 's/^channel = "\(.*\)"/\1/p' "${KERNEL_ROOT}/rust-toolchain.toml")"
mkdir -p "${KERNEL_ROOT}/target/tmp"
export TMPDIR="${KERNEL_ROOT}/target/tmp"
HOST_TARGET="$(rustc +"${KERNEL_RUST_TOOLCHAIN}" --print host-tuple)"

run() {
  echo "+ $*"
  "$@"
}

require_source_only_artifacts() {
  local tracked=()
  mapfile -t tracked < <(
    git -C "${REPO_ROOT}" ls-files \
      'kernel/*.elf' \
      'kernel/target*'
  )
  if ((${#tracked[@]} != 0)); then
    echo "ERROR: generated GK artifacts are tracked:" >&2
    printf '  %s\n' "${tracked[@]}" >&2
    exit 1
  fi
}

require_source_only_artifacts

run cargo +"${KERNEL_RUST_TOOLCHAIN}" fmt \
  --manifest-path "${KERNEL_ROOT}/Cargo.toml" \
  --package minikernel \
  --package kernel_abi \
  --package gkostd \
  --package gkostd-macros \
  -- --check
# Exercise the compiler libcalls on the host without exporting libc symbols.
run rustc +"${KERNEL_RUST_TOOLCHAIN}" --edition=2024 --test \
  "${KERNEL_ROOT}/gkostd/src/rt/mem.rs" --target "${HOST_TARGET}" \
  -o "${KERNEL_ROOT}/target/tmp/memory-libcall-tests"
run "${KERNEL_ROOT}/target/tmp/memory-libcall-tests"
run rustc +"${KERNEL_RUST_TOOLCHAIN}" --edition=2024 --test \
  "${KERNEL_ROOT}/src/hcall/observe_copy.rs" --target "${HOST_TARGET}" \
  -o "${KERNEL_ROOT}/target/tmp/observe-copy-tests"
run "${KERNEL_ROOT}/target/tmp/observe-copy-tests"
run rustc +"${KERNEL_RUST_TOOLCHAIN}" --edition=2024 --test \
  "${KERNEL_ROOT}/tests/checked_return.rs" --target "${HOST_TARGET}" \
  -o "${KERNEL_ROOT}/target/tmp/checked-return-tests"
run "${KERNEL_ROOT}/target/tmp/checked-return-tests"
run rustc +"${KERNEL_RUST_TOOLCHAIN}" --edition=2024 --test \
  "${KERNEL_ROOT}/tests/call_frame.rs" --target "${HOST_TARGET}" \
  -o "${KERNEL_ROOT}/target/tmp/call-frame-tests"
run "${KERNEL_ROOT}/target/tmp/call-frame-tests"
run python3 "${KERNEL_ROOT}/scripts/check-return-proof.py" "${KERNEL_RUST_TOOLCHAIN}" "${HOST_TARGET}"

run python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo +"${KERNEL_RUST_TOOLCHAIN}" test \
  --manifest-path "${REPO_ROOT}/Cargo.toml" --package txplane_abi \
  --target "${HOST_TARGET}" --features stable-v1 --locked --offline
run python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo +"${KERNEL_RUST_TOOLCHAIN}" test \
  --manifest-path "${KERNEL_ROOT}/kernel_abi/Cargo.toml" \
  --target "${HOST_TARGET}" --no-default-features --features stable-v1 --locked --offline

run make -C "${KERNEL_ROOT}" stable-release1
run make -C "${KERNEL_ROOT}" stable-release2

ARTIFACTS=("${RELEASE1_ELF}" "${RELEASE2_ELF}")
for artifact in "${ARTIFACTS[@]}"; do
  if [[ ! -s "${artifact}" ]]; then
    echo "ERROR: GK matrix build produced no ELF: ${artifact}" >&2
    exit 1
  fi
done
for ((left = 0; left < ${#ARTIFACTS[@]}; left++)); do
  for ((right = left + 1; right < ${#ARTIFACTS[@]}; right++)); do
    if cmp -s "${ARTIFACTS[left]}" "${ARTIFACTS[right]}"; then
      echo "ERROR: GK matrix artifacts are byte-identical:" >&2
      echo "  ${ARTIFACTS[left]}" >&2
      echo "  ${ARTIFACTS[right]}" >&2
      exit 1
    fi
  done
done

run sha256sum "${ARTIFACTS[@]}"
echo "OK: Stable ABI V1 x Kernel Release 1/2 GK regression passed"
echo "NOTE: VM/Chain acceptance is intentionally outside this Kernel-only port"
