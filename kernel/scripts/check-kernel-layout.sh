#!/usr/bin/env bash
# Verify pool guest kernel.elf layout: SoftTrap @ POOL_KERNEL_BASE+0x2000 (T2-ASP), compact .boot.
set -euo pipefail

ELF="${1:-kernel.elf}"
# Stable ABI V1 uses the FC00 kernel layout.
CONFIGURE="$(cd "$(dirname "$0")/../.." && pwd)/scripts/configure.py"
CONFIG_PYTHON="${TXPLANE_CONFIG_PYTHON:-python3}"
KERNEL_BASE="$($CONFIG_PYTHON -B "$CONFIGURE" value --field derived.kernel_base)"
BOOT_STACK_SIZE="$($CONFIG_PYTHON -B "$CONFIGURE" value --field kernel.stack_bytes)"
EXPECTED_ENTRY=$((KERNEL_BASE + 0x2000))
EXPECTED_STACK_BASE=$((KERNEL_BASE + 0xe00000))
EXPECTED_STACK_TOP=$((EXPECTED_STACK_BASE + BOOT_STACK_SIZE))
EXPECTED_HELPER_END=$((KERNEL_BASE + 0x40100))
EXPECTED_CALL_PRIVATE_END=$((KERNEL_BASE + 0x110000))
HOOK_ABI_SOURCE="$(dirname "$0")/../../common/txplane_abi/src/protocol/stable_v1/records/hook/helpers.rs"
SERVICE_ABI_SOURCE="$(dirname "$0")/../../common/txplane_abi/src/protocol/stable_v1/records/context/object_services.rs"
MAX_BOOT_SIZE=4096

if [[ ! -f "${ELF}" ]]; then
  echo "ERROR: missing ${ELF}" >&2
  exit 1
fi

read_hook_offset() {
  local name="$1" source="${2:-${HOOK_ABI_SOURCE}}" value
  value="$(sed -n "s/^pub const ${name}: u32 = \(0x[0-9A-Fa-f_]*\);$/\1/p" "${source}")"
  value="${value//_/}"
  if [[ ! "${value}" =~ ^0x[0-9A-Fa-f]+$ ]]; then
    echo "ERROR: cannot read ${name} from ${source}" >&2
    exit 1
  fi
  printf '%u\n' "$((value))"
}

check_helper_symbol() {
  local symbol="$1" offset_name="$2" actual expected offset
  actual="$(awk -v symbol="${symbol}" '$3 == symbol { print $1; exit }' <<<"${symbol_table}")"
  if [[ -z "${actual}" ]]; then
    echo "ERROR: missing helper trampoline symbol ${symbol} in ${ELF}" >&2
    exit 1
  fi
  offset="$(read_hook_offset "${offset_name}" "${3:-${HOOK_ABI_SOURCE}}")"
  expected=$((KERNEL_BASE + offset))
  if [[ $((16#${actual})) -ne "${expected}" ]]; then
    echo "ERROR: ${symbol} @ 0x${actual} (expected KERNEL_BASE + ${offset_name} = 0x$(printf '%x' "${expected}"))" >&2
    exit 1
  fi
  return 0
}

if command -v riscv32-unknown-elf-nm >/dev/null 2>&1; then
  NM="riscv32-unknown-elf-nm"
elif command -v llvm-nm >/dev/null 2>&1; then
  NM="llvm-nm"
else
  echo "ERROR: need riscv32-unknown-elf-nm or llvm-nm" >&2
  exit 1
fi

# Drain each producer before selecting a row. Early-exiting awk in an nm
# pipeline can otherwise kill nm with SIGPIPE under pipefail, intermittently
# rejecting the same valid ELF. A real nm failure must still fail closed.
if ! symbol_table="$("${NM}" "${ELF}" 2>/dev/null)"; then
  echo "ERROR: cannot read symbol table from ${ELF}" >&2
  exit 1
fi
entry="$(
  awk '$3 == "guest_kernel_ecall_entry" || $3 == "KERNEL_ENTRY" { print $1; exit }' <<<"${symbol_table}"
)"
stack_top="$(
  awk '$3 == "boot_stack_top" || $3 == "__boot_stack_top" { print $1; exit }' <<<"${symbol_table}"
)"
stack_bottom="$(
  awk '$3 == "boot_stack_bottom" || $3 == "__boot_stack_bottom" { print $1; exit }' <<<"${symbol_table}"
)"
if [[ -n "${entry}" || -n "${stack_top}" || -n "${stack_bottom}" ]]; then
  if [[ -z "${entry}" || -z "${stack_top}" || -z "${stack_bottom}" ]]; then
    echo "ERROR: incomplete kernel layout symbols in ${ELF}" >&2
    exit 1
  fi
  entry_dec=$((16#${entry}))
  stack_bottom_dec=$((16#${stack_bottom}))
  stack_dec=$((16#${stack_top}))
  if [[ "${entry_dec}" -ne "${EXPECTED_ENTRY}" ]]; then
    echo "ERROR: guest_kernel_ecall_entry @ 0x$(printf '%x' "${entry_dec}") (expected 0x$(printf '%x' "${EXPECTED_ENTRY}"))" >&2
    exit 1
  fi
  if [[ "${stack_bottom_dec}" -ne "${EXPECTED_STACK_BASE}" ]]; then
    echo "ERROR: boot_stack_bottom @ 0x$(printf '%x' "${stack_bottom_dec}") (expected 0x$(printf '%x' "${EXPECTED_STACK_BASE}"))" >&2
    exit 1
  fi
  if [[ "${stack_dec}" -ne "${EXPECTED_STACK_TOP}" ]]; then
    echo "ERROR: boot_stack_top @ 0x$(printf '%x' "${stack_dec}") (expected 0x$(printf '%x' "${EXPECTED_STACK_TOP}"))" >&2
    exit 1
  fi
  echo "OK: symbol layout entry=0x$(printf '%x' "${EXPECTED_ENTRY}") stack=[0x$(printf '%x' "${EXPECTED_STACK_BASE}"),0x$(printf '%x' "${EXPECTED_STACK_TOP}"))"
  check_helper_symbol hook_helper_ref_len SECURITY_HELPER_REF_LEN_OFFSET_V2
  check_helper_symbol hook_helper_ref_read SECURITY_HELPER_REF_READ_OFFSET_V2
  check_helper_symbol hook_helper_authority_lookup SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2
  check_helper_symbol hook_helper_observe_effect_writes SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2
  check_helper_symbol function_service_gate GATE_OFFSET "${SERVICE_ABI_SOURCE}"
  check_helper_symbol function_service_gate_v2 TYPED_GATE_OFFSET "${SERVICE_ABI_SOURCE}"
  echo "OK: helper trampoline symbols match Stable ABI V1 Helper ABI V2 offsets"
else
  echo "INFO: ${ELF} is stripped; validating frozen layout from PT_LOAD geometry"
fi
if command -v riscv32-unknown-elf-size >/dev/null 2>&1; then
  SIZE_CMD="riscv32-unknown-elf-size"
elif command -v llvm-size >/dev/null 2>&1; then
  SIZE_CMD="llvm-size"
else
  SIZE_CMD=""
fi

if [[ -n "${SIZE_CMD}" ]]; then
  if ! sections="$("${SIZE_CMD}" -A "${ELF}")"; then
    echo "ERROR: cannot read section sizes from ${ELF}" >&2
    exit 1
  fi
  boot_size="$(
    awk '$1 == ".boot" { print $2; exit }' <<<"${sections}"
  )"
  if [[ -n "${boot_size}" && "${boot_size}" -gt "${MAX_BOOT_SIZE}" ]]; then
    echo "ERROR: .boot section ${boot_size} B (expected <= ${MAX_BOOT_SIZE} B with compact layout)" >&2
    exit 1
  fi
  if [[ -n "${boot_size}" && "${boot_size}" -eq 0 ]]; then
    echo "ERROR: .boot section is empty" >&2
    exit 1
  fi
  stack_size="$(
    awk '$1 == ".boot.stack" { print $2; exit }' <<<"${sections}"
  )"
  if [[ -z "${stack_size}" || "${stack_size}" -ne "${BOOT_STACK_SIZE}" ]]; then
    echo "ERROR: .boot.stack ${stack_size:-missing} B (expected ${BOOT_STACK_SIZE} B)" >&2
    exit 1
  fi
  echo "OK: .boot = ${boot_size:-unknown} B; .boot.stack = ${stack_size} B"
fi

if command -v riscv32-unknown-elf-readelf >/dev/null 2>&1; then
  READELF="riscv32-unknown-elf-readelf"
elif command -v llvm-readelf >/dev/null 2>&1; then
  READELF="llvm-readelf"
elif command -v readelf >/dev/null 2>&1; then
  READELF="readelf"
else
  echo "ERROR: need riscv32-unknown-elf-readelf, llvm-readelf or readelf" >&2
  exit 1
fi

program_headers="$("${READELF}" -lW "${ELF}")"
if awk '$1 == "LOAD" { flags=""; for (i = 7; i <= NF; i++) flags = flags $i; if (flags ~ /W/ && flags ~ /E/) bad=1 } END { exit bad ? 0 : 1 }' <<<"${program_headers}"; then
  echo "ERROR: ${ELF} contains a writable+executable PT_LOAD" >&2
  exit 1
fi

check_load_flags() {
  local va="$1"
  local must="$2"
  local must_not="$3"
  if ! awk -v va="${va}" -v must="${must}" -v must_not="${must_not}" '
    $1 == "LOAD" && tolower($3) == tolower(va) {
      flags=""; for (i = 7; i <= NF; i++) flags = flags $i
      if (index(flags, must) && !index(flags, must_not)) found=1
    }
    END { exit found ? 0 : 1 }
  ' <<<"${program_headers}"; then
    echo "ERROR: ${ELF} PT_LOAD @ ${va} must contain ${must} and exclude ${must_not}" >&2
    exit 1
  fi
}

check_load_flags 0xfc000000 E W
check_load_flags 0xfce00000 W E
check_load_flags 0xfc002000 E W
check_load_flags 0xfc040000 E W
check_load_flags 0xfc700000 E W
check_load_flags 0xfc100000 W E
check_load_flags 0xfc110000 W E
check_load_flags 0xfc090000 W E

check_load_end_at_most() {
  local va="$1"
  local max_end="$2"
  local label="$3"
  local shape
  shape="$(awk -v va="${va}" '$1 == "LOAD" && tolower($3) == tolower(va) { print $5, $6; exit }' <<<"${program_headers}")"
  local filesz memsz
  read -r filesz memsz <<<"${shape}"
  if [[ -z "${filesz}" || -z "${memsz}" ]]; then
    echo "ERROR: missing ${label} PT_LOAD @ ${va}" >&2
    exit 1
  fi
  local start_dec=$((va))
  local file_end=$((start_dec + filesz))
  local mem_end=$((start_dec + memsz))
  if [[ "${file_end}" -gt "${max_end}" || "${mem_end}" -gt "${max_end}" ]]; then
    echo "ERROR: ${label} PT_LOAD crosses 0x$(printf '%x' "${max_end}")" >&2
    exit 1
  fi
}

check_load_end_at_most 0xfc040000 "${EXPECTED_HELPER_END}" "fixed helper"
check_load_end_at_most 0xfc002000 "$((0xfc003000))" "machine entry"
check_load_end_at_most 0xfc700000 "${EXPECTED_STACK_BASE}" "private kernel text"
check_load_end_at_most 0xfc100000 "${EXPECTED_CALL_PRIVATE_END}" "CALL pin/facts"
check_load_end_at_most 0xfc090000 "$((0xfc100000))" "capacity state"
capacity_shape="$(awk '$1 == "LOAD" && tolower($3) == "0xfc090000" { print $5, $6; exit }' <<<"${program_headers}")"
read -r capacity_filesz capacity_memsz <<<"${capacity_shape}"
if [[ $((capacity_filesz)) -ne 0 || $((capacity_memsz)) -eq 0 ]]; then
  echo "ERROR: capacity state must be nonempty zero-file-size BSS" >&2
  exit 1
fi
stack_shape="$(awk '$1 == "LOAD" && tolower($3) == "0xfce00000" { print $5, $6; exit }' <<<"${program_headers}")"
read -r stack_filesz stack_memsz <<<"${stack_shape}"
if [[ -z "${stack_filesz}" || -z "${stack_memsz}" \
  || $((stack_filesz)) -ne 0 || $((stack_memsz)) -ne "${BOOT_STACK_SIZE}" ]]; then
  echo "ERROR: stack PT_LOAD must have filesz=0 and memsz=${BOOT_STACK_SIZE}" >&2
  exit 1
fi
echo "OK: fixed helpers RX <= 0xfc040100; CALL pin/facts RW/NX < 0xfc110000; data/bss RW/NX >= 0xfc110000"
echo "OK: machine entry RX <= 0xfc003000; private text RX in [0xfc700000, 0xfce00000)"
echo "OK: PT_LOAD permissions are RX boot, RW/NX stack+CALL-private+data, RX entry; no W+X"

file_bytes="$(wc -c < "${ELF}" | tr -d ' ')"
echo "OK: frozen kernel entry @ 0x$(printf '%x' "${EXPECTED_ENTRY}")"
echo "OK: ${ELF} (${file_bytes} B)"

python3 - "${ELF}" <<'PYNOTE'
import sys
from pathlib import Path
blob=Path(sys.argv[1]).read_bytes()
prefix=b"TXPLANE_KERNEL_LAYOUT_"
assert blob.count(prefix)==1 and blob.count(prefix+b"2\0")==1, "missing/mixed Kernel layout marker"
print("OK: exactly one Kernel layout 2 marker")
PYNOTE
