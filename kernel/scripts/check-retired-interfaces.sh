#!/usr/bin/env bash
# Prevent retired guest-call and FE00 build entry points from returning.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

fail_if_present() {
  local pattern="$1"
  shift
  if rg -n --glob '!check-retired-interfaces.sh' "${pattern}" "$@"; then
    echo "ERROR: retired mini-kernel interface matched: ${pattern}" >&2
    exit 1
  fi
}

require_present() {
  local pattern="$1"
  local path="$2"
  local description="$3"
  if ! rg -q "${pattern}" "${path}"; then
    echo "ERROR: required interface missing: ${description}" >&2
    exit 1
  fi
}

fail_if_present 'sys_load_contract|effect_commit' "${ROOT}/src"
fail_if_present 'host_debug|sys_write_debug|\bsys_exit\b' "${ROOT}/src"
fail_if_present '\b(HcallMemoryReqV1|HCALL_MEMORY|HCALL_STATE|HCALL_COMPUTE|HCALL_EFFECT|is_defined_hcall|transitional_default|target_slot_image_base)\b' \
  "${ROOT}/kernel_abi/src"
fail_if_present 'MINIKERNEL_ASP|riscv32-txplane\.ld|kernel\.txplane\.elf' \
  "${ROOT}/Makefile" "${ROOT}/build.rs" "${ROOT}/Cargo.toml" \
  "${ROOT}/.cargo" "${ROOT}/linker" "${ROOT}/scripts"
fail_if_present 'profile-micro-demo|txplane-boot|rbpf-compat-experimental|boot-stack-check|perf-trace|test-fault-inject|candidate-inject' \
  "${ROOT}/Cargo.toml" "${ROOT}/Makefile" "${ROOT}/src" "${ROOT}/kernel_abi/src" "${ROOT}/scripts"
fail_if_present 'abi-suite2|abi-suite3|abi-suite4|abi-suite5|abi-suite6|profile-formal-min' \
  "${ROOT}/Cargo.toml" "${ROOT}/kernel_abi/Cargo.toml" "${ROOT}/src" "${ROOT}/kernel_abi/src" "${ROOT}/scripts"
fail_if_present 'unstable-t7' \
  "${ROOT}/Cargo.toml" "${ROOT}/kernel_abi/Cargo.toml" "${ROOT}/src" "${ROOT}/kernel_abi/src" "${ROOT}/scripts"
fail_if_present 'TestFaultPlanV1|TestFaultStageV1|TEST_FAULT_PLAN_|test_fault::take|mod test_fault|pub mod test_fault|TEST_FAULT_CONFIGURATION|retired_fault_plan|RETIRED_FAULT_PLAN|TFP0' \
  "${ROOT}/src" "${ROOT}/kernel_abi/src"
fail_if_present 'candidate_inject|CANDIDATE_INJECT_' \
  "${ROOT}/src" "${ROOT}/kernel_abi/src"
fail_if_present 'BOUND_PROFILE_RUNTIME_DIGEST|BOUND_SUPPORT_DIGESTS|loaded_module_table_digest|kernel_module_digest' \
  "${ROOT}/src" "${ROOT}/kernel_abi/src/kernel_module.rs"
fail_if_present 'policy_test_inject|POLICY_TEST_INJECT_' \
  "${ROOT}/src" "${ROOT}/kernel_abi/src"
fail_if_present 'KDS0|KernelModuleDescriptorTableV1|KERNEL_MODULE_DESCRIPTOR_TABLE_V1_|KERNEL_MODULE_DESCRIPTOR_V1_SIZE|TRACE_REQUIREMENT_FULL|0x0002_5700|0xFD02_5700' \
  "${ROOT}/src" "${ROOT}/kernel_abi/src"
fail_if_present 'pub[[:space:]]+struct[[:space:]]+KernelModuleDescriptorV1' \
  "${ROOT}/src" "${ROOT}/kernel_abi/src"
fail_if_present '#!?\[allow\(dead_code' \
  "${ROOT}/src" "${ROOT}/kernel_abi/src" "${ROOT}/gkostd/src"
fail_if_present 'fn[[:space:]]+active_table[[:space:]]*\(' \
  "${ROOT}/src/contract_table.rs" "${ROOT}/src/domain_table.rs"
fail_if_present 'read_process_dispatch_volatile|write_process_dispatch_volatile|validate_trust_host_process_table_volatile|root_envelope_regs|slot_backing_prebuilt' \
  "${ROOT}/src" "${ROOT}/kernel_abi/src"
fail_if_present 'domain_member_count|singleton_handle|direct-prelink execution carrier' \
  "${ROOT}/src/contract_table.rs"

for retired_fault_file in \
  "${ROOT}/kernel_abi/src/test_fault.rs" \
  "${ROOT}/src/test_fault.rs" \
  "${ROOT}/src/retired_fault_plan.rs"; do
  if [[ -e "${retired_fault_file}" ]]; then
    echo "ERROR: retired fault-injection file returned: ${retired_fault_file}" >&2
    exit 1
  fi
done


for retired_candidate_file in \
  "${ROOT}/kernel_abi/src/candidate_inject.rs" \
  "${ROOT}/src/syscall/candidate_inject.rs"; do
  if [[ -e "${retired_candidate_file}" ]]; then
    echo "ERROR: retired candidate-injection file returned: ${retired_candidate_file}" >&2
    exit 1
  fi
done

if [[ -e "${ROOT}/kernel_abi/src/policy_test_inject.rs" ]]; then
  echo "ERROR: retired policy test-injection file returned: ${ROOT}/kernel_abi/src/policy_test_inject.rs" >&2
  exit 1
fi

for retired_suite_file in \
  "${ROOT}/kernel_abi/src/entry_abi.rs" \
  "${ROOT}/kernel_abi/src/gate/entry_metadata.rs" \
  "${ROOT}/kernel_abi/src/gate/hcall.rs" \
  "${ROOT}/kernel_abi/src/gate/kcall.rs" \
  "${ROOT}/kernel_abi/src/gate/member_image.rs" \
  "${ROOT}/kernel_abi/src/gate/memory_ops.rs" \
  "${ROOT}/kernel_abi/src/gate/envelope.rs" \
  "${ROOT}/kernel_abi/src/domain_catalog.rs" \
  "${ROOT}/kernel_abi/src/domain_layout_table.rs" \
  "${ROOT}/kernel_abi/src/pool_dispatch.rs" \
  "${ROOT}/kernel_abi/src/pool_spawn.rs" \
  "${ROOT}/src/execution_profile.rs" \
  "${ROOT}/src/hcall/stub.rs" \
  "${ROOT}/src/pool_probe/dispatch.rs" \
  "${ROOT}/src/pool_probe/spawn_args.rs"; do
  if [[ -e "${retired_suite_file}" ]]; then
    echo "ERROR: retired Suite2/3 compatibility file returned: ${retired_suite_file}" >&2
    exit 1
  fi
done

for retired_suite_feature_file in \
  "${ROOT}/kernel_abi/src/l2/suite4.rs" \
  "${ROOT}/kernel_abi/src/l2/suite5.rs" \
  "${ROOT}/kernel_abi/src/l2/suite6.rs"; do
  if [[ -e "${retired_suite_feature_file}" ]]; then
    echo "ERROR: retired Suite feature adapter returned: ${retired_suite_feature_file}" >&2
    exit 1
  fi
done

if [[ -e "${ROOT}/kernel_abi/vendor/txplane_abi" ]]; then
  echo "ERROR: retired Kernel-local txplane_abi package returned" >&2
  exit 1
fi

if [[ -e "${ROOT}/kernel_abi/src/l2/execution_profile.rs" ]]; then
  echo "ERROR: retired Kernel-local Execution Profile wire returned" >&2
  exit 1
fi

require_present 'Stable V1 Profile must retain the shared type identity' \
  "${ROOT}/kernel_abi/tests/suite_selection.rs" \
  'Stable V1 Execution Profile shared TypeId gate'
require_present 'Stable V1 gate HCALL records must come from the shared HCALL V2 family' \
  "${ROOT}/kernel_abi/tests/suite_selection.rs" \
  'Stable V1 HCALL shared TypeId gate'
require_present 'Stable V1 gate Hook records must retain shared type identity' \
  "${ROOT}/kernel_abi/tests/suite_selection.rs" \
  'Stable V1 Hook shared TypeId gate'
require_present 'Stable V1 gate Memory records must come from the shared family' \
  "${ROOT}/kernel_abi/tests/suite_selection.rs" \
  'Stable V1 Memory shared TypeId gate'
require_present 'Stable V1 DomainImage records must retain shared type identity' \
  "${ROOT}/kernel_abi/tests/suite_selection.rs" \
  'Stable V1 Domain Image shared TypeId gate'

require_present 'check-kernel-terminal\.sh' \
  "${ROOT}/Makefile" 'linked KernelFault terminal disassembly gate'

require_present '#!\[deny\(dead_code\)\]' \
  "${ROOT}/src/lib.rs" 'Kernel crate-level dead-code denial'

require_present 'fn[[:space:]]+kernel_fault_fail_stop' \
  "${ROOT}/src/gate_error.rs" 'KernelFault fail-stop function'
require_present 'in\("a7"\)[[:space:]]+0u32' \
  "${ROOT}/gkostd/src/cpu.rs" 'gkostd-owned illegal KERNEL a7=0 terminal ecall'
require_present '#!\[forbid\(unsafe_code\)\]' \
  "${ROOT}/src/main.rs" 'binary crate unsafe-code prohibition'
require_present 'Stable ABI V1 requires ABI_SUITE=7' \
  "${ROOT}/Makefile" 'Stable ABI V1-only Makefile selection gate'

echo "OK: retired mini-kernel interfaces absent"
