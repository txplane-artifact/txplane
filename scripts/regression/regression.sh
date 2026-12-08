#!/usr/bin/env bash
# Repository regression entry point.
#
# With no contract options this keeps the historical root-workspace test run. Supplying
# --contract/--module/--function runs the real acceptance path: build the mini-kernel,
# build and verify the BPA, submit a deploy transaction, then invoke the selected entry
# through TransactionRunner + the TxPlane RV32 interpreter.
set -euo pipefail

WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$WORKSPACE_ROOT"

PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$WORKSPACE_ROOT/scripts/configure.py" value --field build.host_profile)}" || exit 2
USE_OFFLINE="${OFFLINE:-1}"
CONTRACT=""
MODULE=""
FUNCTION=""
KERNEL="${WORKSPACE_ROOT}/kernel/kernel.elf"
KERNEL_FEATURES="${TXPLANE_KERNEL_FEATURES:-}"
RESOURCE_LIMIT="5000000"
CONTRACT_ID="100"
CALLER="42"
SKIP_KERNEL_BUILD=0
SKIP_CONTRACT_BUILD=0
PARAMS=()
PAYLOAD_HEX=""
FUNCTION_MODULE=""
COIN_FUNCTION_MODULE=""
FUNCTION_KCALL_ID=""
FUNCTION_EXPORT_ID=""
FUNCTION_ACTIVATE_HEIGHT=""
PROBE_BEFORE_FUNCTION_ACTIVATION=0
SECURITY_MODULE=""
SECURITY_HOOK=""
SECURITY_KCALL_ID=""
SECURITY_ACTIVATE_HEIGHT=""
PROBE_BEFORE_SECURITY_ACTIVATION=0
KERNEL_UPGRADE=""
KERNEL_ACTIVATE_HEIGHT=""
CANDIDATE_BARRIER_PROBE=0
DISABLE_CANDIDATE_BACKGROUND=0
GOVERNANCE_PROBE=0
GOVERNANCE_ENTRY_SELECTABLE=0
EXPECT_REJECTED=0
EXPECT_FAILURE_CODE=""
REPEAT=""
EPOCH_STEP=""
NATIVE_COIN_GENESIS=""
PUBLIC_OBJECT_INPUTS=0
EPOCH_SYSTEM_INVOCATIONS=0
BASIC_COIN=0

usage() {
    cat <<'EOF'
usage:
  scripts/regression/regression.sh                         Run the root Cargo workspace tests
  scripts/regression/regression.sh [contract options]     Build, deploy, and invoke a BPA entry

Contract options (Stable ABI V1, Suite ID 7):
  --contract PATH       Contract package directory or an existing .bpa file
  --bpa PATH            Alias for an existing .bpa file
  --module NAME         Logical Module name
  --function NAME       Entry function name
  --param VALUE         u32 business argument; may be repeated
  --args VALUE          alias for --param; comma-separated values are accepted
  --payload-hex HEX     Raw business payload (cannot combine with --param)
  --kernel PATH         Mini-kernel ELF (default: kernel/kernel.elf)
  --limit N             Deploy/invoke resource limit (default: 5000000)
  --contract-id ID      Root artifact id (default: 100)
  --caller ID           Transaction caller (default: 42)
  --basic-coin        Register basic Coin types with builtin Core services
  --coin-function-module P Bind all ten Coin KCALLs to this FUNCTION TXAR
  --function-module P Register a FUNCTION TXAR before invocation
  --function-kcall-id ID
                        Bind that FUNCTION TXAR to the dynamic KCALL ID
  --function-export-id ID
                        FUNCTION module export ID (default: runner value 0)
  --function-activate-height N
                        FUNCTION activation block (default: runner value 2)
  --probe-before-function-activation
                        Verify the scheduled FUNCTION is unavailable before activation
  --security-module P  Register a SECURITY TXAR before invocation
  --security-hook EVENT
                        call-enter (default), kcall-request, or tx-effect-check
  --security-kcall-id ID
                        Non-zero, bit-31-clear KCALL ID; only with kcall-request
  --security-activate-height N
                        SECURITY activation block (default: runner value 2)
  --probe-before-security-activation
                        Verify behavior before and after SECURITY activation
  --kernel-upgrade P   Compatible, byte-distinct Stable V1 kernel release
  --kernel-activate-height N
                        Kernel activation block (default: runner value 3)
  --candidate-barrier-probe
                        Exercise the candidate activation barrier
  --disable-candidate-background
                        Use synchronous candidate preparation
  --governance-probe   Run the complete ordinary-contract governance probe
  --governance-entry-selectable
                        Schedule entry-selectable SECURITY without system bindings;
                        requires --governance-probe and the default call-enter mode
  --expect-rejected    Require invocation rejection instead of commit
  --expect-failure-code N
                        Require a rejected SemanticError with this error code
  --repeat N           Invoke the selected entry N times in one runner process
  --skip-kernel-build   Reuse --kernel without building kernel/kernel.elf
  --skip-contract-build Reuse an existing BPA under the contract directory
  --online              Allow Cargo network access while building
  --offline             Build without network access (default)
  -h, --help            Show this message

Example:
  scripts/regression/regression.sh \
    --contract contract-examples/txplane_fib_entry1 \
    --module fib --function fib_boot_with_argument --param 20

The deploy receipt is produced before the invoke receipt. Deployment performs the
chain's online BPA hash/ABI/layout/instruction verification; a successful build or
artifact check alone is not considered a passing contract regression. Contract mode
always ends with a five-phase summary, including receipt status, transaction id,
authority, instructions, gas, HCALL/KCALL counts, and failure status.
EOF
}

fail_usage() {
    echo "error: $*" >&2
    usage >&2
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --contract|--bpa)
            [[ $# -ge 2 ]] || fail_usage "$1 requires a value"
            CONTRACT="$2"
            shift 2
            ;;
        --module)
            [[ $# -ge 2 ]] || fail_usage "--module requires a value"
            MODULE="$2"
            shift 2
            ;;
        --function|--entry)
            [[ $# -ge 2 ]] || fail_usage "$1 requires a value"
            FUNCTION="$2"
            shift 2
            ;;
        --param|--args)
            [[ $# -ge 2 ]] || fail_usage "$1 requires a value"
            if [[ "$1" == "--args" && "$2" == *,* ]]; then
                IFS=',' read -r -a ARG_VALUES <<<"$2"
                PARAMS+=("${ARG_VALUES[@]}")
            else
                PARAMS+=("$2")
            fi
            shift 2
            ;;
        --payload-hex)
            [[ $# -ge 2 ]] || fail_usage "--payload-hex requires a value"
            PAYLOAD_HEX="$2"
            shift 2
            ;;
        --coin-function-module)
            [[ $# -ge 2 ]] || fail_usage "--coin-function-module requires a value"
            COIN_FUNCTION_MODULE="$2"
            shift 2
            ;;
        --function-module)
            [[ $# -ge 2 ]] || fail_usage "--function-module requires a value"
            FUNCTION_MODULE="$2"
            shift 2
            ;;
        --function-kcall-id)
            [[ $# -ge 2 ]] || fail_usage "--function-kcall-id requires a value"
            FUNCTION_KCALL_ID="$2"
            shift 2
            ;;
        --function-export-id)
            [[ $# -ge 2 ]] || fail_usage "--function-export-id requires a value"
            FUNCTION_EXPORT_ID="$2"
            shift 2
            ;;
        --function-activate-height)
            [[ $# -ge 2 ]] || fail_usage "--function-activate-height requires a value"
            FUNCTION_ACTIVATE_HEIGHT="$2"
            shift 2
            ;;
        --probe-before-function-activation) PROBE_BEFORE_FUNCTION_ACTIVATION=1; shift ;;
        --security-module)
            [[ $# -ge 2 ]] || fail_usage "--security-module requires a value"
            SECURITY_MODULE="$2"
            shift 2
            ;;
        --security-hook|--security-kcall-id)
            [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || fail_usage "$1 requires a value"
            case "$1" in
                --security-hook) SECURITY_HOOK="$2" ;;
                --security-kcall-id) SECURITY_KCALL_ID="$2" ;;
            esac
            shift 2
            ;;
        --security-activate-height)
            [[ $# -ge 2 ]] || fail_usage "--security-activate-height requires a value"
            SECURITY_ACTIVATE_HEIGHT="$2"
            shift 2
            ;;
        --probe-before-security-activation) PROBE_BEFORE_SECURITY_ACTIVATION=1; shift ;;
        --kernel-upgrade)
            [[ $# -ge 2 ]] || fail_usage "--kernel-upgrade requires a value"
            KERNEL_UPGRADE="$2"
            shift 2
            ;;
        --kernel-activate-height)
            [[ $# -ge 2 ]] || fail_usage "--kernel-activate-height requires a value"
            KERNEL_ACTIVATE_HEIGHT="$2"
            shift 2
            ;;
        --candidate-barrier-probe) CANDIDATE_BARRIER_PROBE=1; shift ;;
        --disable-candidate-background) DISABLE_CANDIDATE_BACKGROUND=1; shift ;;
        --governance-probe) GOVERNANCE_PROBE=1; shift ;;
        --governance-entry-selectable) GOVERNANCE_ENTRY_SELECTABLE=1; shift ;;
        --expect-rejected) EXPECT_REJECTED=1; shift ;;
        --expect-failure-code)
            [[ $# -ge 2 ]] || fail_usage "--expect-failure-code requires a value"
            EXPECT_FAILURE_CODE="$2"
            shift 2
            ;;
        --basic-coin) BASIC_COIN=1; shift ;;
        --epoch-system-invocations) EPOCH_SYSTEM_INVOCATIONS=1; shift ;;
        --public-object-inputs) PUBLIC_OBJECT_INPUTS=1; shift ;;
        --native-coin-genesis)
            [[ $# -ge 2 ]] || fail_usage "--native-coin-genesis requires a JSON file"
            NATIVE_COIN_GENESIS="$2"; shift 2
            ;;
        --epoch-step)
            [[ $# -ge 2 ]] || fail_usage "--epoch-step requires a value"
            EPOCH_STEP="$2"; shift 2
            ;;
        --repeat)
            [[ $# -ge 2 ]] || fail_usage "--repeat requires a value"
            REPEAT="$2"
            shift 2
            ;;
        --kernel|--limit|--resource-limit|--contract-id|--caller)
            [[ $# -ge 2 ]] || fail_usage "$1 requires a value"
            case "$1" in
                --kernel) KERNEL="$2" ;;
                --limit|--resource-limit) RESOURCE_LIMIT="$2" ;;
                --contract-id) CONTRACT_ID="$2" ;;
                --caller) CALLER="$2" ;;
            esac
            shift 2
            ;;
        --skip-kernel-build) SKIP_KERNEL_BUILD=1; shift ;;
        --skip-contract-build) SKIP_CONTRACT_BUILD=1; shift ;;
        --online) USE_OFFLINE=0; shift ;;
        --offline) USE_OFFLINE=1; shift ;;
        --profile)
            [[ $# -ge 2 ]] || fail_usage "--profile requires a value"
            PROFILE="$2"
            shift 2
            ;;
        -h|--help) usage; exit 0 ;;
        *) fail_usage "unknown argument: $1" ;;
    esac
done

# Check the new binding modes before any Cargo/build invocation. Keep these
# constraints aligned with txplane-contract-runner; do not infer hook bindings.
case "$SECURITY_HOOK" in
    ""|call-enter|kcall-request|tx-effect-check) ;;
    *) fail_usage "--security-hook must be call-enter, kcall-request, or tx-effect-check" ;;
esac
if [[ -n "$SECURITY_HOOK" && -z "$SECURITY_MODULE" ]]; then
    fail_usage "--security-hook requires --security-module"
fi
valid_security_kcall_id() {
    local digits="$1" radix=10 max_digits=10
    [[ "$digits" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]] || return 1
    if [[ "$digits" == 0[xX]* ]]; then
        digits="${digits:2}"; radix=16; max_digits=8
    fi
    # Strip leading zeroes before bounded arithmetic (no octal interpretation
    # or signed shell overflow for oversized user input).
    digits="${digits#"${digits%%[!0]*}"}"
    [[ -n "$digits" && ${#digits} -le $max_digits ]] || return 1
    if [[ "$radix" == 16 ]]; then
        (( 16#$digits <= 0x7fffffff ))
    else
        (( 10#$digits <= 2147483647 ))
    fi
}
if [[ "$SECURITY_HOOK" == kcall-request ]]; then
    [[ -n "$SECURITY_KCALL_ID" ]] || fail_usage "--security-hook kcall-request requires --security-kcall-id"
    valid_security_kcall_id "$SECURITY_KCALL_ID" || fail_usage "security KCALL id must be non-zero and bit-31-clear"
elif [[ -n "$SECURITY_KCALL_ID" ]]; then
    fail_usage "--security-kcall-id is only valid with --security-hook kcall-request"
fi
if [[ "$GOVERNANCE_ENTRY_SELECTABLE" -eq 1 ]]; then
    [[ "$GOVERNANCE_PROBE" -eq 1 && "${SECURITY_HOOK:-call-enter}" == call-enter ]] \
        || fail_usage "--governance-entry-selectable requires --governance-probe without non-default --security-hook"
fi
if [[ ( -n "$SECURITY_HOOK" || -n "$SECURITY_KCALL_ID" || "$GOVERNANCE_ENTRY_SELECTABLE" -eq 1 ) && -z "$CONTRACT" ]]; then
    fail_usage "security binding options require --contract/--bpa"
fi

if [[ -z "$CONTRACT" && -z "$MODULE" && -z "$FUNCTION" ]]; then
    run_workspace_tests() {
        local -a args=(test --workspace --no-fail-fast)
        if [[ "$PROFILE" == "release" ]]; then
            args+=(--release)
        fi
        if [[ "$USE_OFFLINE" == "1" ]]; then
            args+=(--offline)
        fi
        python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo "${args[@]}"
    }

    printf '=== Root Cargo workspace regression (%s, offline=%s) ===\n' \
      "$PROFILE" "$USE_OFFLINE"
    set +e
    OUTPUT="$(run_workspace_tests 2>&1)"
    RC=$?
    set -e
    printf '%s\n' "$OUTPUT"
    read -r PASSED FAILED IGNORED <<<"$(
        printf '%s\n' "$OUTPUT" | awk '
          /^test result: / { passed += $4; failed += $6; ignored += $8 }
          END { printf "%d %d %d\n", passed, failed, ignored }
        '
    )"
    printf '\n=== Summary ===\n'
    printf 'root workspace cargo tests: %d passed, %d failed, %d ignored\n' \
      "$PASSED" "$FAILED" "$IGNORED"
    if [[ "$RC" -ne 0 ]]; then
        printf 'Root Cargo workspace regression failed (cargo exit=%d).\n' "$RC"
        exit "$RC"
    fi
    printf 'Root Cargo workspace regression passed.\n'
    exit 0
fi

[[ -n "$CONTRACT" ]] || fail_usage "--contract/--bpa is required for contract execution"
[[ -n "$MODULE" ]] || fail_usage "--module is required for contract execution"
[[ -n "$FUNCTION" ]] || fail_usage "--function/--entry is required for contract execution"
[[ "$RESOURCE_LIMIT" =~ ^[1-9][0-9]*$ ]] || fail_usage "--limit must be a positive integer"
[[ "$CONTRACT_ID" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]] || fail_usage "--contract-id must be an integer"
[[ "$CALLER" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]] || fail_usage "--caller must be an integer"
if [[ -n "$FUNCTION_MODULE" || -n "$FUNCTION_KCALL_ID" ]]; then
    [[ -n "$FUNCTION_MODULE" && -n "$FUNCTION_KCALL_ID" ]] \
        || fail_usage "--function-module and --function-kcall-id must be supplied together"
    [[ "$FUNCTION_KCALL_ID" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]] \
        || fail_usage "--function-kcall-id must be an integer"
fi
for optional_integer in "$FUNCTION_EXPORT_ID" "$FUNCTION_ACTIVATE_HEIGHT" \
    "$SECURITY_ACTIVATE_HEIGHT" "$KERNEL_ACTIVATE_HEIGHT" "$EXPECT_FAILURE_CODE" "$REPEAT"; do
    [[ -z "$optional_integer" || "$optional_integer" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]] \
        || fail_usage "Numeric options must be integers"
done
if [[ "$GOVERNANCE_PROBE" -eq 1 ]]; then
    [[ -n "$FUNCTION_MODULE" && -n "$SECURITY_MODULE" && -n "$KERNEL_UPGRADE" ]] \
        || fail_usage "--governance-probe requires --function-module, --function-kcall-id, --security-module, and --kernel-upgrade"
fi
if [[ -n "$EXPECT_FAILURE_CODE" && "$EXPECT_REJECTED" -ne 1 ]]; then
    fail_usage "--expect-failure-code requires --expect-rejected"
fi

# Contract mode keeps a compact, machine-readable-enough log of the runner
# output so the script can print the important deploy/invoke receipt fields at
# the very end, including when an earlier phase fails.
SUMMARY_LOG="$(mktemp "${TMPDIR:-/tmp}/txplane-regression.XXXXXX")"
BPA_PATH="$CONTRACT"
SUMMARY_CONTRACT_STATUS="NOT_REACHED"
SUMMARY_CONTRACT_DETAIL=""
SUMMARY_BPA_STATUS="NOT_REACHED"
SUMMARY_BPA_DETAIL=""
SUMMARY_KERNEL_STATUS="NOT_REACHED"
SUMMARY_KERNEL_DETAIL=""
SUMMARY_PRINTED=0

summary_field() {
    local line="$1"
    local key="$2"
    if [[ "$line" =~ ${key}=([^[:space:]]+) ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
    else
        printf '%s' '-'
    fi
}

summary_runner_error() {
    local detail
    # The runner prefixes every user-facing error returned before a receipt is
    # available. Keep the last few lines in case the error has a validation
    # context followed by a concise summary (for example, an arity mismatch or
    # a rejected deployment).
    detail="$(grep -E '^txplane-contract-runner: ' "$SUMMARY_LOG" \
        | tail -n 3 \
        | sed 's/^[[:space:]]*//' \
        | tr '\n' ';' || true)"
    detail="${detail%;}"
    printf '%s' "$detail"
}

summary_receipt() {
    local kind="$1"
    local line
    line="$(grep -E "^${kind}: status=" "$SUMMARY_LOG" | tail -n 1 || true)"
    if [[ -z "$line" ]]; then
        local runner_error
        runner_error="$(summary_runner_error)"
        if [[ -n "$runner_error" ]]; then
            if [[ "$kind" == "deploy" ]]; then
                printf '%s|FAIL|receipt not produced; reason=%s\n' "$kind" "$runner_error"
            else
                printf '%s|NOT_REACHED|receipt not produced; reason=%s\n' "$kind" "$runner_error"
            fi
        else
            printf '%s|NOT_REACHED|receipt not produced\n' "$kind"
        fi
        return
    fi

    local status tx package_id instruction_verification authority instructions gas hcalls kcalls failure_kind failure_code failure_source_frame_id failure_source_contract_handle failure_message trace phase_status detail
    status="$(summary_field "$line" status)"
    tx="$(summary_field "$line" tx)"
    package_id="$(summary_field "$line" package_id)"
    instruction_verification="$(summary_field "$line" instruction_verification)"
    authority="$(summary_field "$line" authority)"
    instructions="$(summary_field "$line" native_instructions)"
    gas="$(summary_field "$line" gas)"
    hcalls="$(summary_field "$line" hcalls)"
    kcalls="$(summary_field "$line" kcalls)"
    failure_kind="$(summary_field "$line" failure_kind)"
    failure_code="$(summary_field "$line" failure_code)"
    failure_source_frame_id="$(summary_field "$line" failure_source_frame_id)"
    failure_source_contract_handle="$(summary_field "$line" failure_source_contract_handle)"
    failure_message="${line#*failure_message=}"
    [[ "$failure_message" == "$line" ]] && failure_message='-'
    trace="${line#*trace=}"
    if [[ "$trace" == "$line" ]]; then
        trace='-'
    else
        trace="${trace%% failure_kind=*}"
    fi
    if [[ "$kind" == "invoke" && "$EXPECT_REJECTED" -eq 1 && "$status" == Rejected\(* ]]; then
        phase_status="PASS_EXPECTED_REJECTION"
    elif [[ "$status" == "Committed" ]]; then
        phase_status="PASS"
    else
        phase_status="FAIL"
    fi
    detail=""
    if [[ "$phase_status" != "PASS" ]]; then
        detail=" reason=$trace failure_kind=$failure_kind failure_code=$failure_code failure_source_frame_id=$failure_source_frame_id failure_source_contract_handle=$failure_source_contract_handle failure_message=$failure_message"
    fi
    printf '%s|%s|status=%s tx=%s package_id=%s instruction_verification=%s authority=%s instructions=%s gas=%s hcalls=%s kcalls=%s%s\n' \
      "$kind" "$phase_status" "$status" "$tx" "$package_id" "$instruction_verification" \
      "$authority" "$instructions" "$gas" "$hcalls" "$kcalls" "$detail"
}

print_contract_summary() {
    [[ "$SUMMARY_PRINTED" -eq 0 ]] || return
    SUMMARY_PRINTED=1
    local exit_code="${1:-0}"
    local arguments='(none)'
    if [[ -n "$PAYLOAD_HEX" ]]; then
        arguments="payload-hex:$PAYLOAD_HEX"
    elif [[ "${#PARAMS[@]}" -gt 0 ]]; then
        local joined=""
        local param
        for param in "${PARAMS[@]}"; do
            [[ -n "$joined" ]] && joined+=','
            joined+="$param"
        done
        arguments="$joined"
    fi
    printf '\n=== Contract regression summary ===\n'
    printf 'target: %s::%s (BPA=%s)\n' "$MODULE" "$FUNCTION" "$BPA_PATH"
    printf 'execution arguments: %s\n' "$arguments"
    printf '1. contract build / ABI / BPA verification: %s' "$SUMMARY_CONTRACT_STATUS"
    [[ -n "$SUMMARY_CONTRACT_DETAIL" ]] && printf ' (%s)' "$SUMMARY_CONTRACT_DETAIL"
    printf '\n'
    printf '2. BPA availability: %s' "$SUMMARY_BPA_STATUS"
    [[ -n "$SUMMARY_BPA_DETAIL" ]] && printf ' (%s)' "$SUMMARY_BPA_DETAIL"
    printf '\n'
    printf '3. kernel build / layout verification: %s' "$SUMMARY_KERNEL_STATUS"
    [[ -n "$SUMMARY_KERNEL_DETAIL" ]] && printf ' (%s)' "$SUMMARY_KERNEL_DETAIL"
    printf '\n'
    printf '4. deploy / instruction legality / package publication: '
    summary_receipt deploy | sed 's/^[^|]*|//; s/|/ /g'
    printf '5. invoke result/receipt: '
    if [[ "$GOVERNANCE_PROBE" -eq 1 ]]; then
        local governance_result
        governance_result="$(grep -E '^TXPLANE_GOVERNANCE_RESULT status=PASS ' "$SUMMARY_LOG" | tail -n 1 || true)"
        if [[ -n "$governance_result" ]]; then
            printf 'PASS %s\n' "${governance_result#TXPLANE_GOVERNANCE_RESULT }"
        else
            printf 'NOT_REACHED governance result not produced\n'
        fi
    else
        summary_receipt invoke | sed 's/^[^|]*|//; s/|/ /g'
    fi
    if [[ "$exit_code" -eq 0 ]]; then
        if [[ "$EXPECT_REJECTED" -eq 1 ]]; then
            printf 'overall: PASS (deploy completed and expected invoke rejection observed)\n'
        else
            printf 'overall: PASS (deploy and invoke completed)\n'
        fi
    else
        printf 'overall: FAIL (script exit=%s; inspect the phase above and full log)\n' "$exit_code"
    fi
}

on_contract_exit() {
    local exit_code=$?
    trap - EXIT
    # The trap also runs after a failed command while `errexit` is active;
    # summary rendering must not truncate the original failure status.
    set +e
    print_contract_summary "$exit_code"
    rm -f -- "$SUMMARY_LOG"
    exit "$exit_code"
}
trap on_contract_exit EXIT

if [[ -d "$CONTRACT" ]]; then
    CONTRACT_DIR="$(cd "$CONTRACT" && pwd)"
    PACKAGE_NAME="$(basename "$CONTRACT_DIR")"
    BPA_PATH="${CONTRACT_DIR}/out/${PACKAGE_NAME}.bpa"
    if [[ "$SKIP_CONTRACT_BUILD" -eq 0 ]]; then
        PACKER_MANIFEST="${WORKSPACE_ROOT}/sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml"
        PACKER_BIN="${WORKSPACE_ROOT}/sdk-and-tools/tools/source/rust_bpa_pack/target/release/rust_bpa_pack"
        PACKER_ARGS=(build --manifest-path "$PACKER_MANIFEST" --release)
        [[ "$USE_OFFLINE" == "1" ]] && PACKER_ARGS+=(--offline)
        echo "[contract] building rust_bpa_pack"
        echo "[contract] make all verify-bpa: $CONTRACT_DIR"
        if python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo "${PACKER_ARGS[@]}" \
            && [[ -x "$PACKER_BIN" ]] \
            && RUST_BPA_PACK="$PACKER_BIN" make -C "$CONTRACT_DIR" all verify-bpa; then
            SUMMARY_CONTRACT_STATUS="PASS"
            SUMMARY_CONTRACT_DETAIL="built and verified"
        else
            SUMMARY_CONTRACT_STATUS="FAIL"
            SUMMARY_CONTRACT_DETAIL="build or verification failed"
            exit 1
        fi
    else
        SUMMARY_CONTRACT_STATUS="REUSED"
        SUMMARY_CONTRACT_DETAIL="--skip-contract-build"
    fi
else
    CONTRACT_DIR=""
    BPA_PATH="$CONTRACT"
    SUMMARY_CONTRACT_STATUS="REUSED"
    SUMMARY_CONTRACT_DETAIL="existing BPA input"
fi

if [[ -f "$BPA_PATH" ]]; then
    SUMMARY_BPA_STATUS="PASS"
    SUMMARY_BPA_DETAIL="$BPA_PATH"
else
    SUMMARY_BPA_STATUS="FAIL"
    SUMMARY_BPA_DETAIL="not found: $BPA_PATH"
    echo "BPA not found: $BPA_PATH" >&2
    exit 1
fi

if [[ "$SKIP_KERNEL_BUILD" -eq 0 ]]; then
    echo "[kernel] building $KERNEL"
    if make -C "${WORKSPACE_ROOT}/kernel" FEATURES="$KERNEL_FEATURES" all check-layout; then
        SUMMARY_KERNEL_STATUS="PASS"
        SUMMARY_KERNEL_DETAIL="built and layout checked"
    else
        SUMMARY_KERNEL_STATUS="FAIL"
        SUMMARY_KERNEL_DETAIL="kernel build or layout check failed"
        exit 1
    fi
else
    SUMMARY_KERNEL_STATUS="REUSED"
    SUMMARY_KERNEL_DETAIL="--skip-kernel-build"
fi
if [[ ! -f "$KERNEL" ]]; then
    SUMMARY_KERNEL_STATUS="FAIL"
    SUMMARY_KERNEL_DETAIL="not found: $KERNEL"
    echo "kernel not found: $KERNEL" >&2
    exit 1
fi

RUNNER_ARGS=(
    --bpa "$BPA_PATH"
    --kernel "$KERNEL"
    --module "$MODULE"
    --function "$FUNCTION"
    --contract-id "$CONTRACT_ID"
    --resource-limit "$RESOURCE_LIMIT"
    --caller "$CALLER"
)
if [[ -n "$PAYLOAD_HEX" ]]; then
    RUNNER_ARGS+=(--payload-hex "$PAYLOAD_HEX")
fi
for param in "${PARAMS[@]}"; do
    RUNNER_ARGS+=(--param "$param")
done
if [[ -n "$FUNCTION_MODULE" ]]; then
    RUNNER_ARGS+=(--function-module "$FUNCTION_MODULE")
fi
if [[ -n "$FUNCTION_KCALL_ID" ]]; then
    RUNNER_ARGS+=(--function-kcall-id "$FUNCTION_KCALL_ID")
fi
[[ -n "$FUNCTION_EXPORT_ID" ]] && RUNNER_ARGS+=(--function-export-id "$FUNCTION_EXPORT_ID")
[[ -n "$FUNCTION_ACTIVATE_HEIGHT" ]] && RUNNER_ARGS+=(--function-activate-height "$FUNCTION_ACTIVATE_HEIGHT")
[[ "$PROBE_BEFORE_FUNCTION_ACTIVATION" -eq 1 ]] && RUNNER_ARGS+=(--probe-before-function-activation)
[[ -n "$SECURITY_MODULE" ]] && RUNNER_ARGS+=(--security-module "$SECURITY_MODULE")
[[ -n "$SECURITY_HOOK" ]] && RUNNER_ARGS+=(--security-hook "$SECURITY_HOOK")
[[ -n "$SECURITY_KCALL_ID" ]] && RUNNER_ARGS+=(--security-kcall-id "$SECURITY_KCALL_ID")
[[ -n "$SECURITY_ACTIVATE_HEIGHT" ]] && RUNNER_ARGS+=(--security-activate-height "$SECURITY_ACTIVATE_HEIGHT")
[[ "$PROBE_BEFORE_SECURITY_ACTIVATION" -eq 1 ]] && RUNNER_ARGS+=(--probe-before-security-activation)
[[ -n "$KERNEL_UPGRADE" ]] && RUNNER_ARGS+=(--kernel-upgrade "$KERNEL_UPGRADE")
[[ -n "$KERNEL_ACTIVATE_HEIGHT" ]] && RUNNER_ARGS+=(--kernel-activate-height "$KERNEL_ACTIVATE_HEIGHT")
[[ "$CANDIDATE_BARRIER_PROBE" -eq 1 ]] && RUNNER_ARGS+=(--candidate-barrier-probe)
[[ "$DISABLE_CANDIDATE_BACKGROUND" -eq 1 ]] && RUNNER_ARGS+=(--disable-candidate-background)
[[ "$GOVERNANCE_PROBE" -eq 1 ]] && RUNNER_ARGS+=(--governance-probe)
[[ "$GOVERNANCE_ENTRY_SELECTABLE" -eq 1 ]] && RUNNER_ARGS+=(--governance-entry-selectable)
[[ "$EXPECT_REJECTED" -eq 1 ]] && RUNNER_ARGS+=(--expect-rejected)
[[ -n "$EXPECT_FAILURE_CODE" ]] && RUNNER_ARGS+=(--expect-failure-code "$EXPECT_FAILURE_CODE")
[[ -n "$REPEAT" ]] && RUNNER_ARGS+=(--repeat "$REPEAT")
[[ -n "$EPOCH_STEP" ]] && RUNNER_ARGS+=(--epoch-step "$EPOCH_STEP")
[[ -n "$NATIVE_COIN_GENESIS" ]] && RUNNER_ARGS+=(--native-coin-genesis "$NATIVE_COIN_GENESIS")
[[ "$PUBLIC_OBJECT_INPUTS" -eq 1 ]] && RUNNER_ARGS+=(--public-object-inputs)
[[ "$BASIC_COIN" -eq 1 ]] && RUNNER_ARGS+=(--basic-coin)
[[ -n "$COIN_FUNCTION_MODULE" ]] && RUNNER_ARGS+=(--coin-function-module "$COIN_FUNCTION_MODULE")
[[ "$EPOCH_SYSTEM_INVOCATIONS" -eq 1 ]] && RUNNER_ARGS+=(--epoch-system-invocations)

RUNNER_SOURCE="${WORKSPACE_ROOT}/chain/txplane-chain/src/bin/txplane-contract-runner.rs"
if [[ ! -f "$RUNNER_SOURCE" ]]; then
    printf 'txplane-contract-runner: chain workspace does not provide the contract execution binary (%s)\n' \
      "$RUNNER_SOURCE" | tee -a "$SUMMARY_LOG" >&2
    exit 2
fi

CARGO_ARGS=(run --manifest-path "${WORKSPACE_ROOT}/chain/txplane-chain/Cargo.toml")
[[ "$PROFILE" == "release" ]] && CARGO_ARGS+=(--release)
[[ "$USE_OFFLINE" == "1" ]] && CARGO_ARGS+=(--offline)
CARGO_ARGS+=(--features riscv32-vm --bin txplane-contract-runner -- "${RUNNER_ARGS[@]}")

echo "[execution] deploy + invoke via TxPlaneRv32"
set +e
python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo "${CARGO_ARGS[@]}" 2>&1 | tee "$SUMMARY_LOG"
RUNNER_RC="${PIPESTATUS[0]}"
set -e
if [[ "$RUNNER_RC" -ne 0 ]]; then
    exit "$RUNNER_RC"
fi
