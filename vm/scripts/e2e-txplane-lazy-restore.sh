#!/usr/bin/env bash
# Lazy Restore end-to-end acceptance for US-5 (DTLB generation checks) and US-6 (cross-slot write protection).
#
# Coverage shared with e2e-txplane-t{1..4}.sh:
#   - t1: call gate dispatch, buffers, exceptions, versions, gas metering and real Kernel execution
#   - t2: slot boundaries, layouts, deployment validation, view access, object arena and lifecycle
#   - t3: memory transactions, ledger interface and chain engine
#   - t4: transaction import/export, transaction input, effect material and object pages
#   - lazy-restore: DTLB generation checks, cross-slot write protection, fallback restoration and dirty page ownership
#
# Each case maps to a separate Rust test method whose name identifies the acceptance behavior:
#   US-5:
#     cross_generation_dtlb_write_rejected: retire, create a view and restore. Stale DTLB entries are invalidated.
#     The slow path marks the new epoch.
#     dirty_authority_converges_aliases_and_freezes_on_retire
#         Dirty page counts from same-slot aliases converge at retirement. All aliases converge at freeze.
#   US-6:
#     cross_slot_private_claim_rejected: slot B claiming a page private to slot A yields PermissionDenied.
#     backend_dirty_log_tracks_physical_pages_and_supports_harvest_reset
#         The dirty bitmap records backend pages and supports clearing after harvest.
#     multi_member_dirty_pages_restored_per_member
#     multi_member_dirty_pages_restored_two_members
#         Restore dirty pages per member when restoring multi-member backing. Lifecycle:
#     restore_zeroes_logical_dirty_count
#     evicted_logical_dirty_count_survives_evict
#     retired_resident_bytes_exceeds_watermark_triggers_evict
#     retained_canonical_pages_are_immutable
#     allocation_pressure_evicts_the_oldest_retired_generation_deterministically
#     t2_backing_lifecycle_restores_only_allowed_state (integration, address_space_vm)
#
# Usage:
#   scripts/e2e-txplane-lazy-restore.sh          Run all tests
#   scripts/e2e-txplane-lazy-restore.sh --list   List cases
#   PROFILE=debug scripts/e2e-txplane-lazy-restore.sh
#   OFFLINE=1 scripts/e2e-txplane-lazy-restore.sh      Offline mode

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB_MANIFEST="$ROOT/riscv32_vm/Cargo.toml"
TESTS_MANIFEST="$ROOT/tests/Cargo.toml"
cd "$ROOT"

PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$ROOT/../scripts/configure.py" value --field build.host_profile)}" || exit 2
OFFLINE="${OFFLINE:-1}"
LIST_ONLY=0
[[ "${1:-}" == "--list" ]] && LIST_ONLY=1

# Case declarations
#
# Case fields: ID | title | acceptance criterion | purpose | key path | suite | test method | expected method count
#
# IDs: L1–L2 cover US-5 DTLB generations, L3–L6 cover US-6 cross-slot write protection, and L7–L12 cover lifecycle
# and dirty pages.

DESIGN_CASES=12
TOTAL=0
PASSED=0
FAILED=0
IGNORED=0
TARGET_TOTAL=0
TARGET_PASSED=0
TARGET_FAILED=0
INFRA_FAILED=0
FAILED_METHODS=()
IGNORED_METHODS=()
INFRA_REPORTS=()

log() { printf '%s\n' "$*"; }

record_infra() {
    local message="$1"
    INFRA_FAILED=$((INFRA_FAILED + 1))
    INFRA_REPORTS+=("$message")
    log "  FAIL  $message"
}

# Common Cargo test suite wrapper
#
# Arguments: 1 title, 2 acceptance criterion, 3 purpose, 4 key path, 5 suite ID (for offline mode), 6 expected
# method count, 7 onward cargo arguments.
run_test() {
    local title="$1" basis="$2" purpose="$3" path="$4" suite_id="$5" expected="$6"
    shift 6
    TARGET_TOTAL=$((TARGET_TOTAL + 1))

    log ""
    log "── $title"
    log "   Basis: $basis"
    log "   Purpose: $purpose"
    log "   Path: $path"

    # Split at -- : before -> cargo args, after -> libtest args.
    local -a cargo_args=() libtest_args=() in_libtest=0
    for arg in "$@"; do
        if [[ "$arg" == "--" ]]; then
            in_libtest=1
            continue
        fi
        [[ "$in_libtest" -eq 0 ]] && cargo_args+=("$arg") || libtest_args+=("$arg")
    done

    if [[ "$LIST_ONLY" == "1" ]]; then
        local list_output list_status=0 test_names count
        list_output="$(
            python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "${cargo_args[@]}" -- --list --format terse "${libtest_args[@]}" 2>&1
        )" || list_status=$?
        printf '%s\n' "$list_output"

        if [[ "$list_status" -ne 0 ]]; then
            TARGET_FAILED=$((TARGET_FAILED + 1))
            record_infra "$title: libtest --list failed (cargo exit=$list_status)"
            log "  Failure details (log tail):"
            printf '%s\n' "$list_output" | tail -n 60 | sed 's/^/    | /'
            return 0
        fi

        test_names="$(
            printf '%s\n' "$list_output" | awk '
                /: test$/ {
                    sub(/: test$/, "")
                    print
                }
            '
        )"
        count="$(printf '%s\n' "$test_names" | awk 'NF { count++ } END { print count + 0 }')"
        TOTAL=$((TOTAL + count))
        if [[ "$count" -eq 0 ]]; then
            TARGET_FAILED=$((TARGET_FAILED + 1))
            record_infra "$title: 0 matching tests (check target and filter)"
            return 0
        fi
        if [[ "$count" -ne "$expected" ]]; then
            TARGET_FAILED=$((TARGET_FAILED + 1))
            record_infra "$title: test inventory mismatch (expected $expected, found $count)"
            return 0
        fi

        TARGET_PASSED=$((TARGET_PASSED + 1))
        log "   Tests listed: $count (libtest --list)"
        while IFS= read -r method; do
            [[ -n "$method" ]] && log "     - $method"
        done <<<"$test_names"
        return 0
    fi

    local output status=0
    output="$(python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "${cargo_args[@]}" -- "${libtest_args[@]}" 2>&1)" || status=$?
    printf '%s\n' "$output"

    local passed failed ignored result_lines target_case_count target_is_failed=0
    read -r passed failed ignored result_lines <<<"$(
        printf '%s\n' "$output" | awk '
          /^test result: (ok|FAILED)\./ {
            result_lines++
            for (f = 1; f <= NF; f++) {
              if ($f == "passed;")  passed += $(f - 1)
              if ($f == "failed;")  failed += $(f - 1)
              if ($f == "ignored;") ignored += $(f - 1)
            }
          }
          END { printf "%d %d %d %d\n", passed, failed, ignored, result_lines }
        '
    )"

    target_case_count=$((passed + failed + ignored))
    TOTAL=$((TOTAL + target_case_count))
    PASSED=$((PASSED + passed))
    FAILED=$((FAILED + failed))
    IGNORED=$((IGNORED + ignored))

    if [[ "$result_lines" -eq 0 ]]; then
        target_is_failed=1
        record_infra "$title: no libtest summary (cargo exit=$status)"
        log "  Failure details (log tail):"
        printf '%s\n' "$output" | tail -n 60 | sed 's/^/    | /'
    elif [[ "$target_case_count" -eq 0 ]]; then
        target_is_failed=1
        record_infra "$title: ran 0 tests (check target and filter)"
    elif [[ "$target_case_count" -ne "$expected" ]]; then
        target_is_failed=1
        record_infra "$title: test count mismatch (expected $expected, ran $target_case_count)"
    fi

    if [[ "$failed" -gt 0 ]]; then
        target_is_failed=1
        while IFS= read -r method; do
            [[ -z "$method" ]] && continue
            FAILED_METHODS+=("$title::$method")
            log "  Failed: $method"
        done < <(
            printf '%s\n' "$output" | awk '/^test .* \.\.\. FAILED$/ {
                line = $0; sub(/^test /, "", line); sub(/ \.\.\. FAILED$/, "", line); print line
            }'
        )
    fi
    if [[ "$ignored" -gt 0 ]]; then
        target_is_failed=1
        while IFS= read -r method; do
            [[ -z "$method" ]] && continue
            IGNORED_METHODS+=("$title::$method")
            log "  IGNORED: $method"
        done < <(
            printf '%s\n' "$output" | awk '
                /^test .* \.\.\. ignored/ {
                    line = $0; sub(/^test /, "", line); sub(/ \.\.\. ignored$/, "", line); print line
                }
            '
        )
    fi

    # Method failures explain a nonzero cargo exit. Otherwise report a separate infrastructure failure for
    # compilation, linking, a test process crash or Cargo itself.
    if [[ "$status" -ne 0 && "$failed" -eq 0 && "$result_lines" -gt 0 ]]; then
        target_is_failed=1
        record_infra "$title: cargo exit=$status without a failed test in the output"
    elif [[ "$status" -eq 0 && "$failed" -gt 0 ]]; then
        target_is_failed=1
        record_infra "$title: cargo exited 0 but libtest reported $failed failures"
    fi

    if [[ "$target_is_failed" -eq 0 ]]; then
        TARGET_PASSED=$((TARGET_PASSED + 1))
        log "  PASS  $title ($passed tests)"
    else
        TARGET_FAILED=$((TARGET_FAILED + 1))
        log "  FAIL  $title ($passed passed / $failed failed / $ignored ignored)"
    fi

    return 0
}

# Convenience wrapper for library unit tests
lib_test() {
    local title="$1" basis="$2" purpose="$3" path="$4" expected="$5" name="$6"
    local -a cargo_args=(test --manifest-path "$LIB_MANIFEST" --lib)
    [[ "$PROFILE" == "release" ]] && cargo_args+=(--release)
    [[ "$OFFLINE" == "1" ]] && cargo_args+=(--offline)
    run_test "$title" "$basis" "$purpose" "$path" "lib" "$expected" \
        "${cargo_args[@]}" -- --test-threads=1 "$name"
}

# Convenience wrapper for integration test targets
suite_test() {
    local title="$1" basis="$2" purpose="$3" path="$4" target="$5" expected="$6" name="$7"
    local -a cargo_args=(test --manifest-path "$TESTS_MANIFEST" --test "$target")
    [[ "$PROFILE" == "release" ]] && cargo_args+=(--release)
    [[ "$OFFLINE" == "1" ]] && cargo_args+=(--offline)
    run_test "$title" "$basis" "$purpose" "$path" "suite" "$expected" \
        "${cargo_args[@]}" -- --test-threads=1 "$name"
}

log "=== Lazy Restore end-to-end tests (profile=$PROFILE, offline=$OFFLINE) ==="
[[ "$LIST_ONLY" == "1" ]] && log "(--list mode)"

# ═══════════════════════════════════════════════════════════════
# US-5: DTLB generation checks
# ═══════════════════════════════════════════════════════════════

lib_test \
    "L1 Reject stale DTLB writes across generations (T26)" \
    "US-5: DTLB generation check" \
    "Retire the backing, create a view and restore it. Invalidate the stale DTLB entry and tag the new epoch on the slow path. Check that the 0xDEAD_BEEF sentinel survives and the new generation can write." \
    "dtlb_resolve: invalidate the stale epoch, take the sparse_page_ptr slow path, then tag the new epoch" \
    1 \
    cross_generation_dtlb_write_rejected

lib_test \
    "L2 Reconcile and freeze the authoritative dirty-page count at retirement (T23-T24 prerequisite)" \
    "US-5: authoritative dirty-page count" \
    "Aliases of the same slot must agree on the dirty-page count at retirement and retain the same authoritative value after freezing." \
    "retire_view_backing -> dirty_authority_converges -> frozen aliases reject writes" \
    1 \
    dirty_authority_converges_aliases_and_freezes_on_retire

# ═══════════════════════════════════════════════════════════════
# US-6: cross-slot write protection
# ═══════════════════════════════════════════════════════════════

lib_test \
    "L3 Reject a private-page claim across slots (T29)" \
    "US-6: cross-slot ownership checks" \
    "When slot B claims a backing page already owned privately by slot A, mark_slot_private must return PermissionDenied and preserve ownership." \
    "mark_slot_private -> check the backing_id in both contexts against backend_private_owners -> PermissionDenied" \
    1 \
    cross_slot_private_claim_rejected

lib_test \
    "L4 Track the backing dirty bitmap and reset it after harvest" \
    "US-6: dirty bitmap semantics" \
    "A write across a page boundary updates both pages in the bitmap. clear_dirty_pages clears the selected bits and reclaim clears them all." \
    "store_word/write_bytes → mark_dirty_range → dirty_words[word] |= 1u64 << bit" \
    1 \
    backend_dirty_log_tracks_physical_pages_and_supports_harvest_reset

lib_test \
    "L5 Restore dirty pages per member in multi-member backing" \
    "US-6: multi-member restore" \
    "Restoring a multi-member domain must restore only the dirty pages belonging to each member." \
    "restore_retired_backing -> filter dirty_bits by member -> restore" \
    1 \
    multi_member_dirty_pages_restored_per_member

lib_test \
    "L6 Restore dirty pages in two-member backing" \
    "US-6: two-member restore" \
    "Track the two members separately and verify the dirty-page state of each member after restore." \
    "Two-phase restore -> per-member dirty-page restoration" \
    1 \
    multi_member_dirty_pages_restored_two_members

# ═══════════════════════════════════════════════════════════════
# Lifecycle and dirty page semantics
# ═══════════════════════════════════════════════════════════════

lib_test \
    "L7 Reset the logical dirty count on restore" \
    "US-5: restore semantics" \
    "Restoring retired backing resets the logical dirty count so tracking starts at zero in the new generation." \
    "restore_retired_backing → logical_dirty_count = 0" \
    1 \
    restore_zeroes_logical_dirty_count

lib_test \
    "L8 Preserve the logical dirty count across eviction" \
    "US-5: eviction semantics" \
    "Evicting retired backing preserves its logical dirty count, including when eviction is requested again." \
    "evict_retired_backing preserves logical_dirty_count" \
    1 \
    evicted_logical_dirty_count_survives_evict

lib_test \
    "L9 Evict retired backing above the watermark" \
    "US-5: watermark eviction" \
    "When resident bytes of retired backing exceed the watermark, automatic eviction limits memory pressure." \
    "retire_view_backing -> compare retired_resident_bytes with the watermark -> evict" \
    1 \
    retired_resident_bytes_exceeds_watermark_triggers_evict

lib_test \
    "L10 Retained canonical pages remain immutable" \
    "US-5: canonical page immutability" \
    "Retained canonical pages must remain immutable after restore and reject subsequent writes." \
    "bootstrap_identity_pages -> retire -> restore -> verify canonical page immutability" \
    1 \
    retained_canonical_pages_are_immutable

lib_test \
    "L11 Evict the oldest retired generation under memory pressure" \
    "US-5: deterministic eviction" \
    "Under allocation pressure, eviction must select the oldest retired generation in deterministic order." \
    "allocation_pressure → evict_oldest_retired_generation" \
    1 \
    allocation_pressure_evicts_the_oldest_retired_generation_deterministically

# Integration: tech_point2 tests

suite_test \
    "L12 Restore only permitted backing state (integration)" \
    "T2: backing lifecycle" \
    "Exercise create_view -> publish_cold_backing -> retire -> restore and verify the resulting state against the specification." \
    "MemoryTransaction -> execute_memory_transaction -> retire -> restore -> verify canonical page state" \
    address_space_vm \
    1 \
    t2_backing_lifecycle_restores_only_allowed_state

log ""
log "=== Summary ==="
log "Design cases: $DESIGN_CASES"
log "Targets: $TARGET_TOTAL"
log "target PASS: $TARGET_PASSED"
log "target FAIL: $TARGET_FAILED"
log "Rust tests: $TOTAL"
log "PASS: $PASSED"
log "FAIL: $FAILED"
log "IGNORED: $IGNORED"
log "Infrastructure failures: $INFRA_FAILED"

if [[ "${#FAILED_METHODS[@]}" -gt 0 ]]; then
    log "Failed tests:"
    for m in "${FAILED_METHODS[@]}"; do log "  - $m"; done
fi
if [[ "${#IGNORED_METHODS[@]}" -gt 0 ]]; then
    log "IGNORED tests:"
    for m in "${IGNORED_METHODS[@]}"; do log "  - $m"; done
fi
if [[ "$INFRA_FAILED" -gt 0 ]]; then
    log "Infrastructure failure summary:"
    for r in "${INFRA_REPORTS[@]}"; do log "  - $r"; done
fi

if [[ "$TARGET_TOTAL" -ne "$DESIGN_CASES" ]]; then
    log "Lazy Restore acceptance: target count mismatch (expected $DESIGN_CASES, got $TARGET_TOTAL)."
    exit 1
fi
if [[ "$TARGET_FAILED" -gt 0 || "$FAILED" -gt 0 || "$IGNORED" -gt 0 || "$INFRA_FAILED" -gt 0 ]]; then
    log "Lazy Restore acceptance has failed or unexecuted tests."
    exit 1
fi
log "All Lazy Restore tests passed."
