#!/usr/bin/env bash
# Lazy Restore negative tests verify that e2e-txplane-lazy-restore.sh fails closed for each fault class.
#
# Story 19.1 AC 173-177: inject six faults with a scripted cargo (compile failure, test failure, ignored test, zero
# matches, wrong method count and malformed status). Each must exit nonzero. Then inject a real Rust test failure,
# verify gate failure and remove the fault to verify recovery (exit 0).
#
# Also cover --list for AC 161-165. Zero matches and manifest drift must both fail closed.
#
# The self-test exits nonzero if any negative case unexpectedly passes. The real Rust injection rebuilds the
# riscv32_vm library and takes longer than mocked cases.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATE="$ROOT/scripts/e2e-txplane-lazy-restore.sh"
LIB_SRC="$ROOT/riscv32_vm/src/core/base_vm.rs"
TEST_FN="cross_generation_dtlb_write_rejected"

WORK="$(mktemp -d)"
injected=0

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$1"; }

restore_src() {
    if [[ "$injected" -eq 1 && -f "$WORK/base_vm.rs.bak" ]]; then
        cp "$WORK/base_vm.rs.bak" "$LIB_SRC"
        injected=0
    fi
}
trap 'restore_src; rm -rf "$WORK"' EXIT

# Mock cargo: environment variables select output and exit status.
FAKE_BIN="$WORK/bin"
mkdir -p "$FAKE_BIN"
cat > "$FAKE_BIN/cargo" <<'CARGO'
#!/usr/bin/env bash
if [[ -n "${SELFTEST_OUT:-}" ]]; then
    printf '%s' "$SELFTEST_OUT"
fi
exit "${SELFTEST_EXIT:-0}"
CARGO
chmod +x "$FAKE_BIN/cargo"

# Run the gate and require a nonzero exit for a negative case.
# Usage: expect_nonzero <title> <output> <exit-code> [additional gate arguments...]
expect_nonzero() {
    local title="$1" out="$2" code="${3:-0}"
    shift 3
    if SELFTEST_OUT="$out" SELFTEST_EXIT="$code" PATH="$FAKE_BIN:$PATH" \
        "$GATE" "$@" >"$WORK/gate.log" 2>&1; then
        fail "$title: gate exited 0 (false pass)"
        sed 's/^/    | /' "$WORK/gate.log" | tail -n 20
    else
        pass "$title: gate returned nonzero as expected"
    fi
}

# 1) Inject six fault classes in run mode.
expect_nonzero "compile failure (Cargo returns nonzero without a summary)" "" 1
expect_nonzero "test failure (libtest reports failed)" \
    $'test cross_generation_dtlb_write_rejected ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n' 101
expect_nonzero "ignored (libtest reports ignored)" \
    $'test cross_generation_dtlb_write_rejected ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 1 filtered out; finished in 0.00s\n' 0
expect_nonzero "zero matches (0 tests)" \
    $'running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n' 0
expect_nonzero "test count mismatch (expected 1, ran 2)" \
    $'test a ... ok\ntest b ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n' 0
expect_nonzero "malformed status (unparseable summary)" \
    $'garbage output without libtest summary\n' 0

# Fail-closed --list mode (AC 161-165).
expect_nonzero "list with no matches (0 listed)" "" 0 --list
expect_nonzero "list inventory mismatch (expected 1, listed 2)" \
    $'a: test\nb: test\n' 0 --list

# 2/3) Inject and remove a real Rust test failure.
cp "$LIB_SRC" "$WORK/base_vm.rs.bak"
awk -v fn="$TEST_FN" '
    !done && $0 == ("    fn " fn "() {") {
        print $0
        print "        panic!(\"e2e selftest injected failure\");"
        done = 1
        next
    }
    { print }
' "$LIB_SRC" > "$WORK/patched.rs"
mv "$WORK/patched.rs" "$LIB_SRC"
injected=1

if ! grep -q 'e2e selftest injected failure' "$LIB_SRC"; then
    fail "Fault injection: could not insert a panic in $TEST_FN"
    restore_src
else
    if "$GATE" >"$WORK/real_fail.log" 2>&1; then
        fail "Gate exited 0 after injecting a Rust test failure (false pass)"
    else
        pass "Injected Rust test failure: top-level gate returned nonzero"
    fi

    restore_src
    if "$GATE" >"$WORK/real_ok.log" 2>&1; then
        pass "After removing the fault, the same gate passed (exit 0)"
    else
        fail "Gate still returned nonzero after removing the fault (false failure)"
        tail -n 35 "$WORK/real_ok.log"
    fi
fi

echo ""
echo "=== Negative gate self-test summary ==="
echo "PASS: $PASS"
echo "FAIL: $FAIL"
if [[ "$FAIL" -gt 0 ]]; then
    echo "Negative gate self-tests failed (false pass or false failure)."
    exit 1
fi
echo "All negative gate self-tests passed."
