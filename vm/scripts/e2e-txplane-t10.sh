#!/usr/bin/env bash
# Stable ABI V1 / T10 strict acceptance or development integration, like T1-T8.
# Bash owns discovery, builds, real execution, regression and failure reporting.
# Inline Python only validates JSON evidence; it never launches a stage.
set -uo pipefail

# Measure the whole entry, including preparation, lock waits and child gates.
ENTRY_STARTED=$SECONDS
ENTRY_TIMINGS_FILE=""
report_total_duration() {
  local status=$? elapsed=$((SECONDS - ENTRY_STARTED))
  printf '\nTotal runtime [%s]: %02dh %02dm %02ds (%d seconds, exit code %d)\n' \
    "e2e-txplane-t10.sh" "$((elapsed / 3600))" "$((elapsed / 60 % 60))" "$((elapsed % 60))" "$elapsed" "$status"
  printf 'TOTAL_TIMING entry=%s seconds=%s command_exit=%s\n' "e2e-txplane-t10.sh" "$elapsed" "$status"
  if [[ -n "$ENTRY_TIMINGS_FILE" && -f "$ENTRY_TIMINGS_FILE" ]]; then
    printf 'TOTAL\t%s\t%s\n' "$elapsed" "$status" >>"$ENTRY_TIMINGS_FILE" || true
  fi
  return "$status"
}
RUN_STARTED=$ENTRY_STARTED

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$REPO_ROOT/vm/scripts/build-toolchain-preflight.sh"
EXPECTED_CASE_COUNT=46
EXPECTED_INVENTORY_SHA256=f5c637453e984d1cab1b35a9e1b3cdb36a47b93fb5a306e83159c457b4887b2e
SUITE_CANDIDATE=unknown
SUITE_FROZEN=unknown
MODE=run
LIST_ONLY=0
# Host default only: do not inject it into guest Makefiles that default to release-lto.
PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$REPO_ROOT/scripts/configure.py" value --field build.host_profile)}" || exit 2

usage() {
  cat <<'EOF'
Usage: e2e-txplane-t10.sh [--list|--t10-only|--full|--orchestration-self-test]

Run the following stages in order (real cases can run in separate processes):
  1. Check sources, the Stable ABI V1 lock and the inventory of 46 real tests.
  2. Check toolchains, test ABI and chain components, and build Stable ABI V1 artifacts from source.
  3. Run each real T10 case and verify identity, reclamation and cold/warm equivalence evidence.
  For the full T1-T10 suite, run e2e-txplane-stable-v1.sh. T10 does not nest earlier regressions.

--list validates the inventory only. Run the suite for acceptance.
--t10-only runs Stable ABI V1 / T10 and reports only its result. It skips T1-T8 and T9.
--full delegates to the Stable V1 suite, including the formal T9 P01-P07 performance report.
--orchestration-self-test checks failure and missing-result handling in the shared orchestrator without running product cases.
TXPLANE_BUILD_JOBS sets parallel workload builds (up to 4 by default). Set TXPLANE_ARTIFACT_CACHE=0 to disable artifact caching.
TXPLANE_TEST_JOBS=1..4 sets parallel real-case processes (default: available CPUs, up to 4).
PROFILE defaults to release. Development runs reuse TXPLANE_T10_DEV_CACHE (default: target/t10-development-cache).
Total runtime is printed on success and failure. See timings.tsv in the results directory for stage and total timings. Set TXPLANE_DIGEST_CACHE=0 to disable development file hash reuse.
TXPLANE_T10_RESULTS sets the results root. Each run creates a run-* directory automatically.
TXPLANE_STRICT_SOURCE defaults to 1 (clean source required). Set it to 0 to snapshot the working tree for development integration tests.
Strict run: TXPLANE_STRICT_SOURCE=1 ./vm/scripts/e2e-txplane-t10.sh
Development run: TXPLANE_STRICT_SOURCE=0 ./vm/scripts/e2e-txplane-t10.sh
Development runs report DEV_PASS on success and leave the original workspace intact. Strict acceptance requires a separate strict run.
EOF
}

log() { printf '%s\n' "$*"; }

# Share status and generated-output rules with all native acceptance checks.
# A failed inspection propagates as failure, never as a clean tree.
source_changes() {
  python3 -B "$REPO_ROOT/experiments/support/runner/workspace_paths.py" --status "$REPO_ROOT" --acceptance
}

# JSON boundary only: retain structural validation, not grep-based substitutes.
evidence_json() {
  python3 -B - "$REPO_ROOT" "$TARGET_DIR" "$@" <<'PY_T10_EVIDENCE'
import hashlib
import json
import os
from pathlib import Path
import re
import sys
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

ROOT, OUTPUT = map(Path, sys.argv[1:3])
ROLES = {"kernel", "object_reader", "object_writer", "multi_member", "byte_return",
         "observe_module", "observe_error_module", "observe_no_write_module", "direct_module", "cross_view"}
ROLES.update(f"observe_{count}" for count in (0, 1, 2, 8, 9, 20))

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()



def check(condition, message):
    if not condition:
        raise ValueError(message)


def inventory():
    value = json.loads((ROOT / "vm/scripts/t10-cases.json").read_text())
    check(value["schema"] == 1 and value["suite_id"] == 7, "wrong inventory schema/suite")
    rows = value["cases"]
    check(len(rows) == 46, "expected 46 real cases")
    check(len({r["id"] for r in rows}) == len(rows), "duplicate case ID")
    check(len({r["test"] for r in rows}) == len(rows), "duplicate test mapping")
    for row in rows:
        check(isinstance(row.get("owner"), str) and row["owner"] and not any(c in row["owner"] for c in "\t\r\n"), "invalid case owner")
        check(re.fullmatch(r"[a-z0-9_]+", row["id"]), "unsafe case ID")
        check(row["test"] == "t10_real_" + row["id"], "case/test mismatch")
    return rows



def artifact_manifest(path, output, commit):
    value = json.loads(path.read_text())
    check(value.get("schema") == 1 and value.get("suite_id") == 7, "wrong artifact suite/schema")
    check(value.get("source_commit") == commit, "artifacts have a different source commit")
    check(value.get("fallback") == 0, "artifact fallback is forbidden")
    artifacts = {}
    for item in value["artifacts"]:
        role = item["role"]
        check(role not in artifacts, "duplicate artifact role")
        file = (output / item["path"]).resolve()
        check(file.is_relative_to(output.resolve()) and file.is_file(), "artifact escapes run directory")
        check(sha(file) == item["sha256"], "artifact hash mismatch: " + role)
        artifacts[role] = {**item, "path": str(file)}
    check(ROLES <= artifacts.keys(), "required Stable ABI V1 artifacts are missing")
    return artifacts


def validate_case(value, row, commit, artifacts, run_id):
    """Shared identity checks; semantic assertions belong to each real Rust test."""
    check(value.get("schema") == 1 and value.get("case_id") == row["id"], "wrong case evidence")
    check(value.get("run_id") == run_id and value.get("source_commit") == commit, "stale case evidence")
    check(value.get("suite_id") == 7 and value.get("profile_version") == 2, "wrong profile/suite")
    check(value.get("execution_kind") == "real_vm" and value.get("fallback") == 0, "fixture/fallback evidence")
    check(value.get("kernel_sha256") == artifacts["kernel"]["sha256"], "wrong Kernel artifact")
    for digest in ("active_revision_digest", "profile_seal_digest"):
        check(re.fullmatch(r"[0-9a-f]{64}", value.get(digest, "")), "missing " + digest)
    check(value.get("status") == "PASS" and value.get("sessions_cleaned") is True, "failed session cleanup/assertion")
    check(isinstance(value.get("observations"), list) and value["observations"], "missing host observations")
    if row["id"].startswith("reuse_"):
        counts = value.get("counters", {})
        for field in ("engine_builds", "module_links", "domain_builds", "object_copies", "copied_bytes"):
            check(type(counts.get(field)) is int and counts[field] >= 0, "missing real counter " + field)
        # Exact results, terminal error, ordered events, effects and gas from both executions.
        cold, warm = value.get("cold"), value.get("warm")
        check(isinstance(cold, dict) and isinstance(warm, dict), "missing cold/warm executions")
        for field in ("result", "error", "effects", "events", "gas"):
            check(field in cold and field in warm and cold[field] == warm[field], "cold/warm mismatch: " + field)
        check(cold.get("suite_id") == warm.get("suite_id") == 7, "cross-suite equivalence")
        check(cold.get("kernel_sha256") == warm.get("kernel_sha256") == artifacts["kernel"]["sha256"], "cross-kernel equivalence")
        check(re.fullmatch(r"[0-9a-f]{64}", cold.get("cost_digest", "")) and cold["cost_digest"] == warm.get("cost_digest"), "cross-cost equivalence")



def validate_reuse_baseline(value, baseline):
    """Ablation modes must agree with cold rebuild, not just with themselves."""
    check(isinstance(baseline, dict), "cold-rebuild baseline is unavailable")
    for phase in ("cold", "warm"):
        for field in ("result", "error", "effects", "events", "gas", "suite_id", "kernel_sha256", "cost_digest"):
            check(value[phase][field] == baseline[field], "reuse mode differs from cold rebuild: " + field)


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def main():
    action, args = sys.argv[3], sys.argv[4:]
    path = OUTPUT / "run.json"
    if action == "init":
        save(path, dict(schema=1, scope="t10-final-acceptance", source_commit=args[0],
                        suite_id=7, candidate=None, suite_frozen=None,
                        source_strict=int(os.environ.get("TXPLANE_STRICT_SOURCE", "1")),
                        development_source=(json.loads((OUTPUT / "development-source.json").read_text())
                                            if (OUTPUT / "development-source.json").exists() else None),
                        commands=[], cases=[], infra=[], product=[]))
        return
    manifest = json.loads(path.read_text())
    if action == "inventory":
        rows = inventory()
        manifest["inventory"] = rows
        for row in rows:
            print(row["id"], row["owner"], row["test"], sep="\t")
    elif action == "abi":
        lock = ROOT / "common/txplane_abi/releases/stable-v1"
        manifest["abi"] = {name: sha(lock / name) for name in
                           ("abi-lock.toml", "wire-manifest.txt", "profile-vectors.txt")}
        release = tomllib.loads((lock / "abi-lock.toml").read_text())
        check(release["suite_id"] == 7 and release["name"] == "TxPlane Stable ABI V1",
              "wrong ABI release identity")
        check(release["state"] == "candidate", "Stable V1 has not been approved for publication")
        check(not any(release[field] for field in ("reviewed", "frozen", "e2e_ready")),
              "candidate cannot self-authorize publication")
        manifest.update(candidate=1, suite_frozen=False, suite_stability=release["state"])
        print(1, 0, sep="\t")
    elif action == "command":
        label, cwd, code, logfile, *argv = args
        manifest["commands"].append(dict(label=label, cwd=cwd, argv=argv,
                                         exit_code=int(code), log=logfile, sha256=sha(logfile)))
    elif action == "toolchain":
        label, report = args
        manifest.setdefault("toolchains", {})[label] = dict(path=report, sha256=sha(report))
    elif action == "issue":
        kind, reason = args
        check(kind in ("infra", "product"), "invalid failure category")
        manifest[kind].append(reason)
    elif action == "row":
        case_id, status, reason = args
        check(status in ("LISTED", "MISSING", "FAIL"), "invalid pre-validation case status")
        source = next(row for row in manifest["inventory"] if row["id"] == case_id)
        row = next((r for r in manifest["cases"] if r["id"] == case_id), None)
        if row is None:
            row = dict(source)
            manifest["cases"].append(row)
        row.update(status=status)
        if reason:
            row["reason"] = reason
    elif action == "artifacts":
        manifest["artifacts"] = artifact_manifest(
            OUTPUT / "artifacts/manifest.json", OUTPUT / "artifacts", manifest["source_commit"])
    elif action == "case":
        case_id = args[0]
        row = next(row for row in manifest["cases"] if row["id"] == case_id)
        evidence = OUTPUT / (case_id + ".json")
        try:
            value = json.loads(evidence.read_text())
            row["fallback"] = value.get("fallback", 0) if type(value.get("fallback", 0)) is int else 1
            validate_case(value, row, manifest["source_commit"], manifest["artifacts"], OUTPUT.name)
            if case_id.startswith("reuse_"):
                baseline = OUTPUT / "reuse-baseline.json"
                if case_id == "reuse_cold":
                    save(baseline, value["cold"])
                else:
                    validate_reuse_baseline(value, json.loads(baseline.read_text()))
            row.update(status="PASS", evidence_sha256=sha(evidence))
        except (ValueError, OSError, KeyError, TypeError) as error:
            row.update(status="FAIL", reason=str(error))
            save(path, manifest)
            raise
    elif action == "summary":
        mode, shell_infra, shell_product = args
        # Bash also counts failed writes, so a broken JSON ledger cannot erase failures.
        while len(manifest["infra"]) < int(shell_infra):
            manifest["infra"].append("failed to persist an infrastructure failure")
        while len(manifest["product"]) < int(shell_product):
            manifest["product"].append("failed to persist a product failure")
        rows = manifest["cases"]
        expected = manifest.pop("inventory", [])
        check(len({r["id"] for r in rows}) == len(rows), "duplicate final case row")
        check({r["id"] for r in rows} <= {r["id"] for r in expected}, "unexpected final case row")
        for source in expected:
            if not any(r["id"] == source["id"] for r in rows):
                rows.append(dict(source, status="MISSING", reason="case was not reached"))
        if mode == "run":
            for row in rows:
                if row["status"] == "LISTED":
                    row.update(status="MISSING", reason="case was listed but not executed")
        missing = sum(r["status"] == "MISSING" for r in rows) + max(0, 46 - len(rows))
        product = len(manifest["product"]) + sum(r["status"] == "FAIL" for r in rows)
        infra = len(manifest["infra"])
        fallback = sum(r.get("fallback", 0) for r in rows)
        status = "FAIL" if missing or product or infra or fallback else "PASS"
        if mode == "run" and manifest.get("source_strict", 1) == 0:
            manifest["scope"] = "t10-development-integration"
            if status == "PASS":
                status = "DEV_PASS"
        manifest.update(mode=mode, status=status, coverage_missing=missing,
                        product_fail=product, infra_fail=infra, fallback=fallback)
        save(OUTPUT / "summary.json", manifest)
        print(status, product, infra, missing, fallback, sep="\t")
        return
    else:
        raise ValueError("unknown evidence operation: " + action)
    save(path, manifest)


try:
    main()
except (ValueError, OSError, KeyError, TypeError, StopIteration) as error:
    print("evidence validation failed: " + str(error), file=sys.stderr)
    raise SystemExit(1)
PY_T10_EVIDENCE
}

record_infra() {
  INFRA_FAIL=$((INFRA_FAIL + 1))
  log "  INFRA FAIL  $*"
  printf '%s\n' "$*" >>"$TARGET_DIR/infra-errors.txt"
  evidence_json issue infra "$*" || log "  INFRA FAIL  cannot persist failure evidence"
}

record_product() {
  PRODUCT_FAIL=$((PRODUCT_FAIL + 1))
  log "  PRODUCT FAIL  $*"
  printf '%s\n' "$*" >>"$TARGET_DIR/product-errors.txt"
  evidence_json issue product "$*" || record_infra "cannot persist product failure evidence"
}

prepare_development_source() {
  if [[ "${TXPLANE_STRICT_SOURCE:-1}" == 0 ]]; then
    if [[ -n "${TXPLANE_RUN_SOURCE_ROOT:-}" ]]; then
      local inherited_changes
      inherited_changes="$(source_changes)" || return 1
      [[ "$(realpath "$REPO_ROOT")" == "$(realpath "$TXPLANE_RUN_SOURCE_ROOT")" &&
         "$(git -C "$REPO_ROOT" rev-parse HEAD)" == "${TXPLANE_RUN_SOURCE_COMMIT:-}" &&
         -z "$inherited_changes" ]] || { log 'FAIL invalid inherited source snapshot'; return 1; }
      python3 -B - "$TXPLANE_RUN_SOURCE_REPORT" "$TARGET_DIR/development-source.json" "$TXPLANE_RUN_SOURCE_COMMIT" <<'PY_SOURCE'
import json,sys
from pathlib import Path
value=json.loads(Path(sys.argv[1]).read_text())
assert value['snapshot_commit']==sys.argv[3], 'inherited source report mismatch'
value['reused_by_child']=True
Path(sys.argv[2]).write_text(json.dumps(value,indent=2)+'\n')
PY_SOURCE
      [[ $? == 0 ]] || return 1
      log "DEVELOPMENT_SOURCE inherited=$REPO_ROOT"
      return 0
    fi
    export TXPLANE_ARTIFACT_CACHE_DIR
    TXPLANE_ARTIFACT_CACHE_DIR=$(realpath -m -- "${TXPLANE_ARTIFACT_CACHE_DIR:-$REPO_ROOT/target/acceptance-artifact-cache}") || return 1
    export TXPLANE_T10_DEV_CACHE
    TXPLANE_T10_DEV_CACHE=$(realpath -m -- "${TXPLANE_T10_DEV_CACHE:-$REPO_ROOT/target/t10-development-cache}") || return 1
    mkdir -p "$TXPLANE_T10_DEV_CACHE" || return 1
    local started=$SECONDS
    exec {development_lock}>"$TXPLANE_T10_DEV_CACHE/run.lock"
    flock "$development_lock" || return 1
    record_timing development-lock "$started" 0
    started=$SECONDS
    if ! python3 -B "$REPO_ROOT/vm/scripts/prepare-t10-development-source.py" \
        --source-root "$REPO_ROOT" --destination "$TXPLANE_T10_DEV_CACHE/source" --reuse \
        --report "$TARGET_DIR/development-source.json" >"$TARGET_DIR/development-source.log" 2>&1; then
      record_timing development-source "$started" 1
      log "FAIL development source snapshot (see $TARGET_DIR/development-source.log)"
      return 1
    fi
    record_timing development-source "$started" 0
    REPO_ROOT="$TXPLANE_T10_DEV_CACHE/source"
    log "DEVELOPMENT_SOURCE snapshot=$REPO_ROOT provenance=$TARGET_DIR/development-source.json"
  fi
  return 0
}

prepare_run() {
  local destination
  destination="$(realpath -m -- "${TXPLANE_T10_RESULTS:-$REPO_ROOT/target/t10-e2e}")" || return 1
  mkdir -p "$destination" || return 1
  TARGET_DIR="$(mktemp -d "$destination/run-XXXXXX")" || return 1
  RUN_ID="${TARGET_DIR##*/}"
  ENTRY_TIMINGS_FILE="$TARGET_DIR/timings.tsv"
  printf 'stage\tseconds\tcommand_exit\n' >"$TARGET_DIR/timings.tsv"
  MANIFEST="$TARGET_DIR/artifacts/manifest.json"
  BUILD_TOOLCHAINS_REPORT="$TARGET_DIR/build-toolchains.json"
  INFRA_FAIL=0
  PRODUCT_FAIL=0
  ARTIFACTS_READY=0
  INVENTORY_READY=0
  declare -ga CASE_IDS=()
  declare -gA CASE_OWNER=() CASE_TEST=() CASE_AVAILABLE=()
  mkdir -p "$TARGET_DIR/tmp" || return 1
  export TMPDIR="$TARGET_DIR/tmp" RUSTUP_AUTO_INSTALL=0 PYTHONDONTWRITEBYTECODE=1
  # Explicit Cargo flags above do not reach nested Make invocations in T9.
  export CARGO_NET_OFFLINE=true
  prepare_acceptance_build_cache 7 || return
  export CARGO_TARGET_DIR="${TXPLANE_ACCEPTANCE_HOST_TARGET:-${CARGO_TARGET_DIR:-$REPO_ROOT/target/t10-cargo}}"
  export CARGO_TERM_COLOR=never
  : >"$TARGET_DIR/infra-errors.txt"
  : >"$TARGET_DIR/product-errors.txt"
  prepare_development_source || return 1
  SOURCE_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)" || SOURCE_COMMIT=""
  evidence_json init "$SOURCE_COMMIT"
}

capture_source_provenance() {
  [[ -n "$SOURCE_COMMIT" ]] || record_infra "cannot resolve source commit"
  if ! source_changes >"$TARGET_DIR/source-changes.txt"; then
    record_infra "cannot inspect source tree at start"
  elif [[ -s "$TARGET_DIR/source-changes.txt" ]]; then
    record_infra "source tree is dirty at start"
  fi
}

verify_source_provenance_stable() {
  local current
  current="$(git -C "$REPO_ROOT" rev-parse HEAD)" || current=""
  [[ -n "$current" && "$current" == "$SOURCE_COMMIT" ]] || record_infra "HEAD changed during acceptance"
  if ! source_changes >"$TARGET_DIR/source-changes-after.txt"; then
    record_infra "cannot inspect source tree at finish"
  elif [[ -s "$TARGET_DIR/source-changes-after.txt" ]]; then
    record_infra "source tree is dirty at finish"
  fi
}

record_timing() {
  local label="$1" started="$2" status="$3"
  printf '%s\t%s\t%s\n' "$label" "$((SECONDS - started))" "$status" >>"$TARGET_DIR/timings.tsv"
  log "STAGE_TIMING name=$label seconds=$((SECONDS - started)) command_exit=$status"
}

run_logged() {
  local label="$1" cwd="$2" status=0 started=$SECONDS
  shift 2
  local logfile="$TARGET_DIR/$label.log"
  # Expand the shorthand before execution AND before recording command identity.
  if [[ "${1:-}" == host_cargo ]]; then
    shift
    local profile="$PROFILE"
    [[ "$profile" == debug ]] && profile=test
    set -- python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --profile "$profile" "$@"
  fi
  log "RUN $label"
  (cd "$cwd" && "$@") >"$logfile" 2>&1 || status=$?
  if ! evidence_json command "$label" "$cwd" "$status" "$logfile" "$@"; then
    record_infra "cannot record command/log identity: $label"
    status=125
  fi
  record_timing "$label" "$started" "$status"
  if [[ $status == 0 ]]; then log "PASS $label"; else log "FAIL $label (exit=$status, log=$logfile)"; fi
  return "$status"
}

component_result_ok() {
  awk '
    /^test result: ok\. [0-9]+ passed; [0-9]+ failed; [0-9]+ ignored;/ {
      found=1; passed += $4
      if ($6 != 0 || $8 != 0) bad=1
    }
    END {exit !(found && passed > 0 && !bad)}
  ' "$1"
}

verify_bound_object_results() {
  # Freeze names as well as counts: another passing test cannot replace a
  # required real Guest test, and an ignored test cannot satisfy coverage.
  python3 -B - "$@" <<'PY_BOUND_OBJECT'
from collections import Counter
from pathlib import Path
import re
import sys

expected = {
    "t1_chain_real_engine_terminal_matrix",
    "an_executed_transaction_commits_and_settles_fees",
    "an_object_whose_span_was_never_reported_holds_the_import_closed",
    "real_guest_simulation_observes_pre_rollback_capacity",
}
text = Path(sys.argv[1]).read_text()
if len(sys.argv) == 3:
    def listed(raw):
        return Counter(re.findall(r"^(\S+): test$", raw, re.MULTILINE))
    if listed(text) != Counter(expected) or listed(Path(sys.argv[2]).read_text()):
        sys.exit("bound-object inventory requires all four named real Guest tests enabled")
    sys.exit(0)
# Backend identity uses direct stderr writes, which can split a libtest row
# anywhere when stdout/stderr share a log. Remove only complete, known records
# from this parsing copy (including their newline), preserving the raw evidence
# and all test statuses. Unknown or truncated diagnostics must not imply success.
backend = r"(?:software-mmu|host-mmu)"
text = re.sub(
    rf"TXPLANE_MEMORY_BACKEND transaction_id=[0-9]+ requested={backend} "
    rf"actual={backend} ready=1 "
    r"compiled_policy=(?:software-mmu-only|host-mmu-only|dual-capability) pid=[0-9]+\n",
    "", text,
)
rows = re.findall(r"^test (\S+) \.\.\. (.+)$", text, re.MULTILINE)
summaries = re.findall(r"^test result: .*", text, re.MULTILINE)
valid = (
    Counter(name for name, _ in rows) == Counter(expected)
    and all(status == "ok" for _, status in rows)
    and len(summaries) == 1
    and re.fullmatch(
        rf"test result: ok\. {len(expected)} passed; 0 failed; 0 ignored; "
        r"0 measured; 0 filtered out;(?: finished in .+)?", summaries[0]
    )
)
if not valid:
    print("bound-object coverage requires all four named real Guest tests, with no ignored or filtered tests", file=sys.stderr)
    sys.exit(1)
PY_BOUND_OBJECT
}

list_bound_object_tests() {
  local label=chain-t1-bound-object-inventory
  local -a command=(host_cargo -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)"
                    --locked --offline --test txplane_interpreter -- --list --format terse)
  if ! run_logged "$label" "$REPO_ROOT" "${command[@]}" ||
     ! run_logged "$label-ignored" "$REPO_ROOT" "${command[@]}" --ignored ||
     ! verify_bound_object_results "$TARGET_DIR/$label.log" "$TARGET_DIR/$label-ignored.log"; then
    record_infra "T1 bound-object/capacity test inventory changed; see $label.log"
  fi
}

run_component() {
  local label="$1"
  shift
  if ! run_logged "$label" "$REPO_ROOT" "$@" || ! component_result_ok "$TARGET_DIR/$label.log"; then
    record_product "$label failed or reported zero/ignored tests"
  fi
}

run_chain_profile_tests() {
  local module=vm::backends::txplane_rv32 selector
  local -a selectors=(
    "${module}::execution_candidate::" "${module}::execution_code::" "${module}::execution_image::"
    bpa::tests::suite5_member_indices_are_domain_local_without_changing_old_packages
    chain::runner::t10_tests::suite5_restore_rejects_a_different_suite_without_mutation
  )
  local label=chain-profile
  local -a command=(host_cargo -p txplane-chain --features "$(acceptance_memory_features riscv32-vm)" --locked --offline --lib -- "${selectors[@]}")
  if [[ "$MODE" == list ]]; then
    label=chain-profile-inventory
    if ! run_logged "$label" "$REPO_ROOT" "${command[@]}" --list --format terse ||
       ! run_logged "$label-ignored" "$REPO_ROOT" "${command[@]}" --list --format terse --ignored; then
      record_infra "cannot enumerate chain-profile tests"
      return
    fi
    if grep -q ': test$' "$TARGET_DIR/$label-ignored.log"; then
      record_infra "chain-profile contains ignored tests"
    fi
  elif ! run_logged "$label" "$REPO_ROOT" "${command[@]}" || ! component_result_ok "$TARGET_DIR/$label.log"; then
    record_product "chain-profile failed or reported zero/ignored tests"
    return
  fi
  for selector in "${selectors[@]}"; do
    if ! awk -v want="$selector" -v mode="$MODE" '
      mode == "list" && /: test$/ { sub(/: test$/, ""); name=$0 }
      mode != "list" && $1 == "test" && $3 == "..." && $4 == "ok" { name=$2 }
      name == want || (want ~ /::$/ && index(name, want) == 1) { found++ }
      { name="" } END { exit !(want ~ /::$/ ? found > 0 : found == 1) }' "$TARGET_DIR/$label.log"; then
      record_infra "chain-profile missing or duplicated tests for $selector"
    fi
  done
}

run_toolchain_check() {
  local phase="$1" status=0 before=$INFRA_FAIL
  local label=toolchains report="$TARGET_DIR/build-toolchains.json" logfile="$TARGET_DIR/build-toolchains.log"
  if [[ "$phase" == final && $ARTIFACTS_READY != 1 ]]; then
    # A failed preflight/build has no manifest to bind. Still repeat the same
    # official toolchain probe and byte comparison, without a cascading traceback
    # from attempting to hash a nonexistent artifact manifest.
    report="$TARGET_DIR/build-toolchains-final.json"
    run_logged toolchains-final "$REPO_ROOT" python3 -B \
      "$REPO_ROOT/scripts/build_tools/check-build-toolchains.py" --output "$report" || status=$?
    if [[ $status != 0 ]] || ! cmp -s "$BUILD_TOOLCHAINS_REPORT" "$report"; then
      record_infra "build toolchains changed or final verification failed"
    fi
    evidence_json toolchain toolchains-final "$report" || record_infra "cannot record final toolchain report"
    return
  fi
  if [[ "$phase" == final ]]; then
    label=toolchains-final
    report="$TARGET_DIR/build-toolchains-final.json"
    logfile="$TARGET_DIR/build-toolchains-final.log"
    verify_build_toolchains_stable || status=$?
  else
    check_build_toolchains || status=$?
  fi
  # The shared helpers normally record the reason. Never swallow an unrecorded
  # failure if a helper exits early; retain command and report provenance too.
  if [[ $status != 0 && $INFRA_FAIL == "$before" ]]; then record_infra "$label failed"; fi
  evidence_json command "$label" "$REPO_ROOT" "$status" "$logfile" \
    python3 -B "$REPO_ROOT/scripts/build_tools/check-build-toolchains.py" --output "$report" || record_infra "cannot record $label command"
  evidence_json toolchain "$label" "$report" || record_infra "cannot record $label report"
}

load_inventory() {
  local actual
  actual="$(sha256sum "$REPO_ROOT/vm/scripts/t10-cases.json")" || actual=""
  if [[ "${actual%% *}" != "$EXPECTED_INVENTORY_SHA256" ]]; then
    record_infra "T10 frozen case inventory digest changed"
    return 1
  fi
  if ! evidence_json inventory >"$TARGET_DIR/inventory.tsv"; then
    record_infra "invalid T10 case inventory"
    return 1
  fi
  local id owner method
  while IFS=$'\t' read -r id owner method; do
    CASE_IDS+=("$id")
    CASE_OWNER["$id"]="$owner"
    CASE_TEST["$id"]="$method"
  done <"$TARGET_DIR/inventory.tsv"
  if [[ ${#CASE_IDS[@]} != "$EXPECTED_CASE_COUNT" ]]; then
    record_infra "expected $EXPECTED_CASE_COUNT real cases"
    return 1
  fi
  INVENTORY_READY=1
}

record_case() {
  local id="$1" status="$2" reason="${3:-}"
  if ! evidence_json row "$id" "$status" "$reason"; then
    record_infra "cannot record case status: $id"
  fi
  log "$status $id owner=${CASE_OWNER[$id]} ${reason:+reason=$reason}"
}

compile_real_cases() {
  python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --profile "${HOST_CARGO_PROFILE:-$PROFILE}" -p txplane-chain \
    --features "$(acceptance_memory_features foundation-e2e)" --locked --offline \
    --test functional_acceptance --no-run --message-format=json >"$TARGET_DIR/real-compile.json"
}

prepare_real_executable() {
  run_logged real-compile "$REPO_ROOT" compile_real_cases || return
  REAL_TEST_EXECUTABLE="$(python3 -B "$REPO_ROOT/vm/scripts/acceptance-test-pool.py" \
    --cargo-messages "$TARGET_DIR/real-compile.json" --target functional_acceptance \
    --output-dir "$TARGET_DIR/test-binary")" || return
}

discover_real_cases() {
  local available="$TARGET_DIR/available.txt" id count
  : >"$available"
  prepare_real_executable || { record_infra "real test precompile failed"; return; }
  if [[ -f "$REPO_ROOT/chain/txplane-chain/tests/functional_acceptance.rs" ]]; then
    if run_logged real-inventory "$REPO_ROOT" "$REAL_TEST_EXECUTABLE" --list; then
      sed -n 's/: test$//p' "$TARGET_DIR/real-inventory.log" >"$available"
      if run_logged real-inventory-ignored "$REPO_ROOT" "$REAL_TEST_EXECUTABLE" --list --ignored; then
        if grep -q ': test$' "$TARGET_DIR/real-inventory-ignored.log"; then
          record_infra "real inventory contains ignored tests"
        fi
      else
        record_infra "ignored inventory could not compile"
      fi
    else
      record_infra "real inventory could not compile"
    fi
  fi
  for id in "${CASE_IDS[@]}"; do
    count="$(grep -Fxc -- "${CASE_TEST[$id]}" "$available" || true)"
    if [[ "$count" == 1 && -f "$REPO_ROOT/vm/scripts/build-stable-t10-artifacts.sh" ]]; then
      CASE_AVAILABLE["$id"]=1
      record_case "$id" LISTED
    else
      CASE_AVAILABLE["$id"]=0
      record_case "$id" MISSING "real test or source builder is unavailable/duplicated"
    fi
  done
  # The target also contains baseline/smoke methods. The frozen 46 rows each
  # require one compiled method, independently of those additional tests.
  log "  discovered=$(wc -l <"$available") required_acceptance=$EXPECTED_CASE_COUNT"
}

build_artifacts() {
  [[ $INFRA_FAIL == 0 && $INVENTORY_READY == 1 ]] || return 0
  mkdir -p "$TARGET_DIR/artifacts" || { record_infra "cannot create artifact directory"; return; }
  if ! run_logged stable-artifacts "$REPO_ROOT" bash "$REPO_ROOT/vm/scripts/build-stable-t10-artifacts.sh" \
    --source-root "$REPO_ROOT" --output-dir "$TARGET_DIR/artifacts" --suite-id 7; then
    record_infra "Stable ABI V1 source artifact build failed"
  elif ! evidence_json artifacts >"$TARGET_DIR/artifact-validation.log" 2>&1; then
    record_infra "artifact provenance failed; see artifact-validation.log"
  else
    ARTIFACTS_READY=1
  fi
}

run_real_cases() {
  local id status
  if [[ "$ARTIFACTS_READY" != 1 || "$INFRA_FAIL" != 0 ]]; then
    for id in "${CASE_IDS[@]}"; do
      record_case "$id" MISSING "valid source-built Stable ABI V1 artifacts unavailable"
    done
    return
  fi
  python3 -B - "$REPO_ROOT/vm/scripts/t10-cases.json" "$TARGET_DIR" "$REAL_TEST_EXECUTABLE" "$REPO_ROOT" "$RUN_ID" "$MANIFEST" <<'PYJOBS'
import json,sys
from pathlib import Path
inventory, target, executable, root, run_id, manifest=sys.argv[1:]
jobs=[]
for row in json.loads(Path(inventory).read_text())['cases']:
    name=row['id']
    evidence=str(Path(target)/f'{name}.json')
    jobs.append(dict(id=name,argv=[executable,row['test'],'--exact','--nocapture','--test-threads=1'],
        cwd=root,log=str(Path(target)/f'{name}.log'),evidence=evidence,expected_tests=1,
        env=dict(TXPLANE_T10_CASE=name,TXPLANE_T10_RUN_ID=run_id,TXPLANE_T10_EVIDENCE=evidence,
                 TXPLANE_T10_ARTIFACT_MANIFEST=manifest)))
Path(target,'pool-jobs.json').write_text(json.dumps(jobs))
PYJOBS
  local pool_rc=0
  run_logged real-case-pool "$REPO_ROOT" python3 -B "$REPO_ROOT/vm/scripts/acceptance-test-pool.py" \
    --jobs-file "$TARGET_DIR/pool-jobs.json" --output-dir "$TARGET_DIR/test-pool" || pool_rc=$?
  if [[ ! -f "$TARGET_DIR/test-pool/summary.json" ]]; then
    record_infra "test pool did not produce a complete summary"
    for id in "${CASE_IDS[@]}"; do record_case "$id" MISSING "test pool failed"; done
    return
  fi
  python3 -B - "$TARGET_DIR/test-pool/summary.json" >"$TARGET_DIR/pool-results.tsv" <<'PYRESULT'
import json,sys
for row in json.load(open(sys.argv[1]))['jobs']:
    print(row['id'], row.get('returncode',125), row['status'], sep='\t')
PYRESULT
  local rc
  while IFS=$'\t' read -r id rc status; do
    evidence_json command "$id" "$REPO_ROOT" "$rc" "$TARGET_DIR/$id.log" \
      "$REAL_TEST_EXECUTABLE" "${CASE_TEST[$id]}" --exact --nocapture --test-threads=1 || record_infra "cannot record pool command"
    if [[ "$status" != PASS ]]; then
      record_case "$id" FAIL "real case failed or did not run exactly once"
    elif ! evidence_json case "$id" >"$TARGET_DIR/$id.evidence.log" 2>&1; then
      log "FAIL $id evidence validation (see $TARGET_DIR/$id.evidence.log)"
    fi
  done <"$TARGET_DIR/pool-results.tsv"
  ((pool_rc <= 1)) || record_infra "test pool reported infrastructure failure or cancellation"
}

finish() {
  verify_source_provenance_stable
  local status=FAIL product=0 infra=1 missing="$EXPECTED_CASE_COUNT" fallback=unknown
  local scope=t10-final-acceptance
  [[ "$MODE" == run && "${TXPLANE_STRICT_SOURCE:-1}" == 0 ]] && scope=t10-development-integration
  if evidence_json summary "$MODE" "$INFRA_FAIL" "$PRODUCT_FAIL" >"$TARGET_DIR/summary.tsv"; then
    IFS=$'\t' read -r status product infra missing fallback <"$TARGET_DIR/summary.tsv"
  else
    log "INFRA FAIL cannot produce summary.json"
  fi
  log ""
  log "=== T10 acceptance summary ==="
  log "mode=$MODE cases_total=$EXPECTED_CASE_COUNT product_fail=$product infra_fail=$infra coverage_missing=$missing fallback=$fallback"
  log "evidence=$TARGET_DIR"
  log "TXPLANE_E2E_SUMMARY scope=$scope mode=$MODE status=$status source_strict=${TXPLANE_STRICT_SOURCE:-1} suite_id=7 candidate=$SUITE_CANDIDATE suite_frozen=$SUITE_FROZEN product_fail=$product infra_fail=$infra coverage_missing=$missing fallback=$fallback"
  local banner_scope="T10 / Stable V1"
  [[ "$MODE" == list ]] && banner_scope="T10 inventory only"
  acceptance_banner "$banner_scope" "$status" "$((SECONDS - ${RUN_STARTED:-SECONDS}))"
  [[ "$status" == PASS || "$status" == DEV_PASS ]]
}

main() {
  local full=0
  MODE=run
  LIST_ONLY=0
  HOST_CARGO_PROFILE="$PROFILE"
  [[ "$HOST_CARGO_PROFILE" == debug ]] && HOST_CARGO_PROFILE=test
  if [[ $# -gt 1 ]]; then usage >&2; return 2; fi
  case "${1:-}" in
    "") ;;
    --list) MODE=list; LIST_ONLY=1 ;;
    --t10-only) ;;
    --full) full=1 ;;
    --orchestration-self-test)
      bash "$REPO_ROOT/vm/scripts/e2e-txplane-stable-v1.sh" --self-test
      return $?
      ;;
    -h|--help) usage; return 0 ;;
    *) usage >&2; return 2 ;;
  esac
  # Reject invalid invocation before creating evidence directories or starting
  # Cargo. Otherwise one configuration error cascades into 46 missing cases.
  export TXPLANE_STRICT_SOURCE="${TXPLANE_STRICT_SOURCE:-1}"
  if [[ "$TXPLANE_STRICT_SOURCE" != 0 && "$TXPLANE_STRICT_SOURCE" != 1 ]]; then
    printf 'error: TXPLANE_STRICT_SOURCE must be 0 or 1 (got %s); no tests were run.\n' \
      "$TXPLANE_STRICT_SOURCE" >&2
    printf 'Usage: TXPLANE_STRICT_SOURCE=0|1 ./vm/scripts/e2e-txplane-t10.sh\n' >&2
    log "TXPLANE_E2E_SUMMARY scope=t10-final-acceptance mode=$MODE status=FAIL reason=invalid_strict_source product_fail=0 infra_fail=1 coverage_missing=$EXPECTED_CASE_COUNT tests_run=0 fallback=0"
    return 2
  fi
  if [[ "$full" == 1 ]]; then
    bash "$REPO_ROOT/vm/scripts/e2e-txplane-stable-v1.sh"
    return $?
  fi
  if ! prepare_run; then
    log "TXPLANE_E2E_SUMMARY scope=t10-final-acceptance mode=$MODE status=FAIL suite_id=7 candidate=unknown suite_frozen=unknown product_fail=0 infra_fail=1 coverage_missing=$EXPECTED_CASE_COUNT fallback=unknown"
    return 1
  fi
  capture_source_provenance
  if run_logged abi-release "$REPO_ROOT" python3 -B "$REPO_ROOT/common/txplane_abi/tests/stable_release.py" --self-test; then
    if evidence_json abi >"$TARGET_DIR/abi-state.tsv"; then
      IFS=$'\t' read -r SUITE_CANDIDATE SUITE_FROZEN <"$TARGET_DIR/abi-state.tsv" ||
        record_infra "cannot read ABI publication state"
    else
      record_infra "cannot record ABI release identities"
    fi
  else
    record_infra "ABI candidate/frozen release lock failed"
  fi
  if load_inventory; then
    discover_real_cases
  fi
  if [[ $LIST_ONLY == 1 ]]; then
    run_chain_profile_tests
    list_bound_object_tests
    finish; return $?
  fi

  # Shared preflight/postflight with Foundation and T6-T8; neither installs tools.
  local toolchain_started=$SECONDS
  run_toolchain_check initial
  record_timing toolchains "$toolchain_started" "$INFRA_FAIL"
  run_component abi-unit host_cargo -p txplane_abi --features stable-v1 --locked --offline --lib
  build_artifacts
  # Candidate/profile unit tests also parse a real Kernel. A private source
  # snapshot has no kernel/kernel.elf, and inherited paths may be stale.
  # Run only after provenance validation and bind this run's selected artifact.
  if [[ "$ARTIFACTS_READY" == 1 ]]; then
    local -x TXPLANE_RISCV32_KERNEL="$TARGET_DIR/artifacts/source/kernel/kernel.elf"
    local -x TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1
    run_component chain-t10 host_cargo -p txplane-chain --features "$(acceptance_memory_features riscv32-vm)" --locked --offline --lib t10_
    run_chain_profile_tests
    # The T1 chain target uses this run's real bound-object BPA as well.
    run_component chain-t1-bound-object env \
      TXPLANE_KERNEL_ELF="$TARGET_DIR/artifacts/source/kernel/kernel.elf" \
      TXPLANE_T10_OBJECT_BPA="$TARGET_DIR/artifacts/source/contract-examples/txplane_t10_acceptance/out/txplane_t10_acceptance.bpa" \
      python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --profile "${HOST_CARGO_PROFILE:-$PROFILE}" -p txplane-chain \
      --features "$(acceptance_memory_features foundation-e2e)" --locked --offline --test txplane_interpreter
    if ! verify_bound_object_results "$TARGET_DIR/chain-t1-bound-object.log"; then
      record_product "T1 bound-object/capacity coverage changed (expected four named real tests)"
    fi
  fi
  run_real_cases
  toolchain_started=$SECONDS
  run_toolchain_check final
  record_timing toolchains-final "$toolchain_started" "$INFRA_FAIL"
  finish
}

# Sourceable for regression tests; no separate Python runner.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  trap report_total_duration EXIT
  main "$@"
  # Do not resume reading a live script file after a long development run.
  exit "$?"
fi
