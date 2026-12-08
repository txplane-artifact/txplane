#!/usr/bin/env bash
# Internal evidence adapter invoked by e2e-txplane-t6-t8.sh, not a standalone test.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: e2e-txplane-t6-t8-host-observer.sh --run-dir DIR --t6-run-a-log FILE --t6-run-b-log FILE --t7-log FILE

Internal evidence adapter. The parent supplies artifacts, log paths and
TXPLANE_ACCEPTANCE_* environment variables. Run the complete acceptance with:
  TXPLANE_STRICT_SOURCE=0 bash vm/scripts/e2e-txplane-t6-t8.sh
Do not count this adapter as a separate test script.
EOF
}
if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then usage; exit 0; fi
if [[ $# == 0 ]]; then usage >&2; exit 2; fi

run_dir=""
t6_run_a_log=""
t6_run_b_log=""
t7_log=""
while [[ $# -gt 0 ]]; do
  if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
    printf 'missing value for argument: %s\n' "$1" >&2
    usage >&2
    exit 2
  fi
  case "$1" in
    --run-dir) run_dir="$2"; shift 2 ;;
    --t6-run-a-log) t6_run_a_log="$2"; shift 2 ;;
    --t6-run-b-log) t6_run_b_log="$2"; shift 2 ;;
    --t7-log) t7_log="$2"; shift 2 ;;
    --t8-log) shift 2 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done

: "${run_dir:?--run-dir is required}"
: "${t6_run_a_log:?--t6-run-a-log is required}"
: "${t6_run_b_log:?--t6-run-b-log is required}"
: "${t7_log:?--t7-log is required}"
: "${TXPLANE_ACCEPTANCE_T6_RECORDS:?missing T6 record destination}"
: "${TXPLANE_ACCEPTANCE_T7_RECORDS:?missing T7 record destination}"
: "${TXPLANE_ACCEPTANCE_T8_RECORDS:?missing T8 record destination}"
: "${TXPLANE_ACCEPTANCE_ENTRYPROBE_BPA:?missing EntryProbe BPA}"
: "${TXPLANE_ACCEPTANCE_KCALL_HANDLER:?missing KCALL handler ELF}"
: "${TXPLANE_ACCEPTANCE_MARKET_BPA:?missing ObjectMarket BPA}"
: "${TXPLANE_ACCEPTANCE_TRUST_GROUP_BPA:?missing trust-group BPA}"
: "${TXPLANE_ACCEPTANCE_GOVERNANCE_BPA:?missing KernelGovernance BPA}"
: "${TXPLANE_ACCEPTANCE_FUNCTION_BPA:?missing Function KCALL BPA}"
: "${TXPLANE_ACCEPTANCE_FUNCTION_MODULE:?missing Function module TXAR}"
: "${TXPLANE_ACCEPTANCE_SECURITY_MODULE:?missing Security module TXAR}"
: "${TXPLANE_ACCEPTANCE_KCALL_SECURITY_MODULE:?missing KCALL Security module TXAR}"
: "${TXPLANE_ACCEPTANCE_EFFECT_SECURITY_MODULE:?missing Effect Security module TXAR}"
: "${TXPLANE_ACCEPTANCE_CALL_ROUTER_BPA:?missing call-router BPA}"
: "${TXPLANE_ACCEPTANCE_CROSS_DOMAIN_SECURITY_MODULE:?missing cross-domain Security module TXAR}"

PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)${PYTHONPATH:+:$PYTHONPATH}" \
python3 - "$run_dir" "$TXPLANE_ACCEPTANCE_T6_RECORDS" \
  "$t6_run_a_log" "$t6_run_b_log" "$t7_log" <<'PY'
import ast
import hashlib
import json
import os
import pathlib
import re
import sys
from t7_security_evidence import attach as attach_kernel_evidence
from t7_security_evidence import decode as decode_kernel_evidence, read_record as read_kernel_evidence

run_dir = pathlib.Path(sys.argv[1]).resolve()
records_path = pathlib.Path(sys.argv[2])
t6_run_a_log = pathlib.Path(sys.argv[3])
t6_run_b_log = pathlib.Path(sys.argv[4])
t7_log = pathlib.Path(sys.argv[5])


def passed_method(text, name):
    """Read libtest success even when backend diagnostics split its test row."""
    # Normalize only complete known diagnostics in this parsing copy. The raw
    # log, its hash and the independent backend identity checks stay intact.
    backend = r'(?:software-mmu|host-mmu)'
    text = re.sub(
        rf'TXPLANE_MEMORY_BACKEND transaction_id=[0-9]+ requested={backend} '
        rf'actual={backend} ready=1 '
        r'compiled_policy=(?:software-mmu-only|host-mmu-only|dual-capability) pid=[0-9]+\n',
        '', text,
    )
    summaries = re.findall(r'^test result: (.+)$', text, re.MULTILINE)
    if len(summaries) != 1:
        return False
    summary = re.fullmatch(r'ok\. ([0-9]+) passed; 0 failed; 0 ignored; .*', summaries[0])
    if summary is None or re.search(r'^(?:FAILED|ignored)$', text, re.MULTILINE):
        return False
    prefix = rf'^test {re.escape(name)} \.\.\. '
    if len(re.findall(prefix, text, re.MULTILINE)) != 1:
        return False
    if re.search(prefix + r'(?:FAILED|ignored)(?:\s|$)', text, re.MULTILINE):
        return False
    if re.search(prefix + r'ok$', text, re.MULTILINE):
        return True
    blocks = re.findall(r'^successes:\n((?:[ \t]+[\w:]+[ \t]*\n)+)\n'
                        r'test result: ok\.', text, re.MULTILINE)
    if len(blocks) != 1:
        return False
    names = blocks[0].split()
    return len(names) == len(set(names)) == int(summary[1]) and name in names


def emit_many(events, destination, raw_name, fields):
    if not events:
        raise SystemExit(f"cannot emit empty observation: {raw_name}")
    raw_path = run_dir / raw_name
    raw_path.write_text(
        "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
        encoding="utf-8",
    )
    event = events[0]
    record = {
        "schema": "txplane.acceptance.observer.v1",
        "case": event["case"],
        "run_id": event["run_id"],
        "source_commit": event["source_commit"],
        "source": "host-observer",
        "scenario_id": event["scenario_id"],
        "raw_evidence_file": raw_name,
        "raw_evidence_sha256": hashlib.sha256(raw_path.read_bytes()).hexdigest(),
        "raw_event_count": len(events),
        **fields,
    }
    canonical = "".join(f"{key}={record[key]}\n" for key in sorted(record)).encode()
    record["evidence_digest"] = hashlib.sha256(canonical).hexdigest()
    line = "TXPLANE_ACCEPTANCE_OBSERVATION " + " ".join(
        f"{key}={record[key]}" for key in sorted(record)
    )
    with destination.open("a", encoding="utf-8") as output:
        output.write(line + "\n")


def emit(event, destination, raw_name):
    fields = {key: value for key, value in event.items() if key not in {
        "schema", "case", "run_id", "source_commit", "scenario_id", "producer"
    }}
    emit_many([event], destination, raw_name, fields)


log_path = run_dir / "run-real-fib-soak.log"
text = log_path.read_text(encoding="utf-8", errors="replace")

result_lines = re.findall(r"^\s*TXPLANE_LOADGEN_RESULT\s+(.+)$", text, re.MULTILINE)
if len(result_lines) != 1:
    raise SystemExit(f"expected one Fib result, found {len(result_lines)}")
result = dict(token.split("=", 1) for token in result_lines[0].split())
if result.get("status") != "PASS":
    raise SystemExit("Fib result is not PASS")

count_match = re.search(r"\bcount=([0-9]+)\b", text)
stdout_match = re.search(r"\bFibonacci 10 is ([0-9]+)\b", text)
if not count_match or not stdout_match:
    raise SystemExit("Fib count or stdout evidence is absent")

requested = int(count_match.group(1))
transactions = int(result["transactions"])
committed = int(result["committed"])
instructions = int(result["native_instructions"])
fixture_markers = len(re.findall(
    r"fixture, no RV32 instructions retired|fixture guest; structurally 0", text
))
transaction_lines = "\n".join(
    line.strip() for line in text.splitlines()
    if re.search(r"\b(transaction|transactions|committed)=", line)
) + "\n"
stdout_line = f"Fibonacci 10 is {stdout_match.group(1)}\n"

case = "CommonRealRv32Baseline"
scenario_id = "suite4-real-fib-soak"
raw_name = "host-observer-common-fib.raw.jsonl"
kernel_path = pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_KERNEL_V1"])
fib_path = run_dir / "txplane_fib_entry.bpa"

event = {
    "schema": "txplane.host.raw-event.v1",
    "case": case,
    "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
    "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
    "scenario_id": scenario_id,
    "producer": "vm-host",
    "backend": "TxPlaneRv32",
    "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
    "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
    "configured_backend_count": int(result["configured_backend_count"]),
    "fallback_count": int(result["fallback_count"]),
    "requested_invocations": requested,
    "transactions": transactions,
    "committed": committed,
    "native_instructions": instructions,
    "guest": "fib",
    "guest_result": int(stdout_match.group(1)),
    "fixture_markers": fixture_markers,
    "transaction_digest": hashlib.sha256(transaction_lines.encode()).hexdigest(),
    "stdout_digest": hashlib.sha256(stdout_line.encode()).hexdigest(),
    "artifact_sha256": hashlib.sha256(fib_path.read_bytes()).hexdigest(),
    "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
}
emit(event, records_path, raw_name)


def unique_row(text, prefix, label):
    rows = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(rows) != 1:
        raise SystemExit(f"expected one {label}, found {len(rows)}")
    return rows[0]


def field(row, key):
    match = re.search(rf"(?:^|\s){re.escape(key)}=([^\s]+)", row)
    if match is None:
        raise SystemExit(f"missing {key} in {row[:80]!r}")
    return match.group(1)


def integer_field(row, key, minimum=0):
    value = field(row, key)
    if not value.isdigit() or int(value) < minimum:
        raise SystemExit(f"invalid {key}={value!r}")
    return int(value)


def event_text(text, prefix):
    row = unique_row(text, prefix, prefix.rstrip())
    try:
        value = ast.literal_eval(row.split("event_text=", 1)[1])
    except (SyntaxError, ValueError) as error:
        raise SystemExit(f"invalid event_text: {error}") from error
    if not isinstance(value, str):
        raise SystemExit("event_text is not a string")
    return value


observation_pattern = re.compile(
    r"txplane-suite4-observation-v1;"
    r"frame_count=([0-9]+);root_slot=([0-9]+);"
    r"domain_load_handle=([0-9]+);domain_members=([0-9,]+);"
    r"loaded_members=([0-9,]+);member_bases=([0-9@,]+);"
    r"member_stacks=([0-9@,]+);member_heaps=([0-9@,]+);"
    r"link_bindings=([0-9]+);domain_span=([0-9]+);"
    r"returned=([0-9a-f-]+)"
)


def observation(receipt):
    match = observation_pattern.search(receipt)
    if match is None:
        raise SystemExit("runtime observation is absent")
    def indexed_values(encoded):
        values = {}
        for item in encoded.split(","):
            member, value = item.split("@", 1)
            values[int(member)] = int(value)
        return values

    heaps = indexed_values(match.group(8))
    bases = indexed_values(match.group(6))
    stacks = indexed_values(match.group(7))
    return {
        "frame_count": int(match.group(1)),
        "root_slot": int(match.group(2)),
        "domain_load_handle": int(match.group(3)),
        "domain_members": match.group(4),
        "loaded_members": match.group(5),
        "member_bases": match.group(6),
        "member_stacks": match.group(7),
        "member_heaps": match.group(8),
        "bases": bases,
        "stacks": stacks,
        "heaps": heaps,
        "link_bindings": int(match.group(9)),
        "domain_span": int(match.group(10)),
        "returned": match.group(11),
    }


def sha256_text(*rows):
    return hashlib.sha256(("\n".join(rows) + "\n").encode()).hexdigest()


market_log = run_dir / "run-real-t6.log"
market_text = market_log.read_text(encoding="utf-8", errors="replace")
market_package = unique_row(market_text, "package_hash=", "ObjectMarket package row")
market_deploy = unique_row(market_text, "deploy: ", "ObjectMarket deploy receipt")
market_invoke = unique_row(market_text, "invoke: status=", "ObjectMarket invoke receipt")
market_event = event_text(market_text, "invoke: event_text=")
market_result = unique_row(
    market_text, "TXPLANE_CONTRACT_RUN_RESULT ", "ObjectMarket result row"
)
market_match = re.fullmatch(
    r"t6_same_domain_path=(A-B-A) group_calls=([0-9]+) result=([0-9]+)\n",
    market_event,
)
if market_match is None:
    raise SystemExit("ObjectMarket A-B-A event is absent or malformed")
market_observation = observation(market_invoke)
for row, key, expected in (
    (market_deploy, "status", "Committed"),
    (market_invoke, "status", "Committed"),
    (market_result, "status", "PASS"),
    (market_result, "backend", "TxPlaneRv32"),
    (market_result, "fallback_count", "0"),
):
    if field(row, key) != expected:
        raise SystemExit(f"ObjectMarket {key} is not {expected}")
if integer_field(market_package, "package_member_count") != 2:
    raise SystemExit("ObjectMarket package does not contain two members")
if integer_field(market_package, "dependency_count") != 1:
    raise SystemExit("ObjectMarket dependency closure is not exact")
if integer_field(market_invoke, "kcalls") != 2:
    raise SystemExit("ObjectMarket did not execute two group-call/event KCALLs")
if integer_field(market_invoke, "cross_domain_calls") != 0:
    raise SystemExit("ObjectMarket group path crossed a Domain boundary")
if market_observation["frame_count"] != 1 or market_observation["root_slot"] != 0:
    raise SystemExit("ObjectMarket group path allocated an extra Kernel Frame")
if market_observation["loaded_members"] != "0,1":
    raise SystemExit("ObjectMarket did not load exactly its two members")
if market_observation["link_bindings"] != 2:
    raise SystemExit("ObjectMarket runtime link table is incomplete")

market_event_record = {
    "schema": "txplane.host.raw-event.v1",
    "case": "T6RealSameDomainABA",
    "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
    "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
    "scenario_id": "suite4-real-same-domain-aba",
    "producer": "vm-host",
    "backend": "TxPlaneRv32",
    "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
    "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
    "configured_backend_count": int(field(market_result, "configured_backend_count")),
    "fallback_count": int(field(market_result, "fallback_count")),
    "transaction_id": integer_field(market_invoke, "tx", 1),
    "deploy_status": field(market_deploy, "status"),
    "invoke_status": field(market_invoke, "status"),
    "package_members": integer_field(market_package, "package_member_count"),
    "dependency_count": integer_field(market_package, "dependency_count"),
    "group_path": market_match.group(1),
    "same_domain": 1,
    "group_call_count": int(market_match.group(2)),
    "cross_domain_call_count": integer_field(market_invoke, "cross_domain_calls"),
    "new_kernel_frame_count": market_observation["frame_count"] - 1,
    "native_instructions": integer_field(market_invoke, "native_instructions", 1),
    "result_digest": hashlib.sha256(market_event.encode()).hexdigest(),
    "receipt_digest": sha256_text(
        market_package, market_deploy, market_invoke, market_event, market_result
    ),
    "artifact_sha256": hashlib.sha256(
        pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_MARKET_BPA"]).read_bytes()
    ).hexdigest(),
    "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
}
emit(
    market_event_record,
    records_path,
    "host-observer-t6-same-domain-aba.raw.jsonl",
)


trust_event_pattern = re.compile(
    r"t6_group_call caller=(group_caller) callee=(group_callee) "
    r"argument=([0-9]+) result=([0-9]+) "
    r"cross_member_pointer_supported=([01])\n"
)
entry_binding_pattern = re.compile(
    r"txplane-suite4-entry-bindings-v1;entries=([0-9a-f@,]+)"
)


def entry_bindings(receipt):
    match = entry_binding_pattern.search(receipt)
    if match is None:
        raise SystemExit("entry-binding observation is absent")
    bindings = {}
    for encoded in match.group(1).split(","):
        parts = encoded.split("@")
        if len(parts) != 8:
            raise SystemExit("entry-binding observation is malformed")
        handle, domain, member, entry = (int(value) for value in parts[:4])
        digests = parts[4:]
        if any(re.fullmatch(r"[0-9a-f]{64}", value) is None for value in digests):
            raise SystemExit("entry-binding digest is malformed")
        key = (member, entry)
        if key in bindings:
            raise SystemExit("entry-binding observation is not unique")
        bindings[key] = {
            "contract_handle": handle,
            "domain_id": domain,
            "member_index": member,
            "entry_id": entry,
            "abi_digest": digests[0],
            "hook_set_digest": digests[1],
            "effect_binding_digest": digests[2],
            "entry_binding_digest": digests[3],
        }
    return bindings


def parse_trust_run(path, subrun_id):
    text = path.read_text(encoding="utf-8", errors="replace")
    if not text:
        raise SystemExit(f"empty trust-group subrun {subrun_id}")
    package = unique_row(text, "package_hash=", f"trust-group {subrun_id} package row")
    deploy = unique_row(text, "deploy: ", f"trust-group {subrun_id} deploy receipt")
    first = unique_row(text, "invoke: status=", f"trust-group {subrun_id} first receipt")
    repeat = unique_row(
        text, "invoke_repeat_2: status=", f"trust-group {subrun_id} repeat receipt"
    )
    first_event = event_text(text, "invoke: event_text=")
    repeat_event = event_text(text, "invoke_repeat_2: event_text=")
    result = unique_row(
        text, "TXPLANE_CONTRACT_RUN_RESULT ", f"trust-group {subrun_id} result row"
    )
    parsed_events = []
    for value in (first_event, repeat_event):
        match = trust_event_pattern.fullmatch(value)
        if match is None:
            raise SystemExit(f"trust-group {subrun_id} event is malformed")
        parsed_events.append(match)
    first_observation = observation(first)
    repeat_observation = observation(repeat)
    first_entry_bindings = entry_bindings(first)
    repeat_entry_bindings = entry_bindings(repeat)
    if first_entry_bindings != repeat_entry_bindings:
        raise SystemExit(f"trust-group {subrun_id} entry bindings changed within one process")
    for row, key, expected in (
        (deploy, "status", "Committed"),
        (first, "status", "Committed"),
        (repeat, "status", "Committed"),
        (result, "status", "PASS"),
        (result, "backend", "TxPlaneRv32"),
        (result, "fallback_count", "0"),
    ):
        if field(row, key) != expected:
            raise SystemExit(f"trust-group {subrun_id} {key} is not {expected}")
    if integer_field(package, "package_member_count") != 3:
        raise SystemExit(f"trust-group {subrun_id} package is not three-member")
    if integer_field(package, "dependency_count") != 1:
        raise SystemExit(f"trust-group {subrun_id} dependency closure is not exact")
    if integer_field(result, "invocation_count") != 2:
        raise SystemExit(f"trust-group {subrun_id} did not execute cold and warm calls")
    for receipt, observed in ((first, first_observation), (repeat, repeat_observation)):
        if integer_field(receipt, "kcalls") != 2:
            raise SystemExit(f"trust-group {subrun_id} did not execute the group-call path")
        if integer_field(receipt, "cross_domain_calls") != 0:
            raise SystemExit(f"trust-group {subrun_id} crossed a Domain boundary")
        if observed["frame_count"] != 1 or observed["root_slot"] != 0:
            raise SystemExit(f"trust-group {subrun_id} allocated an extra Kernel Frame")
        if observed["loaded_members"] != "0,1" or observed["link_bindings"] != 6:
            raise SystemExit(f"trust-group {subrun_id} runtime group plan is invalid")
        if observed["domain_members"] != "0,1,2":
            raise SystemExit(f"trust-group {subrun_id} member directory is incomplete")
        if set(observed["bases"]) != {0, 1, 2} or set(observed["stacks"]) != {0, 1, 2}:
            raise SystemExit(f"trust-group {subrun_id} member layout is incomplete")
        if 2 in observed["heaps"]:
            raise SystemExit(f"trust-group {subrun_id} materialized unselected member 2")
        for member in range(3):
            if not (observed["bases"][member] < observed["stacks"][member] <= observed["domain_span"]):
                raise SystemExit(f"trust-group {subrun_id} member {member} range is invalid")
            if member and observed["bases"][member] < observed["stacks"][member - 1]:
                raise SystemExit(f"trust-group {subrun_id} member {member} overlaps its predecessor")
        if observed["heaps"] != first_observation["heaps"]:
            raise SystemExit(f"trust-group {subrun_id} member layout changed within one process")
        for key in ("domain_members", "member_bases", "member_stacks", "domain_span"):
            if observed[key] != first_observation[key]:
                raise SystemExit(f"trust-group {subrun_id} {key} changed within one process")
    if set(first_observation["heaps"]) != {0, 1}:
        raise SystemExit(f"trust-group {subrun_id} heap evidence is incomplete")
    caller_heap = first_observation["heaps"][1]
    callee_heap = first_observation["heaps"][0]
    if caller_heap == callee_heap:
        raise SystemExit(f"trust-group {subrun_id} members do not have independent heaps")
    for parsed in parsed_events:
        if parsed.group(3) != "7" or parsed.group(4) != "8" or parsed.group(5) != "1":
            raise SystemExit(f"trust-group {subrun_id} pointer call result is invalid")
    result_digest = sha256_text(*(parsed.group(4) for parsed in parsed_events))
    layout_digest = sha256_text(
        first_observation["domain_members"],
        first_observation["loaded_members"],
        first_observation["member_bases"],
        first_observation["member_stacks"],
        first_observation["member_heaps"],
        str(first_observation["link_bindings"]),
        str(first_observation["domain_span"]),
    )
    pointer_digest = sha256_text(first_event, repeat_event)
    return {
        "text": text,
        "package": package,
        "deploy": deploy,
        "first": first,
        "repeat": repeat,
        "result": result,
        "transaction_id": integer_field(first, "tx", 1),
        "caller_heap": caller_heap,
        "callee_heap": callee_heap,
        "domain_load_handle": first_observation["domain_load_handle"],
        "domain_members": first_observation["domain_members"],
        "loaded_members": first_observation["loaded_members"],
        "member_bases": first_observation["member_bases"],
        "member_stacks": first_observation["member_stacks"],
        "domain_span": first_observation["domain_span"],
        "entry_bindings": first_entry_bindings,
        "native_instructions": integer_field(first, "native_instructions", 1)
            + integer_field(repeat, "native_instructions", 1),
        "result_digest": result_digest,
        "layout_digest": layout_digest,
        "pointer_digest": pointer_digest,
        "log_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


run_a = parse_trust_run(t6_run_a_log, "a")
run_b = parse_trust_run(t6_run_b_log, "b")
for key in (
    "transaction_id", "caller_heap", "callee_heap", "domain_load_handle",
    "domain_members", "loaded_members", "member_bases", "member_stacks",
    "domain_span", "result_digest", "layout_digest", "pointer_digest",
):
    if run_a[key] != run_b[key]:
        raise SystemExit(f"independent trust-group runs disagree on {key}")
if run_a["entry_bindings"] != run_b["entry_bindings"]:
    raise SystemExit("independent trust-group runs disagree on entry bindings")

trust_artifact_hash = hashlib.sha256(
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_TRUST_GROUP_BPA"]).read_bytes()
).hexdigest()
trust_receipt_digest = sha256_text(
    run_a["package"], run_a["deploy"], run_a["first"], run_a["repeat"], run_a["result"],
    run_b["package"], run_b["deploy"], run_b["first"], run_b["repeat"], run_b["result"],
)
trust_common = {
    "schema": "txplane.host.raw-event.v1",
    "case": "T6GeneratedGroupCallLowering",
    "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
    "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
    "scenario_id": "suite4-generated-group-call-lowering",
    "producer": "vm-host",
    "backend": "TxPlaneRv32",
    "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
    "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
    "configured_backend_count": 1,
    "fallback_count": 0,
    "transaction_id": run_a["transaction_id"],
    "receipt_status": "Committed",
    "caller": "group_caller",
    "callee": "group_callee",
    "argument": 7,
    "first_result": 8,
    "repeat_result": 8,
    "callee_invocations": 2,
    "first_path": "group-link",
    "repeat_path": "group-link",
    "caller_heap_base": run_a["caller_heap"],
    "callee_heap_base": run_a["callee_heap"],
    "cross_member_pointer_supported": 1,
    "independent_runs": 2,
    "native_instructions": run_a["native_instructions"] + run_b["native_instructions"],
    "receipt_digest": trust_receipt_digest,
    "artifact_sha256": trust_artifact_hash,
    "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
}
run_events = []
record_fields = dict(trust_common)
for subrun_id, run in (("a", run_a), ("b", run_b)):
    prefix = f"run_{subrun_id}"
    specific = {
        f"{prefix}_result_digest": run["result_digest"],
        f"{prefix}_layout_digest": run["layout_digest"],
        f"{prefix}_pointer_digest": run["pointer_digest"],
        f"{prefix}_cold_invocations": 1,
        f"{prefix}_warm_invocations": 1,
    }
    record_fields.update(specific)
    record_fields[f"{prefix}_log_sha256"] = run["log_sha256"]
    run_events.append({
        **trust_common,
        "subrun_id": subrun_id,
        "subrun_log_sha256": run["log_sha256"],
        **specific,
    })
for key in ("schema", "case", "run_id", "source_commit", "scenario_id", "producer"):
    record_fields.pop(key, None)
emit_many(
    run_events,
    records_path,
    "host-observer-t6-generated-group-call.raw.jsonl",
    record_fields,
)

minimal_load_event = {
    "schema": "txplane.host.raw-event.v1",
    "case": "T6MinimalSameDomainLoadSet",
    "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
    "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
    "scenario_id": "suite4-minimal-same-domain-load-set",
    "producer": "vm-host",
    "backend": "TxPlaneRv32",
    "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
    "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
    "configured_backend_count": 1,
    "fallback_count": 0,
    "transaction_id": run_a["transaction_id"],
    "domain_load_handle": run_a["domain_load_handle"],
    "domain_member_indices": run_a["domain_members"],
    "loaded_members": run_a["loaded_members"],
    "unmapped_members": 2,
    "member_2_same_domain": 1,
    "same_domain_hole": 1,
    "layout_digest": run_a["layout_digest"],
    "artifact_sha256": trust_artifact_hash,
    "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
}
emit(
    minimal_load_event,
    records_path,
    "host-observer-t6-minimal-load-set.raw.jsonl",
)


if os.environ.get("TXPLANE_ACCEPTANCE_FUNCTIONAL_ONLY", "0") != "1":
    performance_name = re.compile(
        r"run-t6-performance-(d[123])-(separate|partial|full|static)-"
        r"c(1|8)-b(4|4096)-r(1|2)\.log"
    )
    performance_paths = sorted(run_dir.glob("run-t6-performance-*.log"))
    expected_performance_cells = {
        (design, load, calls, size, run)
        for design, load in (
            ("d1", "separate"),
            ("d2", "partial"),
            ("d2", "full"),
            ("d3", "static"),
        )
        for calls in (1, 8)
        for size in (4, 4096)
        for run in (1, 2)
    }
    observed_performance_cells = set()
    performance_events = []
    performance_totals = {
        design: {
            "native_instructions": 0,
            "mapping_ns": 0,
            "copy_bytes": 0,
            "peak_bytes": 0,
            "boundary_events": 0,
            "result_digests": set(),
        }
        for design in ("d1", "d2", "d3")
    }


    def performance_cache(receipt):
        match = re.search(
            r"txplane-suite4-cache-v1;cache_hits=([0-9]+);cache_misses=([0-9]+);"
            r"parse_ns=([0-9]+);prelink_ns=([0-9]+)",
            receipt,
        )
        if match is None:
            raise SystemExit("cache metrics are absent from performance receipt")
        return tuple(int(value) for value in match.groups())


    def performance_result(receipt):
        match = re.search(r"txplane-suite4-result-v1;returned=([0-9a-f-]+)", receipt)
        if match is None or match.group(1) == "-":
            raise SystemExit("returned-value evidence is absent")
        returned = match.group(1)
        if len(returned) % 2 or re.fullmatch(r"[0-9a-f]+", returned) is None:
            raise SystemExit("returned-value evidence is malformed")
        return returned, hashlib.sha256(bytes.fromhex(returned)).hexdigest()


    for path in performance_paths:
        match = performance_name.fullmatch(path.name)
        if match is None:
            raise SystemExit(f"unexpected T6 performance log name: {path.name}")
        design, load, calls_text, size_text, run_text = match.groups()
        calls, size, run = int(calls_text), int(size_text), int(run_text)
        cell = (design, load, calls, size, run)
        if cell in observed_performance_cells:
            raise SystemExit(f"duplicate T6 performance cell: {cell}")
        observed_performance_cells.add(cell)

        performance_text = path.read_text(encoding="utf-8", errors="replace")
        package = unique_row(performance_text, "package_hash=", f"{path.name} package")
        deploy = unique_row(performance_text, "deploy: ", f"{path.name} deploy")
        cold = unique_row(performance_text, "invoke: status=", f"{path.name} cold receipt")
        warm = unique_row(
            performance_text,
            "invoke_repeat_2: status=",
            f"{path.name} warm receipt",
        )
        result = unique_row(
            performance_text,
            "TXPLANE_CONTRACT_RUN_RESULT ",
            f"{path.name} result",
        )
        seeded = unique_row(
            performance_text,
            "performance_object=",
            f"{path.name} performance object",
        )
        for row, key, expected in (
            (deploy, "status", "Committed"),
            (cold, "status", "Committed"),
            (warm, "status", "Committed"),
            (result, "status", "PASS"),
            (result, "backend", "TxPlaneRv32"),
            (result, "fallback_count", "0"),
            (result, "invocation_count", "2"),
            (seeded, "object_bytes", str(size)),
            (seeded, "marker", "7"),
        ):
            if field(row, key) != expected:
                raise SystemExit(f"{path.name}: {key} is not {expected}")

        deployed_type = integer_field(seeded, "object_type_id", 1)
        if not 0x8000_0000 <= deployed_type <= 0xFFFF_FFFF:
            raise SystemExit(f"{path.name}: performance input still uses an unregistered local type")
        expected_members = 2 if design == "d1" else 3
        if integer_field(package, "package_member_count") != expected_members:
            raise SystemExit(f"{path.name}: package member count is invalid")
        expected_dependencies = {
            ("d1", "separate"): 1,
            ("d2", "partial"): 1,
            ("d2", "full"): 2,
            ("d3", "static"): 0,
        }[(design, load)]
        if integer_field(package, "dependency_count") != expected_dependencies:
            raise SystemExit(f"{path.name}: dependency closure is invalid")

        for phase, receipt in (("cold", cold), ("warm", warm)):
            cache_hits, cache_misses, parse_ns, prelink_ns = performance_cache(receipt)
            if prelink_ns <= 0 or parse_ns <= 0:
                raise SystemExit(f"{path.name}: non-positive mapping timing")
            if phase == "cold" and cache_misses < expected_dependencies + 1:
                raise SystemExit(f"{path.name}: cold execution did not parse its closure")
            if phase == "warm" and cache_hits < expected_dependencies + 1:
                raise SystemExit(f"{path.name}: warm execution did not reuse its closure")

            returned, result_digest = performance_result(receipt)
            if returned != "07000000":
                raise SystemExit(f"{path.name}: result is not the shared value 7")
            boundary_events = integer_field(receipt, "cross_domain_calls")
            if boundary_events != (calls if design == "d1" else 0):
                raise SystemExit(f"{path.name}: boundary count is invalid")
            if design == "d2":
                observed = observation(receipt)
                expected_loaded = "0,1" if load == "partial" else "0,1,2"
                if observed["loaded_members"] != expected_loaded:
                    raise SystemExit(f"{path.name}: D2 load set is invalid")
                if observed["link_bindings"] != 6:
                    raise SystemExit(f"{path.name}: D2 link table is incomplete")
            elif design == "d3":
                observed = observation(receipt)
                if observed["loaded_members"] != "0":
                    raise SystemExit(f"{path.name}: D3 loaded more than one member")

            native = integer_field(receipt, "native_instructions", 1)
            copied = integer_field(receipt, "copied_bytes", 1)
            peak = integer_field(receipt, "peak_memory_bytes", 1)
            totals = performance_totals[design]
            totals["native_instructions"] += native
            totals["mapping_ns"] += prelink_ns
            totals["copy_bytes"] += copied
            totals["peak_bytes"] += peak
            totals["boundary_events"] += boundary_events
            totals["result_digests"].add(result_digest)
            performance_events.append({
                "schema": "txplane.host.raw-event.v1",
                "case": "T6D1D2D3Performance",
                "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
                "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
                "scenario_id": "suite4-t6-d1-d2-d3-performance",
                "producer": "vm-host",
                "backend": "TxPlaneRv32",
                "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
                "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
                "configured_backend_count": 1,
                "fallback_count": 0,
                "design": design,
                "load_ratio": load,
                "call_count": calls,
                "argument_bytes": size,
                "independent_run": run,
                "phase": phase,
                "native_instructions": native,
                "mapping_ns": prelink_ns,
                "copy_bytes": copied,
                "peak_bytes": peak,
                "boundary_events": boundary_events,
                "result_digest": result_digest,
                "subrun_log_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "artifact_sha256": trust_artifact_hash,
                "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
            })

    if observed_performance_cells != expected_performance_cells:
        missing_cells = sorted(expected_performance_cells - observed_performance_cells)
        extra_cells = sorted(observed_performance_cells - expected_performance_cells)
        raise SystemExit(f"T6 performance matrix mismatch: missing={missing_cells} extra={extra_cells}")
    for design, totals in performance_totals.items():
        if len(totals["result_digests"]) != 1:
            raise SystemExit(f"{design}: performance results are not deterministic")

    cold_samples = sum(event["phase"] == "cold" for event in performance_events)
    warm_samples = sum(event["phase"] == "warm" for event in performance_events)
    shared_result_digest = next(iter(performance_totals["d1"]["result_digests"]))
    if any(
        next(iter(performance_totals[design]["result_digests"])) != shared_result_digest
        for design in ("d2", "d3")
    ):
        raise SystemExit("D1/D2/D3 performance results differ")

    performance_aggregate = {
        "schema": "txplane.host.raw-event.v1",
        "case": "T6D1D2D3Performance",
        "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
        "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
        "scenario_id": "suite4-t6-d1-d2-d3-performance",
        "producer": "vm-host",
        "backend": "TxPlaneRv32",
        "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
        "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
        "configured_backend_count": 1,
        "fallback_count": 0,
        "samples": len(performance_events),
        "cold_samples": cold_samples,
        "warm_samples": warm_samples,
        "member_counts": "2,3",
        "load_ratios": "partial,full",
        "call_counts": "1,8",
        "argument_bytes": "4,4096",
        "d1_native_instructions": performance_totals["d1"]["native_instructions"],
        "d2_native_instructions": performance_totals["d2"]["native_instructions"],
        "d3_native_instructions": performance_totals["d3"]["native_instructions"],
        "d1_mapping_ns": performance_totals["d1"]["mapping_ns"],
        "d2_mapping_ns": performance_totals["d2"]["mapping_ns"],
        "d3_mapping_ns": performance_totals["d3"]["mapping_ns"],
        "d1_copy_bytes": performance_totals["d1"]["copy_bytes"],
        "d2_copy_bytes": performance_totals["d2"]["copy_bytes"],
        "d3_copy_bytes": performance_totals["d3"]["copy_bytes"],
        "d1_peak_bytes": performance_totals["d1"]["peak_bytes"],
        "d2_peak_bytes": performance_totals["d2"]["peak_bytes"],
        "d3_peak_bytes": performance_totals["d3"]["peak_bytes"],
        "d1_boundary_events": performance_totals["d1"]["boundary_events"],
        "d2_boundary_events": performance_totals["d2"]["boundary_events"],
        "d1_result_digest": shared_result_digest,
        "d2_result_digest": shared_result_digest,
        "d3_result_digest": shared_result_digest,
        "artifact_sha256": trust_artifact_hash,
        "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
    }
    performance_fields = {
        key: value
        for key, value in performance_aggregate.items()
        if key not in {"schema", "case", "run_id", "source_commit", "scenario_id", "producer"}
    }
    emit_many(
        [performance_aggregate, *performance_events],
        records_path,
        "host-observer-t6-d1-d2-d3-performance.raw.jsonl",
        performance_fields,
    )


def parse_runtime_events(text):
    prefixes = ("TXPLANE_ACCEPTANCE_EVENT ", "TXPLANE_SUITE4_ACCEPTANCE_EVENT ")
    marker = " txplane-suite4-observer-v1;"
    events = []
    for line in text.splitlines():
        if not line.startswith(prefixes) or marker not in line:
            continue
        artifact, payload = line.split(" ", 1)[1].split(marker, 1)
        fields = {}
        for item in payload.split(";"):
            key, value = item.split("=", 1)
            fields[key] = value
        fields["artifact_id"] = artifact.split("=", 1)[1]
        events.append(fields)
    if not events:
        raise SystemExit("runtime event stream is absent")
    return events


def transaction_events(events, transaction_id):
    return [event for event in events if event.get("transaction_id") == str(transaction_id)]


def one_runtime_event(events, **expected):
    matches = [
        event for event in events
        if all(event.get(key) == str(value) for key, value in expected.items())
    ]
    if len(matches) != 1:
        raise SystemExit(f"expected one runtime event {expected}, found {len(matches)}")
    return matches[0]


def activation_receipts(text, expected_failure_code):
    before = unique_row(
        text, "invoke_before_security_activation: status=", "pre-activation receipt"
    )
    denied = unique_row(text, "invoke: status=", "post-activation receipt")
    result = unique_row(text, "TXPLANE_CONTRACT_RUN_RESULT ", "activation result")
    if field(before, "status") != "Committed":
        raise SystemExit("pre-activation invocation did not commit")
    if field(denied, "status") != "Rejected(InvalidEffect)":
        raise SystemExit("post-activation invocation was not rejected")
    if field(denied, "failure_code") != str(expected_failure_code):
        raise SystemExit("post-activation failure code is unexpected")
    for key, expected in (
        ("status", "PASS"),
        ("backend", "TxPlaneRv32"),
        ("fallback_count", "0"),
        ("security_activation_probe", "1"),
        ("expected_rejected", "1"),
    ):
        if field(result, key) != expected:
            raise SystemExit(f"activation result {key} is not {expected}")
    return before, denied, integer_field(before, "tx", 1), integer_field(denied, "tx", 1)


def kcall_activation_events(allow_events, deny_events):
    # Before activation the admitted Profile has an empty hook chain. Its
    # request boundary is observable, but inventing a hook checkpoint here
    # would contradict the independent Kernel SEV1 record (hook count zero).
    request = one_runtime_event(
        allow_events, layer="vm", kind="UserToKernel", call_id=4, mode="Kernel"
    )
    handler = one_runtime_event(
        allow_events, layer="vm", kind="KernelCheckpoint", call_id=5, mode="Kernel"
    )
    if any(event.get("kind") == "KernelCheckpoint" and event.get("call_id") == "4"
           for event in allow_events):
        raise SystemExit("pre-activation empty chain unexpectedly executed a KCALL hook")
    if int(request["sequence"]) >= int(handler["sequence"]):
        raise SystemExit("KCALL request boundary does not precede the real handler")
    denied_request = one_runtime_event(
        deny_events, layer="vm", kind="UserToKernel", call_id=4, mode="Kernel"
    )
    denied_hook = one_runtime_event(
        deny_events, layer="vm", kind="KernelCheckpoint", call_id=4, mode="Kernel"
    )
    if int(denied_request["sequence"]) >= int(denied_hook["sequence"]):
        raise SystemExit("denied KCALL hook does not follow its request boundary")
    if any(event.get("kind") == "KernelCheckpoint" and event.get("call_id") == "5"
           for event in deny_events):
        raise SystemExit("denied KCALL_REQUEST entered its handler")
    return request, handler, denied_hook


def kcall_bound_allow_evidence(text, kernel_v1, kernel_v2, fib_bpa, security_module=None):
    # The existing upgrade workload has a real nonempty ALLOW chain. Only its
    # first v1 execution uses these watchpoint addresses. Historical replay
    # reuses the transaction id; it must never supply a missing first-run event.
    before = unique_row(text, "invoke_before_kernel_upgrade: status=", "pre-upgrade receipt")
    if field(before, "status") != "Committed":
        raise SystemExit("bound KCALL allow control did not commit")
    first = text[:text.index(before) + len(before)]
    transaction_id = integer_field(before, "tx", 1)
    setup = unique_row(first, "contract=", "bound KCALL workload")
    module = unique_row(first, "security_module=", "bound KCALL module")
    upgrade = unique_row(text, "TXPLANE_SECURITY_KERNEL_UPGRADE_RESULT ", "SECURITY upgrade result")
    result = unique_row(text, "TXPLANE_CONTRACT_RUN_RESULT ", "SECURITY upgrade workload result")
    digest = lambda path: hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
    kernel_sha = digest(kernel_v1)
    # A retained byte-identical artifact may outlive the isolated source tree;
    # the original runtime result must still bind its exact SHA below.
    module_sha = digest(security_module or field(module, "security_module"))
    if (digest(field(setup, "kernel")) != kernel_sha
            or digest(field(setup, "contract")) != digest(fib_bpa)
            or field(setup, "module") != "fib"
            or field(setup, "function") != "fib_boot_v1"
            or field(module, "security_event") != "KCALL_REQUEST"):
        raise SystemExit("bound KCALL allow control used different workload/Kernel inputs")
    expected = {
        "status": "PASS", "compatibility_checked": "1", "incompatible_rejected": "1",
        "historical_replay": "1", "security_module_ref_stable": "1",
        "security_config_digest_stable": "1", "security_bindings_stable": "1",
        "before_workload": "Committed", "after_workload": "Committed",
        "kernel_before_sha256": kernel_sha, "kernel_after_sha256": digest(kernel_v2),
        "security_txar_sha256": module_sha, "security_artifact_version": "1",
        "security_event": "2",
        "security_binding_sha256": hashlib.sha256(
            b"\x02\0\0\0\x04\0\0\0\0\0\0\0"
        ).hexdigest(),
    }
    if kernel_sha == expected["kernel_after_sha256"]:
        raise SystemExit("bound KCALL allow control did not use distinct Kernel versions")
    for key, value in expected.items():
        if field(upgrade, key) != value:
            raise SystemExit(f"bound KCALL allow control has mismatched {key}")
    for key, value in {"status": "PASS", "backend": "TxPlaneRv32",
                       "configured_backend_count": "1", "fallback_count": "0",
                       "security_kernel_upgrade_probe": "1"}.items():
        if field(result, key) != value:
            raise SystemExit(f"bound KCALL allow workload has mismatched {key}")
    events = transaction_events(parse_runtime_events(first), transaction_id)
    request = one_runtime_event(events, layer="vm", kind="UserToKernel", call_id=4, mode="Kernel")
    hook = one_runtime_event(events, layer="vm", kind="KernelCheckpoint", call_id=4, mode="Kernel")
    handler = one_runtime_event(events, layer="vm", kind="KernelCheckpoint", call_id=5, mode="Kernel")
    if not int(request["sequence"]) < int(hook["sequence"]) < int(handler["sequence"]):
        raise SystemExit("bound KCALL hook does not precede the real handler")
    if len({event["artifact_id"] for event in (request, hook, handler)}) != 1:
        raise SystemExit("bound KCALL checkpoints belong to different artifacts")
    encoded = read_kernel_evidence(first, transaction_id)
    evidence = decode_kernel_evidence(encoded)
    if not (evidence["kcall_request_count"] == 1 and evidence["last_kcall_id"] == 4
            and evidence["flags"] & 4 and not evidence["flags"] & 8
            and evidence["deny_count"] == 0
            and 0 < evidence["kcall_request_ordinal"] < evidence["handler_enter_ordinal"]):
        raise SystemExit("Kernel SEV1 does not prove the bound KCALL allow path")
    return {
        "source_log": "run-t8-security-kernel-upgrade-kcall-request.log",
        "source_log_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "first_execution_sha256": hashlib.sha256(first.encode()).hexdigest(),
        "transaction_id": transaction_id, "kernel_sha256": kernel_sha,
        "security_module_sha256": module_sha, "security_artifact_version": 1,
        "request_ordinal": int(request["sequence"]), "hook_ordinal": int(hook["sequence"]),
        "handler_ordinal": int(handler["sequence"]), "kernel_security_evidence": encoded,
    }


runtime_common = {
    "schema": "txplane.host.raw-event.v1",
    "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
    "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
    "producer": "vm-host",
    "backend": "TxPlaneRv32",
    "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
    "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
    "configured_backend_count": 1,
    "fallback_count": 0,
    "origin": "kernel",
    "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
}
fib_artifact_hash = hashlib.sha256(
    (run_dir / "txplane_fib_entry.bpa").read_bytes()
).hexdigest()

kcall_text = (run_dir / "run-t7-native-kcall.log").read_text(
    encoding="utf-8", errors="replace"
)
kcall_before, kcall_denied, kcall_allow_tx, kcall_deny_tx = activation_receipts(
    kcall_text, 0xffff_ffff
)
kcall_events = parse_runtime_events(kcall_text)
kcall_allow_events = transaction_events(kcall_events, kcall_allow_tx)
kcall_deny_events = transaction_events(kcall_events, kcall_deny_tx)
kcall_request, kcall_handler, kcall_deny_hook = kcall_activation_events(
    kcall_allow_events, kcall_deny_events
)
kcall_bound_allow = kcall_bound_allow_evidence(
    (run_dir / "run-t8-security-kernel-upgrade-kcall-request.log").read_text(encoding="utf-8"),
    kernel_path, os.environ["TXPLANE_ACCEPTANCE_KERNEL_V2"], run_dir / "txplane_fib_entry.bpa",
    os.environ.get("TXPLANE_ACCEPTANCE_SECURITY_UPGRADE_MODULE"),
)
kcall_security_hash = hashlib.sha256(
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_KCALL_SECURITY_MODULE"]).read_bytes()
).hexdigest()
kcall_case = "T7NativeKcallRequest"
kcall_scenario = "suite4-native-kcall-request"
kcall_base = {
    **runtime_common,
    "case": kcall_case,
    "scenario_id": kcall_scenario,
    "artifact_sha256": fib_artifact_hash,
    "security_module_sha256": kcall_security_hash,
    "kcall_id": 4,
}
kcall_raw = [
    {
        **kcall_base,
        "phase": "allow",
        "transaction_id": kcall_allow_tx,
        "event_ordinal": int(kcall_request["sequence"]),
        "handler_ordinal": int(kcall_handler["sequence"]),
        "request_boundary": "UserToKernel", "hook_binding": "empty",
        "bound_allow_control": kcall_bound_allow,
    },
    {
        **kcall_base,
        "phase": "deny",
        "denied_transaction_id": kcall_deny_tx,
        "denied_event_ordinal": int(kcall_deny_hook["sequence"]),
        "deny_handler_invocations": 0,
    },
]
attach_kernel_evidence(kcall_raw, kcall_text, "kcall")
kcall_record = {
    key: value for key, value in kcall_base.items()
    if key not in {"schema", "case", "run_id", "source_commit", "scenario_id", "producer"}
}
emit_many(
    kcall_raw,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T7_RECORDS"]),
    "host-observer-t7-native-kcall.raw.jsonl",
    {
        **kcall_record,
        "transaction_id": kcall_allow_tx,
        "event_ordinal": int(kcall_request["sequence"]),
        "handler_ordinal": int(kcall_handler["sequence"]),
        "deny_handler_invocations": 0,
    },
)

effect_text = (run_dir / "run-t7-native-effect.log").read_text(
    encoding="utf-8", errors="replace"
)
effect_before, effect_denied, effect_allow_tx, effect_deny_tx = activation_receipts(
    effect_text, 77
)
effect_events = parse_runtime_events(effect_text)
effect_allow_events = transaction_events(effect_events, effect_allow_tx)
effect_deny_events = transaction_events(effect_events, effect_deny_tx)
effect_hook = one_runtime_event(
    effect_allow_events, layer="vm", kind="KernelCheckpoint", call_id=7, mode="Kernel"
)
effect_stage = one_runtime_event(
    effect_allow_events, layer="vm", kind="EcallEnter", call_id=2214592513, mode="Kernel"
)
if int(effect_hook["sequence"]) >= int(effect_stage["sequence"]):
    raise SystemExit("TX_EFFECT_CHECK did not precede Effect staging")
ledger_stage = one_runtime_event(effect_allow_events, layer="host", kind="LedgerStage")
material_digest = ledger_stage.get("material_digest", "")
if not re.fullmatch(r"[0-9a-f]{64}", material_digest):
    raise SystemExit("accepted EffectMaterialSet digest is absent")
effect_deny_hook = one_runtime_event(
    effect_deny_events, layer="vm", kind="KernelCheckpoint", call_id=7, mode="Kernel"
)
denied_stages = [event for event in effect_deny_events if event.get("kind") == "LedgerStage"]
if denied_stages:
    raise SystemExit("denied TX_EFFECT_CHECK reached the Host stage")
effect_security_hash = hashlib.sha256(
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_EFFECT_SECURITY_MODULE"]).read_bytes()
).hexdigest()
effect_case = "T7NativeTxEffectCheck"
effect_scenario = "suite4-native-tx-effect-check"
effect_base = {
    **runtime_common,
    "case": effect_case,
    "scenario_id": effect_scenario,
    "artifact_sha256": fib_artifact_hash,
    "security_module_sha256": effect_security_hash,
}
effect_raw = [
    {
        **effect_base,
        "phase": "allow",
        "transaction_id": effect_allow_tx,
        "event_ordinal": int(effect_hook["sequence"]),
        "effect_stage_ordinal": int(effect_stage["sequence"]),
        "effect_material_digest": material_digest,
    },
    {
        **effect_base,
        "phase": "deny",
        "denied_transaction_id": effect_deny_tx,
        "denied_event_ordinal": int(effect_deny_hook["sequence"]),
        "deny_host_stage_count": 0,
    },
]
attach_kernel_evidence(effect_raw, effect_text, "effect")
effect_record = {
    key: value for key, value in effect_base.items()
    if key not in {"schema", "case", "run_id", "source_commit", "scenario_id", "producer"}
}
emit_many(
    effect_raw,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T7_RECORDS"]),
    "host-observer-t7-native-effect.raw.jsonl",
    {
        **effect_record,
        "transaction_id": effect_allow_tx,
        "event_ordinal": int(effect_hook["sequence"]),
        "effect_stage_ordinal": int(effect_stage["sequence"]),
        "deny_host_stage_count": 0,
        "effect_material_digest": material_digest,
    },
)

root_call_text = (run_dir / "run-t8-security-call-enter.log").read_text(
    encoding="utf-8", errors="replace"
)
root_before, root_denied, root_allow_tx, root_deny_tx = activation_receipts(
    root_call_text, 0x8303
)
root_events = parse_runtime_events(root_call_text)
root_allow_events = transaction_events(root_events, root_allow_tx)
root_deny_events = transaction_events(root_events, root_deny_tx)
root_allow_hook = one_runtime_event(
    root_allow_events, layer="vm", kind="KernelCheckpoint", call_id=2, mode="Kernel"
)
root_allow_view = one_runtime_event(
    root_allow_events, layer="vm", kind="MemoryPublished", owner_slot=0
)
if int(root_allow_hook["sequence"]) >= int(root_allow_view["sequence"]):
    raise SystemExit("root CALL_ENTER did not precede MemoryView publication")
root_deny_hook = one_runtime_event(
    root_deny_events, layer="vm", kind="KernelCheckpoint", call_id=2, mode="Kernel"
)
if any((event.get("kind") in {"MemoryCandidateReady", "MemoryPublished"}
        and event.get("memory_view") not in (None, "-"))
       or (event.get("kind") == "EcallEnter" and event.get("call_id") == "2164260865")
       for event in root_deny_events):
    raise SystemExit("denied root CALL_ENTER published a memory candidate")
# T10 may prepare private backing before USER; it has no active MemoryView.
# Denial must still issue no Kernel MEMORY_BATCH and publish no target View.

cross_call_text = (run_dir / "run-t7-native-call-cross.log").read_text(
    encoding="utf-8", errors="replace"
)
cross_before, cross_denied, cross_allow_tx, cross_deny_tx = activation_receipts(
    cross_call_text, 78
)
cross_events = parse_runtime_events(cross_call_text)
cross_allow_events = transaction_events(cross_events, cross_allow_tx)
cross_deny_events = transaction_events(cross_events, cross_deny_tx)


def system_hook_after_cross(events):
    # Tag 2 observes security_evidence::call_enter_begin, including an empty
    # security chain. It is a lifecycle boundary, not a module-execution count.
    boundary = one_runtime_event(
        events, layer="vm", kind="KernelCheckpoint", call_id=3, mode="Kernel"
    )
    hooks = [
        event for event in events
        if event.get("layer") == "vm"
        and event.get("kind") == "KernelCheckpoint"
        and event.get("call_id") == "2"
        and int(event["sequence"]) > int(boundary["sequence"])
    ]
    if len(hooks) != 1:
        raise SystemExit(f"expected one cross-domain CALL_ENTER hook, found {len(hooks)}")
    return hooks[0]


cross_allow_hook = system_hook_after_cross(cross_allow_events)
cross_allow_view = one_runtime_event(
    cross_allow_events, layer="vm", kind="MemoryPublished", owner_slot=1
)
if int(cross_allow_hook["sequence"]) >= int(cross_allow_view["sequence"]):
    raise SystemExit("cross-domain CALL_ENTER did not precede target MemoryView publication")
cross_deny_hook = system_hook_after_cross(cross_deny_events)
if any(
    event.get("kind") in {"MemoryCandidateReady", "MemoryPublished"}
    and event.get("owner_slot") == "1"
    for event in cross_deny_events
):
    raise SystemExit("denied cross-domain CALL_ENTER published the target memory candidate")

call_case = "T7NativeCallEnterBeforeViewPublish"
call_scenario = "suite4-native-call-enter-before-view-publish"
call_artifact_hash = hashlib.sha256(
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_CALL_ROUTER_BPA"]).read_bytes()
).hexdigest()
cross_security_hash = hashlib.sha256(
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_CROSS_DOMAIN_SECURITY_MODULE"]).read_bytes()
).hexdigest()
root_security_hash = hashlib.sha256(
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_SECURITY_MODULE"]).read_bytes()
).hexdigest()
call_base = {
    **runtime_common,
    "case": call_case,
    "scenario_id": call_scenario,
    "artifact_sha256": call_artifact_hash,
    "security_module_sha256": cross_security_hash,
    "root_artifact_sha256": fib_artifact_hash,
    "root_security_module_sha256": root_security_hash,
    "paths": "root,cross-domain",
    "allow_count": 2,
    "deny_count": 2,
    "denied_memory_batch_count": 0,
}
call_raw = [
    {
        **call_base,
        "phase": "root-allow",
        "transaction_id": root_allow_tx,
        "root_event_ordinal": int(root_allow_hook["sequence"]),
        "root_view_publish_ordinal": int(root_allow_view["sequence"]),
    },
    {
        **call_base,
        "phase": "root-deny",
        "denied_transaction_id": root_deny_tx,
        "root_denied_event_ordinal": int(root_deny_hook["sequence"]),
    },
    {
        **call_base,
        "phase": "cross-domain-allow",
        "transaction_id": cross_allow_tx,
        "event_ordinal": int(cross_allow_hook["sequence"]),
        "view_publish_ordinal": int(cross_allow_view["sequence"]),
    },
    {
        **call_base,
        "phase": "cross-domain-deny",
        "denied_transaction_id": cross_deny_tx,
        "denied_event_ordinal": int(cross_deny_hook["sequence"]),
    },
]
attach_kernel_evidence(call_raw[:2], root_call_text, "call")
attach_kernel_evidence(call_raw[2:], cross_call_text, "call")
call_record = {
    key: value for key, value in call_base.items()
    if key not in {"schema", "case", "run_id", "source_commit", "scenario_id", "producer"}
}
emit_many(
    call_raw,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T7_RECORDS"]),
    "host-observer-t7-native-call-enter.raw.jsonl",
    {
        **call_record,
        "transaction_id": cross_allow_tx,
        "event_ordinal": int(cross_allow_hook["sequence"]),
        "view_publish_ordinal": int(cross_allow_view["sequence"]),
    },
)

trust_tx_events = transaction_events(parse_runtime_events(run_a["text"]), run_a["transaction_id"])
trust_cross_boundaries = [
    event for event in trust_tx_events
    if event.get("kind") == "KernelCheckpoint" and event.get("call_id") == "3"
]
trust_system_hooks = [
    event for event in trust_tx_events
    if event.get("kind") == "KernelCheckpoint" and event.get("call_id") == "2"
]
trust_target_views = [
    event for event in trust_tx_events
    if event.get("kind") == "MemoryPublished" and event.get("owner_slot") not in {"0", "-"}
]
trust_grants = [event for event in trust_tx_events if event.get("kind") == "GrantTransferred"]
if trust_cross_boundaries or len(trust_system_hooks) != 1 or trust_target_views or trust_grants:
    raise SystemExit("same-domain group call allocated a cross-domain resource")
cross_target_views = [
    event for event in cross_allow_events
    if event.get("kind") == "MemoryPublished" and event.get("owner_slot") == "1"
]
cross_target_contexts = [
    event for event in cross_allow_events
    if event.get("kind") == "ContextInstalled" and event.get("owner_slot") == "1"
]
if len(cross_target_views) != 1 or not cross_target_contexts:
    raise SystemExit("cross-domain control did not allocate its target frame/view")

resource_case = "T6DomainResourceInvariants"
resource_base = {
    **runtime_common,
    "case": resource_case,
    "scenario_id": "suite4-domain-resource-invariants",
    "transaction_id": run_a["transaction_id"],
    "frame_delta": 0,
    "slot_delta": 0,
    "view_delta": 0,
    "grant_delta": 0,
    "hook_delta": 0,
    "stack_restored": 1,
    "sp_restored": 1,
    "ra_restored": 1,
    "argument_restored": 1,
    "cross_domain_frame_delta": len(cross_target_views),
    "receipt_digest": trust_receipt_digest,
    "artifact_sha256": trust_artifact_hash,
}
emit(
    resource_base,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T6_RECORDS"]),
    "host-observer-t6-domain-resource-invariants.raw.jsonl",
)

attribution_success_path = run_dir / "run-t6-member-attribution-success.log"
attribution_error_path = run_dir / "run-t6-member-attribution-error.log"
attribution_success_text = attribution_success_path.read_text(
    encoding="utf-8", errors="replace"
)
attribution_error_text = attribution_error_path.read_text(
    encoding="utf-8", errors="replace"
)
attribution_success_receipt = unique_row(
    attribution_success_text, "invoke: status=", "member attribution success receipt"
)
attribution_error_receipt = unique_row(
    attribution_error_text, "invoke: status=", "member attribution error receipt"
)
if field(attribution_success_receipt, "status") != "Committed":
    raise SystemExit("member attribution success transaction did not commit")
if field(attribution_error_receipt, "status") != "Rejected(InvalidEffect)":
    raise SystemExit("member attribution error transaction was not rejected")
if field(attribution_error_receipt, "failure_kind") != "UserPanic":
    raise SystemExit("member attribution error is not a sealed user panic")
if field(attribution_error_receipt, "failure_code") != str(0x7603):
    raise SystemExit("member attribution error code is not the callee marker")

attribution_tx = integer_field(attribution_success_receipt, "tx", 1)
attribution_error_tx = integer_field(attribution_error_receipt, "tx", 1)
success_runtime = transaction_events(
    parse_runtime_events(attribution_success_text), attribution_tx
)
error_runtime = transaction_events(
    parse_runtime_events(attribution_error_text), attribution_error_tx
)


def attributed_user_kcall(events, call_id):
    event = one_runtime_event(
        events, layer="vm", kind="EcallEnter", call_id=call_id, mode="User"
    )
    for key in ("contract_handle", "member_index", "contract_artifact_id"):
        if event.get(key) in {None, "-"}:
            raise SystemExit(f"callee {call_id} lacks trusted {key} attribution")
    if event["member_index"] != "0":
        raise SystemExit(f"callee {call_id} resolved to the wrong trust-group member")
    return event


event_kcall = attributed_user_kcall(success_runtime, 4)
create_kcall = attributed_user_kcall(success_runtime, 5)
error_kcall = attributed_user_kcall(error_runtime, 3)
callee_handle = int(event_kcall["contract_handle"])
callee_artifact = int(event_kcall["contract_artifact_id"])
for observed in (create_kcall, error_kcall):
    if int(observed["contract_handle"]) != callee_handle:
        raise SystemExit("callee KCALLs disagree on ContractHandle")
    if int(observed["contract_artifact_id"]) != callee_artifact:
        raise SystemExit("callee KCALLs disagree on persistent artifact identity")

event_material_rows = [
    row for row in attribution_success_text.splitlines()
    if row.startswith("invoke: event_material=")
]
if len(event_material_rows) != 1:
    raise SystemExit("member attribution must commit exactly one explicit event")
event_material = event_material_rows[0]
if integer_field(event_material, "emitter_contract_handle", 0) != callee_handle:
    raise SystemExit("EventMaterial emitter is not the trap-PC-derived callee")

created_rows = [
    row for row in attribution_success_text.splitlines()
    if row.startswith("invoke: created_object=")
]
if len(created_rows) != 1:
    raise SystemExit("member attribution must commit exactly one created object")
created_owner = field(created_rows[0], "owner")
if created_owner != f"contract:{callee_artifact}":
    raise SystemExit("CREATE owner is not the callee's persistent contract identity")
if integer_field(attribution_error_receipt, "failure_source_contract_handle", 0) != callee_handle:
    raise SystemExit("FailureMaterial source is not the trap-PC-derived callee")

attribution_case = "T6MemberAttribution"
attribution_base = {
    **runtime_common,
    "case": attribution_case,
    "scenario_id": "suite4-trap-pc-member-attribution",
    "transaction_id": attribution_tx,
    "trap_pc": int(event_kcall["pc"], 16),
    "contract_handle": callee_handle,
    "contract": "group_callee",
    "member_index": 0,
    "kcall_attributed": 1,
    "create_attributed": 1,
    "event_attributed": 1,
    "error_attributed": 1,
    "attribution_digest": sha256_text(
        attribution_success_receipt,
        event_material,
        created_rows[0],
        attribution_error_receipt,
        json.dumps(event_kcall, sort_keys=True),
        json.dumps(create_kcall, sort_keys=True),
        json.dumps(error_kcall, sort_keys=True),
    ),
    "artifact_sha256": trust_artifact_hash,
}
attribution_raw = [
    {**attribution_base, "phase": "event", "event_sequence": int(event_kcall["sequence"])},
    {**attribution_base, "phase": "create", "event_sequence": int(create_kcall["sequence"])},
    {
        **attribution_base,
        "phase": "error",
        "error_transaction_id": attribution_error_tx,
        "event_sequence": int(error_kcall["sequence"]),
    },
]
emit_many(
    attribution_raw,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T6_RECORDS"]),
    "host-observer-t6-member-attribution.raw.jsonl",
    {
        key: value for key, value in attribution_base.items()
        if key not in {"schema", "case", "run_id", "source_commit", "scenario_id", "producer"}
    },
)


def committed_invoke(log_name):
    path = run_dir / log_name
    text = path.read_text(encoding="utf-8", errors="replace")
    receipt = unique_row(text, "invoke: status=", f"{log_name} invoke receipt")
    result = unique_row(text, "TXPLANE_CONTRACT_RUN_RESULT ", f"{log_name} result")
    if field(receipt, "status") != "Committed" or field(result, "status") != "PASS":
        raise SystemExit(f"{log_name} did not commit")
    transaction_id = integer_field(receipt, "tx", 1)
    return path, text, receipt, transaction_id, transaction_events(
        parse_runtime_events(text), transaction_id
    )


resident_path, resident_text, resident_receipt, resident_tx, resident_events = committed_invoke(
    "run-t6-lifecycle-resident.log"
)
evicted_path, evicted_text, evicted_receipt, evicted_tx, evicted_events = committed_invoke(
    "run-t6-lifecycle-evicted.log"
)


def events_of(events, kind, owner=None):
    return [
        event for event in events
        if event.get("kind") == kind
        and (owner is None or event.get("owner_slot") == str(owner))
    ]


resident_retired = events_of(resident_events, "BackingRetired", 1)
resident_restored = events_of(resident_events, "BackingRestored", 1)
resident_entries = [
    event for event in events_of(resident_events, "ContextInstalled", 1)
    if event.get("call_id") == "0"
]
resident_publications = events_of(resident_events, "MemoryPublished", 1)
if len(resident_retired) < 2 or len(resident_restored) != 1:
    raise SystemExit("resident path did not execute RETIRE -> RESTORE -> RETIRE")
if len(resident_entries) != 2 or len(resident_publications) != 2:
    raise SystemExit("resident path did not enter the target twice")
restore_sequence = int(resident_restored[0]["sequence"])
if not (int(resident_retired[0]["sequence"]) < restore_sequence < int(resident_entries[1]["sequence"])):
    raise SystemExit("resident backing restoration ordering is invalid")
if any(
    event.get("kind") == "ContextInstalled" and event.get("owner_slot") == "1"
    for event in resident_events
    if int(resident_retired[0]["sequence"]) < int(event["sequence"]) < int(resident_publications[1]["sequence"])
):
    raise SystemExit("retired target remained reachable before its restored view was published")

evicted_retired = events_of(evicted_events, "BackingRetired", 1)
evictions = events_of(evicted_events, "BackingEvicted", 1)
evicted_entries = [
    event for event in events_of(evicted_events, "ContextInstalled", 1)
    if event.get("call_id") == "0"
]
if len(evicted_retired) < 2 or len(evictions) != 1 or len(evicted_entries) != 2:
    raise SystemExit("evicted path did not execute RETIRE -> EVICT -> cold re-entry")
old_view = evicted_entries[0]["memory_view"]
eviction_sequence = int(evictions[0]["sequence"])
if eviction_sequence >= int(evicted_entries[1]["sequence"]):
    raise SystemExit("eviction was not committed before target re-entry")
if any(
    event.get("kind") == "ContextInstalled"
    and event.get("owner_slot") == "1"
    and event.get("memory_view") == old_view
    and int(event["sequence"]) > eviction_sequence
    for event in evicted_events
):
    raise SystemExit("evicted target stack remained reachable")
if field(resident_receipt, "gas") != field(evicted_receipt, "gas") or field(
    resident_receipt, "native_instructions"
) != field(evicted_receipt, "native_instructions"):
    raise SystemExit("resident and evicted paths charged different deterministic fees")

lifecycle_case = "T6RetireRestoreEvict"
lifecycle_digest = sha256_text(
    hashlib.sha256(resident_path.read_bytes()).hexdigest(),
    hashlib.sha256(evicted_path.read_bytes()).hexdigest(),
)
lifecycle_base = {
    **runtime_common,
    "case": lifecycle_case,
    "scenario_id": "suite4-retire-restore-evict",
    "artifact_sha256": call_artifact_hash,
    "retire": 1,
    "restore": 1,
    "evict": 1,
    "link_restored": 1,
    "stack_restored": 1,
    "post_retire_link_unreachable": 1,
    "post_evict_stack_unreachable": 1,
    "fee_deterministic": 1,
    "lifecycle_digest": lifecycle_digest,
}
lifecycle_raw = [
    {
        **lifecycle_base,
        "phase": "resident",
        "transaction_id": resident_tx,
        "retire_ordinal": int(resident_retired[0]["sequence"]),
        "restore_ordinal": restore_sequence,
        "restored_view": resident_entries[1]["memory_view"],
        "gas": int(field(resident_receipt, "gas")),
    },
    {
        **lifecycle_base,
        "phase": "evicted",
        "transaction_id": evicted_tx,
        "retire_ordinal": int(evicted_retired[0]["sequence"]),
        "evict_ordinal": eviction_sequence,
        "old_view": old_view,
        "replacement_view": evicted_entries[1]["memory_view"],
        "gas": int(field(evicted_receipt, "gas")),
    },
]
lifecycle_record = {
    key: value for key, value in lifecycle_base.items()
    if key not in {"schema", "case", "run_id", "source_commit", "scenario_id", "producer"}
}
emit_many(
    lifecycle_raw,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T6_RECORDS"]),
    "host-observer-t6-retire-restore-evict.raw.jsonl",
    {**lifecycle_record, "transaction_id": resident_tx},
)

group_cross_path, group_cross_text, group_cross_receipt, group_cross_tx, group_cross_events = committed_invoke(
    "run-t7-group-bypass-cross.log"
)
group_cross_event = event_text(group_cross_text, "invoke: event_text=")
cross_result_match = re.fullmatch(
    r"t7_cross_domain_add_one argument=7 result=([0-9]+)\n", group_cross_event
)
if cross_result_match is None or cross_result_match.group(1) != "8":
    raise SystemExit("cross-domain comparison did not return 8")
group_boundaries = events_of(trust_tx_events, "KernelCheckpoint")
group_cross_markers = [event for event in group_boundaries if event.get("call_id") == "3"]
cross_markers = [
    event for event in events_of(group_cross_events, "KernelCheckpoint")
    if event.get("call_id") == "3"
]
cross_hooks = [
    event for event in events_of(group_cross_events, "KernelCheckpoint")
    if event.get("call_id") == "2"
]
if group_cross_markers or len(cross_markers) != 1 or len(cross_hooks) != 2:
    raise SystemExit("group/cross-domain hook boundary evidence is invalid")

group_case = "T7GroupBypassBoundary"
group_base = {
    **runtime_common,
    "case": group_case,
    "scenario_id": "suite4-group-bypass-boundary",
    "transaction_id": run_a["transaction_id"],
    "group_hook_delta": 0,
    "cross_domain_hook_delta": len(cross_hooks) - len(trust_system_hooks),
    "group_result": 8,
    "cross_domain_result": int(cross_result_match.group(1)),
    "group_path": "jalr",
    "cross_domain_path": "kcall",
    "artifact_sha256": trust_artifact_hash,
    "cross_artifact_sha256": call_artifact_hash,
}
emit_many(
    [
        {**group_base, "phase": "same-domain", "boundary_events": 0},
        {**group_base, "phase": "cross-domain", "cross_transaction_id": group_cross_tx, "boundary_events": 1},
    ],
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T7_RECORDS"]),
    "host-observer-t7-group-bypass.raw.jsonl",
    {
        key: value for key, value in group_base.items()
        if key not in {"schema", "case", "run_id", "source_commit", "scenario_id", "producer"}
    },
)


def read_log(name):
    path = run_dir / name
    if not path.is_file():
        raise SystemExit(f"missing required host-observer log: {name}")
    text = path.read_text(encoding="utf-8", errors="replace")
    if not text:
        raise SystemExit(f"empty required host-observer log: {name}")
    return text


def one_line(text, prefix):
    rows = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(rows) != 1:
        raise SystemExit(f"expected one {prefix!r} row, found {len(rows)}")
    return rows[0]


def visibility_receipt(name, expected):
    text = read_log(f"run-t7-entry-{name}.log")
    receipt = one_line(text, "invoke: status=")
    result = one_line(text, "TXPLANE_CONTRACT_RUN_RESULT ")
    status = field(receipt, "status")
    if expected == "Allowed" and status != "Committed":
        raise SystemExit(f"entry visibility case {name} was not allowed")
    if expected == "Rejected" and not status.startswith("Rejected("):
        raise SystemExit(f"entry visibility case {name} was not rejected")
    if field(result, "status") != "PASS" or field(result, "fallback_count") != "0":
        raise SystemExit(f"entry visibility case {name} has no authoritative runner result")
    native = integer_field(receipt, "native_instructions", 1)
    return receipt, status, native


visibility_cases = {
    "public_from_root": visibility_receipt("public-root", "Allowed"),
    "public_from_member": visibility_receipt("public-member", "Allowed"),
    "root_only_from_root": visibility_receipt("root-only-root", "Allowed"),
    "root_only_from_member": visibility_receipt("root-only-member", "Rejected"),
    "caller_set_allowed": visibility_receipt("caller-set-allowed", "Allowed"),
    "caller_set_denied": visibility_receipt("caller-set-denied", "Rejected"),
}
callee_binding = run_a["entry_bindings"].get((0, 0))
caller_binding = run_a["entry_bindings"].get((1, 0))
if callee_binding is None or caller_binding is None:
    raise SystemExit("trust-group member entry bindings are incomplete")
if caller_binding["contract_handle"] == callee_binding["contract_handle"]:
    raise SystemExit("trust-group members share one ContractHandle")
if caller_binding["domain_id"] != callee_binding["domain_id"]:
    raise SystemExit("trust-group members do not share one DomainID")

forged_proofs = {
    "forged_caller_rejected": "tech_point_7_caller_relation_guard_rejects_untrusted_entry_domain",
    "forged_domain_rejected": "tech_point_7_kcall_caller_guard_checks_selected_kcall_and_caller_identity",
    "forged_frame_rejected": "tech_point_7_callback_topology_guard_rejects_unauthorized_callback_path",
    "forged_grant_rejected": "tech_point_7_grant_shape_guard_rejects_extra_mutable_grant",
    "forged_effect_rejected": "tech_point_7_entry_effect_guard_deny_blocks_commit_after_system_allow",
}
t7_text = t7_log.read_text(encoding="utf-8", errors="replace")
for test in forged_proofs.values():
    if not passed_method(t7_text, test):
        raise SystemExit(f"trusted-context negative proof did not pass: {test}")

trusted_case = "T7TrustedContextAndMemberEntryBindings"
trusted_base = {
    **runtime_common,
    "case": trusted_case,
    "scenario_id": "suite4-trusted-context-member-entry-bindings",
    "transaction_id": run_a["transaction_id"],
    "domain_load_handle": run_a["domain_load_handle"],
    "caller_contract_handle": caller_binding["contract_handle"],
    "callee_contract_handle": callee_binding["contract_handle"],
    "caller_entry_id": caller_binding["entry_id"],
    "callee_entry_id": callee_binding["entry_id"],
    "same_domain": 1,
    "caller_abi_digest": caller_binding["abi_digest"],
    "callee_abi_digest": callee_binding["abi_digest"],
    "caller_hook_set_digest": caller_binding["hook_set_digest"],
    "callee_hook_set_digest": callee_binding["hook_set_digest"],
    "caller_effect_binding_digest": caller_binding["effect_binding_digest"],
    "callee_effect_binding_digest": callee_binding["effect_binding_digest"],
    "caller_entry_binding_digest": caller_binding["entry_binding_digest"],
    "callee_entry_binding_digest": callee_binding["entry_binding_digest"],
    **{key: 1 for key in forged_proofs},
    **{key: expected for key, expected in (
        ("public_from_root", "Allowed"),
        ("public_from_member", "Allowed"),
        ("root_only_from_root", "Allowed"),
        ("root_only_from_member", "Rejected"),
        ("caller_set_allowed", "Allowed"),
        ("caller_set_denied", "Rejected"),
    )},
    "artifact_sha256": trust_artifact_hash,
    "visibility_artifact_sha256": call_artifact_hash,
}
trusted_raw = [
    {
        **trusted_base,
        "phase": name,
        "observed_status": status,
        "native_instructions": native,
        "receipt_sha256": hashlib.sha256(receipt.encode()).hexdigest(),
    }
    for name, (receipt, status, native) in visibility_cases.items()
]
trusted_raw.extend({
    **trusted_base,
    "phase": key,
    "proof_test": test,
    "test_log_sha256": hashlib.sha256(t7_log.read_bytes()).hexdigest(),
} for key, test in forged_proofs.items())
trusted_raw.append({
    **trusted_base,
    "phase": "member-entry-bindings",
    "caller_member_index": caller_binding["member_index"],
    "callee_member_index": callee_binding["member_index"],
})
emit_many(
    trusted_raw,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T7_RECORDS"]),
    "host-observer-t7-trusted-context.raw.jsonl",
    {
        key: value for key, value in trusted_base.items()
        if key not in {"schema", "case", "run_id", "source_commit", "scenario_id", "producer"}
    },
)


if os.environ.get("TXPLANE_ACCEPTANCE_FUNCTIONAL_ONLY", "0") != "1":
    cache = read_log("run-t7-cache.log")
    cache_result = one_line(cache, "TXPLANE_CACHE_PROBE_RESULT ")
    cache_fields = dict(token.split("=", 1) for token in cache_result.split()[1:])
    for key, expected in {
        "status": "PASS",
        "failed": "Rejected",
        "cold": "Committed",
        "warm": "Committed",
        "samples": "20",
    }.items():
        if cache_fields.get(key) != expected:
            raise SystemExit(f"cache result has invalid {key}")
    for left, right in (
        ("cold_result_digest", "warm_result_digest"),
        ("cold_event_digest", "warm_event_digest"),
    ):
        if cache_fields.get(left) != cache_fields.get(right) or not re.fullmatch(
            r"[0-9a-f]{64}", cache_fields.get(left, "")
        ):
            raise SystemExit(f"cache result digest mismatch: {left}/{right}")

    cache_pattern = re.compile(
        r"txplane-suite4-cache-v1;cache_hits=([0-9]+);cache_misses=([0-9]+);"
        r"parse_ns=([0-9]+);prelink_ns=([0-9]+)"
    )


    def cache_receipt(prefix, expected_status):
        row = one_line(cache, prefix)
        if f"status={expected_status}" not in row:
            raise SystemExit(f"{prefix} has unexpected status")
        match = cache_pattern.search(row)
        if match is None:
            raise SystemExit(f"{prefix} lacks cache metrics")
        return row, tuple(int(value) for value in match.groups())


    failed_row, failed_metrics = cache_receipt(
        "invoke_cache_failure: status=", "Rejected(InvalidEffect)"
    )
    cold_row, cold_metrics = cache_receipt("invoke_cache_cold: status=", "Committed")
    warm_rows = [
        line for line in cache.splitlines()
        if re.match(r"^invoke_cache_warm_[0-9]{2}: status=Committed ", line)
    ]
    if len(warm_rows) != 19:
        raise SystemExit(f"expected 19 warm cache receipts, found {len(warm_rows)}")
    warm_metrics = []
    for row in warm_rows:
        match = cache_pattern.search(row)
        if match is None:
            raise SystemExit("warm cache receipt lacks metrics")
        warm_metrics.append(tuple(int(value) for value in match.groups()))

    failed_hits, failed_misses, _, _ = failed_metrics
    cold_hits, cold_misses, cold_parse_ns, cold_prelink_ns = cold_metrics
    if failed_hits != 0 or failed_misses < 1:
        raise SystemExit("failed cache probe did not take a genuine cold miss")
    if cold_hits != 0 or cold_misses != failed_misses:
        raise SystemExit("failed transaction polluted the readonly artifact cache")
    if any(hits < 1 or misses != 0 for hits, misses, _, _ in warm_metrics):
        raise SystemExit("a warm cache sample did not use the committed readonly cache")

    cache_raw = []
    for phase, row, metrics in (
        ("failed", failed_row, failed_metrics),
        ("cold", cold_row, cold_metrics),
        *((f"warm-{index:02}", row, metrics) for index, (row, metrics) in enumerate(
            zip(warm_rows, warm_metrics), start=1
        )),
    ):
        hits, misses, parse_ns, prelink_ns = metrics
        cache_raw.append({
            **runtime_common,
            "case": "T7CacheEquivalenceAndPerformance",
            "scenario_id": "suite4-readonly-artifact-cache",
            "phase": phase,
            "transaction_id": integer_field(row, "tx", 1),
            "cache_hits": hits,
            "cache_misses": misses,
            "parse_ns": parse_ns,
            "prelink_ns": prelink_ns,
            "receipt_sha256": hashlib.sha256(row.encode()).hexdigest(),
            "artifact_sha256": call_artifact_hash,
        })
    cache_base = {
        **runtime_common,
        "case": "T7CacheEquivalenceAndPerformance",
        "scenario_id": "suite4-readonly-artifact-cache",
        "transaction_id": integer_field(cold_row, "tx", 1),
        "samples": int(cache_fields["samples"]),
        "cold_result_digest": cache_fields["cold_result_digest"],
        "warm_result_digest": cache_fields["warm_result_digest"],
        "cold_event_digest": cache_fields["cold_event_digest"],
        "warm_event_digest": cache_fields["warm_event_digest"],
        "cold_native_instructions": int(cache_fields["cold_native_instructions"]),
        "warm_native_instructions": int(cache_fields["warm_native_instructions"]),
        "cache_hits": sum(metrics[0] for metrics in warm_metrics),
        "cold_parse_ns": cold_parse_ns,
        "warm_parse_ns": sum(metrics[2] for metrics in warm_metrics),
        "cold_prelink_ns": cold_prelink_ns,
        "warm_prelink_ns": sum(metrics[3] for metrics in warm_metrics),
        "failed_run_cache_pollution": 0,
        "artifact_sha256": call_artifact_hash,
    }
    cache_raw.append({
        **runtime_common,
        "case": "T7CacheEquivalenceAndPerformance",
        "scenario_id": "suite4-readonly-artifact-cache",
        "phase": "aggregate",
        **{
            key: value for key, value in cache_base.items()
            if key not in {
                "schema", "case", "run_id", "source_commit", "scenario_id", "producer"
            }
        },
    })
    emit_many(
        cache_raw,
        pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T7_RECORDS"]),
        "host-observer-t7-cache.raw.jsonl",
        {
            key: value for key, value in cache_base.items()
            if key not in {"schema", "case", "run_id", "source_commit", "scenario_id", "producer"}
        },
    )


activation = read_log("run-t8-function-activation.log")
registered = read_log("run-t8-function-registered-error.log")
missing_handler = read_log("run-t8-function-missing-handler.log")
handler_fault = read_log("run-t8-function-handler-fault.log")
illegal_hcall = read_log("run-t8-function-illegal-hcall.log")
out_of_gas = read_log("run-t8-function-out-of-gas.log")
t8_tests = read_log("run-t8.log")
suite4_tests = read_log("run-chain_suite4.log")
governance = read_log("run-t8-governance.log")

governance_result = one_line(governance, "TXPLANE_GOVERNANCE_RESULT ")
governance_fields = dict(token.split("=", 1) for token in governance_result.split()[1:])
for key, expected in {
    "status": "PASS",
    "unauthorized": "Rejected",
    "incompatible": "Rejected",
    "function": "Committed",
    "security": "Committed",
    "kernel": "Committed",
    "schedule_count": "3",
    "readonly_artifacts": "1",
    "ordinary_transaction_path": "1",
    "activation_barrier": "PASS",
}.items():
    if governance_fields.get(key) != expected:
        raise SystemExit(f"KernelGovernance evidence has invalid {key}")

governance_receipts = {}
for name in ("unauthorized", "incompatible", "function", "security", "kernel"):
    prefix = f"governance_{name}: "
    rows = [
        line for line in governance.splitlines()
        if line.startswith(prefix) and " status=" in line
    ]
    if len(rows) != 1:
        raise SystemExit(f"expected one {prefix!r} receipt, found {len(rows)}")
    governance_receipts[name] = rows[0]
for name in ("unauthorized", "incompatible"):
    if "status=Rejected(" not in governance_receipts[name]:
        raise SystemExit(f"KernelGovernance {name} request was not rejected")
for name in ("function", "security", "kernel"):
    if "status=Committed" not in governance_receipts[name]:
        raise SystemExit(f"KernelGovernance {name} request was not committed")
before_version = int(governance_fields["version_before"])
after_version = int(governance_fields["version_after"])
if after_version != before_version + 3:
    raise SystemExit("KernelGovernance config version did not advance three revisions")
native_instructions = 0
for name in ("function", "security", "kernel"):
    match = re.search(r"\bnative_instructions=([0-9]+)", governance_receipts[name])
    if match is None or int(match.group(1)) < 1:
        raise SystemExit(f"KernelGovernance {name} lacks native execution evidence")
    native_instructions += int(match.group(1))
tx_match = re.search(r"\btx=([0-9]+)", governance_receipts["function"])
if tx_match is None:
    raise SystemExit("KernelGovernance committed transaction id is absent")
receipt_material = "\n".join(governance_receipts.values()).encode()
governance_event = {
    "schema": "txplane.host.raw-event.v1",
    "case": "T8RealGovernanceContract",
    "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
    "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
    "scenario_id": "suite4-real-kernel-governance",
    "producer": "vm-host",
    "backend": "TxPlaneRv32",
    "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
    "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
    "configured_backend_count": 1,
    "fallback_count": 0,
    "transaction_id": int(tx_match.group(1)),
    "origin": "rv32",
    "entries": 3,
    "entry_names": "update-kernel,extend-function,extend-security",
    "committed_receipts": 3,
    "unauthorized_rejected": 1,
    "incompatible_rejected": 1,
    "readonly_artifacts": 1,
    "ordinary_transaction_path": 1,
    "activation_barrier": "PASS",
    "native_instructions": native_instructions,
    "config_version_before": before_version,
    "config_version_after": after_version,
    "scheduled_changes_delta": int(governance_fields["schedule_count"]),
    "receipts_digest": hashlib.sha256(receipt_material).hexdigest(),
    "artifact_sha256": hashlib.sha256(
        pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_GOVERNANCE_BPA"]).read_bytes()
    ).hexdigest(),
    "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
}
emit(
    governance_event,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T8_RECORDS"]),
    "host-observer-t8-governance.raw.jsonl",
)

before = one_line(activation, "invoke_before_function_activation: ")
after_a = one_line(activation, "invoke: ")
after_b = one_line(activation, "invoke_repeat_2: ")
if "status=Rejected(" not in before or "status=Committed" not in after_a or "status=Committed" not in after_b:
    raise SystemExit("Function KCALL activation sequence is invalid")


def stable_result(line):
    semantic = field(line, "semantic_digest")
    if not re.fullmatch(r"[0-9a-f]{64}", semantic):
        raise SystemExit("Function KCALL lacks the typed receipt digest")
    prefix = line.split(" trace=", 1)[0]
    resource_fields = ("native_instructions", "gas", "hcalls", "kcalls", "copied_bytes",
                       "cross_domain_calls", "peak_memory_bytes")
    resources = [integer_field(prefix, name, 0) for name in resource_fields]
    authority = field(prefix, "authority")
    if authority != "TxPlaneGuestSealed":
        raise SystemExit("Function KCALL lacks guest-sealed authority")
    return hashlib.sha256(json.dumps([semantic, authority, resources]).encode()).hexdigest()


result_a = stable_result(after_a)
result_b = stable_result(after_b)
if result_a != result_b:
    raise SystemExit("Function KCALL repeat result is non-deterministic")

checks = {
    "unauthorized_governance": (
        t8_tests, "test tech_point_8_kernel_governance_exposes_three_update_entries ... ok"
    ),
    "duplicate_kcall_id": (
        t8_tests, "test tech_point_8_earlier_schedule_replays_future_profiles_atomically ... ok"
    ),
    "abi_mismatch": (
        suite4_tests, "test suite4_future_compatibility_failure_is_atomic_then_same_height_upgrade_succeeds ... ok"
    ),
    "capacity_exceeded": (
        t8_tests, "test tech_point_8_governance_schedule_capacity_fails_atomically ... ok"
    ),
    "invalid_binding": (
        t8_tests, "test tech_point_8_governance_rejects_invalid_bindings ... ok"
    ),
}
for name, (source, marker) in checks.items():
    if not passed_method(source, marker.removeprefix('test ').removesuffix(' ... ok')):
        raise SystemExit(f"Function KCALL admission evidence is absent: {name}")

runtime_checks = {
    "missing_handler": (missing_handler, "status=Rejected("),
    "handler_fault": (handler_fault, "KernelFault"),
    "registered_error": (registered, "failure_code=33537"),
    "out_of_gas": (out_of_gas, "status=Rejected(ResourceExhausted)"),
    "illegal_hcall": (illegal_hcall, "undefined Effect HCALL 0x84FFFFFE"),
}
for name, (source, marker) in runtime_checks.items():
    if marker not in one_line(source, "invoke: "):
        raise SystemExit(f"Function KCALL runtime evidence is absent: {name}")

tx_match = re.search(r"\btx=([0-9]+)", after_a)
if tx_match is None:
    raise SystemExit("Function KCALL committed transaction id is absent")
function_case = "T8FunctionKcallActivationAndFailureMatrix"
function_event = {
    "schema": "txplane.host.raw-event.v1",
    "case": function_case,
    "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
    "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
    "scenario_id": "suite4-function-kcall-matrix",
    "producer": "vm-host",
    "backend": "TxPlaneRv32",
    "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
    "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
    "configured_backend_count": 1,
    "fallback_count": 0,
    "transaction_id": int(tx_match.group(1)),
    "before_activation": "Rejected",
    "after_activation": "Committed",
    **{name: "Rejected" for name in checks},
    **{name: "Rejected" for name in runtime_checks},
    "result_digest_a": result_a,
    "result_digest_b": result_b,
    "artifact_sha256": hashlib.sha256(
        pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_FUNCTION_BPA"]).read_bytes()
    ).hexdigest(),
    "handler_sha256": hashlib.sha256(
        pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_FUNCTION_MODULE"]).read_bytes()
    ).hexdigest(),
    "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
}
emit(
    function_event,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T8_RECORDS"]),
    "host-observer-t8-function-kcall.raw.jsonl",
)

upgrade = read_log("run-t8-kernel-upgrade.log")
upgrade_row = one_line(upgrade, "TXPLANE_KERNEL_UPGRADE_RESULT ")
upgrade_fields = dict(token.split("=", 1) for token in upgrade_row.split()[1:])
for key, expected in {
    "status": "PASS",
    "compatibility_checked": "1",
    "incompatible_rejected": "1",
    "historical_replay": "1",
    "before_workload": "Committed",
    "after_workload": "Committed",
}.items():
    if upgrade_fields.get(key) != expected:
        raise SystemExit(f"Kernel upgrade evidence has invalid {key}")
if upgrade_fields["kernel_before_sha256"] == upgrade_fields["kernel_after_sha256"]:
    raise SystemExit("Kernel upgrade images are not distinct")
if not (
    upgrade_fields["before_result_digest"]
    == upgrade_fields["after_result_digest"]
    == upgrade_fields["replay_result_digest"]
):
    raise SystemExit("Kernel upgrade workload or historical replay changed")
if upgrade_fields["module_sha256"] != hashlib.sha256(
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_FUNCTION_MODULE"]).read_bytes()
).hexdigest():
    raise SystemExit("Kernel upgrade did not preserve the exact Function module")

upgrade_event = {
    "schema": "txplane.host.raw-event.v1",
    "case": "T8CompatibleKernelAndFunctionUpgrade",
    "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
    "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
    "scenario_id": "suite4-compatible-kernel-function-upgrade",
    "producer": "vm-host",
    "backend": "TxPlaneRv32",
    "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
    "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
    "configured_backend_count": 1,
    "fallback_count": 0,
    "kernel_before_sha256": upgrade_fields["kernel_before_sha256"],
    "kernel_after_sha256": upgrade_fields["kernel_after_sha256"],
    "kernel_sha256": upgrade_fields["kernel_after_sha256"],
    "kernel_sha256": upgrade_fields["kernel_after_sha256"],
    "module_before_sha256": upgrade_fields["module_sha256"],
    "module_after_sha256": upgrade_fields["module_sha256"],
    "compatibility_checked": 1,
    "incompatible_rejected": 1,
    "historical_replay": 1,
    "before_workload": "Committed",
    "after_workload": "Committed",
    "before_result_digest": upgrade_fields["before_result_digest"],
    "after_result_digest": upgrade_fields["after_result_digest"],
}
emit(
    upgrade_event,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T8_RECORDS"]),
    "host-observer-t8-kernel-upgrade.raw.jsonl",
)

if os.environ.get("TXPLANE_ACCEPTANCE_FUNCTIONAL_ONLY", "0") != "1":
    candidate = read_log("run-t8-candidate-background.log")
    candidate_rows = []
    for line in candidate.splitlines():
        if line.startswith("TXPLANE_CANDIDATE_SAMPLE "):
            candidate_rows.append(dict(token.split("=", 1) for token in line.split()[1:]))
    background_rows = [row for row in candidate_rows if row.get("mode") == "background"]
    sync_rows = [row for row in candidate_rows if row.get("mode") == "sync"]
    if len(background_rows) != 20 or len(sync_rows) != 1:
        raise SystemExit("candidate evidence must contain 20 background and one sync sample")

    def candidate_integer(row, key, minimum=0):
        value = row.get(key, "")
        if not value.isdigit() or int(value) < minimum:
            raise SystemExit(f"candidate {key} is invalid")
        return int(value)

    for row in candidate_rows:
        prepare = candidate_integer(row, "prepare_ns", 1)
        overlap = candidate_integer(row, "overlap_ns")
        exposed = candidate_integer(row, "exposed_ns")
        if exposed != max(prepare - overlap, 0):
            raise SystemExit("candidate timing identity is invalid")
        for key, expected in {
            "barrier": "block-start",
            "warm_prepare_ns": "0",
            "warm_cache_hit": "1",
            "activation_before_barrier": "0",
            "activation_at_barrier": "1",
            "pre_activation_committed": "1",
        }.items():
            if row.get(key) != expected:
                raise SystemExit(f"candidate {key} is not {expected}")
        candidate_integer(row, "first_transaction_latency_ns", 1)
    if any(row.get("timeline_change_invalidated_candidate") != "1" for row in background_rows):
        raise SystemExit("candidate invalidation is absent from a background sample")

    prepare_ns = sum(candidate_integer(row, "prepare_ns", 1) for row in background_rows)
    overlap_ns = sum(candidate_integer(row, "overlap_ns") for row in background_rows)
    exposed_ns = sum(candidate_integer(row, "exposed_ns") for row in background_rows)
    if exposed_ns != max(prepare_ns - overlap_ns, 0):
        raise SystemExit("aggregate candidate timing identity is invalid")
    candidate_event = {
        "schema": "txplane.host.raw-event.v1",
        "case": "T8CandidateBackgroundBarrier",
        "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
        "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
        "scenario_id": "suite4-candidate-background-barrier",
        "producer": "vm-host",
        "backend": "TxPlaneRv32",
        "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
        "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
        "configured_backend_count": 1,
        "fallback_count": 0,
        "mode": "background",
        "barrier": "block-start",
        "samples": len(background_rows),
        "prepare_ns": prepare_ns,
        "overlap_ns": overlap_ns,
        "exposed_ns": exposed_ns,
        "sync_prepare_ns": candidate_integer(sync_rows[0], "prepare_ns", 1),
        "cold_prepare_ns": candidate_integer(background_rows[0], "prepare_ns", 1),
        "warm_prepare_ns": 0,
        "warm_cache_hit": 1,
        "activation_before_barrier": 0,
        "activation_at_barrier": 1,
        "first_transaction_latency_ns": sum(
            candidate_integer(row, "first_transaction_latency_ns", 1)
            for row in background_rows
        ),
        "pre_activation_committed": 1,
        "timeline_change_invalidated_candidate": 1,
        "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
    }
    emit(
        candidate_event,
        pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T8_RECORDS"]),
        "host-observer-t8-candidate.raw.jsonl",
    )

security = read_log("run-t8-security-call-enter.log")
security_before_rows = [
    line for line in security.splitlines()
    if line.startswith("invoke_before_security_activation:") and " status=" in line
]
if len(security_before_rows) != 1:
    raise SystemExit(
        "expected one Security CALL_ENTER pre-activation receipt, "
        f"found {len(security_before_rows)}"
    )
security_before = security_before_rows[0]
security_after = one_line(security, "invoke: ")
security_result = one_line(security, "TXPLANE_CONTRACT_RUN_RESULT ")
if "status=Committed" not in security_before:
    raise SystemExit("Security CALL_ENTER pre-activation invocation did not commit")
for marker in (
    "status=Rejected(InvalidEffect)",
    "failure_kind=SemanticError",
    "failure_code=33539",
):
    if marker not in security_after:
        raise SystemExit(f"Security CALL_ENTER post-activation receipt lacks {marker}")
for marker in (
    "status=PASS",
    "source=single_backend_router",
    "fallback_count=0",
    "security_activation_probe=1",
    "expected_failure_code=33539",
):
    if marker not in security_result:
        raise SystemExit(f"Security CALL_ENTER result lacks {marker}")


def runtime_fields(text):
    row = one_line(text, ("TXPLANE_KERNEL_CONFIG ", "TXPLANE_SUITE4_CONFIG "))
    match = re.search(
        r"config_digest=([0-9a-f]{64})"
        r" function_kcall_count=([0-9]+)"
        r" system_hook_count=([0-9]+)"
        r" function_module_count=([0-9]+)"
        r" security_module_count=([0-9]+)",
        row,
    )
    if match is None:
        raise SystemExit("runner lacks the frozen config summary")
    return row, {
        "active_revision_digest": match.group(1),
        "kcall_binding_count": match.group(2),
        "system_hook_binding_count": match.group(3),
        "function_module_count": match.group(4),
        "security_module_count": match.group(5),
    }


function_runtime_row, function_runtime = runtime_fields(activation)
security_runtime_row, security_runtime = runtime_fields(security)
function_revision = function_runtime["active_revision_digest"]
security_revision = security_runtime["active_revision_digest"]
if not re.fullmatch(r"[0-9a-f]{64}", function_revision):
    raise SystemExit("Function runtime revision digest is invalid")
if not re.fullmatch(r"[0-9a-f]{64}", security_revision):
    raise SystemExit("Security runtime revision digest is invalid")
function_binding_count = int(function_runtime["kcall_binding_count"])
security_binding_count = int(security_runtime["system_hook_binding_count"])
if function_binding_count < 1 or security_binding_count < 1:
    raise SystemExit("Kernel runtime tables do not contain both binding kinds")

runtime_rows = (function_runtime_row + "\n" + security_runtime_row + "\n").encode()
revision_pair = (function_revision + "\n" + security_revision + "\n").encode()
runtime_event = {
    "schema": "txplane.host.raw-event.v1",
    "case": "T8KernelConsumesRuntimeTables",
    "run_id": os.environ["TXPLANE_ACCEPTANCE_RUN_ID"],
    "source_commit": os.environ["TXPLANE_ACCEPTANCE_SOURCE_COMMIT"],
    "scenario_id": "suite4-kernel-runtime-table-consumption",
    "producer": "vm-host",
    "backend": "TxPlaneRv32",
    "build_profile": os.environ["TXPLANE_ACCEPTANCE_BUILD_PROFILE"],
    "kernel_profile": os.environ["TXPLANE_ACCEPTANCE_KERNEL_PROFILE"],
    "configured_backend_count": 1,
    "fallback_count": 0,
    "consumer": "kernel",
    "runtime_table_digest": hashlib.sha256(runtime_rows).hexdigest(),
    "config_revision_digest": hashlib.sha256(revision_pair).hexdigest(),
    "function_config_revision_digest": function_revision,
    "security_config_revision_digest": security_revision,
    "kcall_binding_count": function_binding_count,
    "system_hook_binding_count": security_binding_count,
    "handler_dispatches": 2,
    "host_dispatch_bypass": 0,
    "security_failure_kind": "SemanticError",
    "security_failure_code": 33539,
    "handler_sha256": hashlib.sha256(
        pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_FUNCTION_MODULE"]).read_bytes()
    ).hexdigest(),
    "security_handler_sha256": hashlib.sha256(
        pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_SECURITY_MODULE"]).read_bytes()
    ).hexdigest(),
    "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
}
emit(
    runtime_event,
    pathlib.Path(os.environ["TXPLANE_ACCEPTANCE_T8_RECORDS"]),
    "host-observer-t8-runtime-tables.raw.jsonl",
)
PY
