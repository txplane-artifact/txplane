"""Fail-closed guest PC counts and matched native atomic-service evidence.

Neither count-derived wall time nor transaction-equivalent HOST-PATH claims.
"""
import hashlib
from collections import defaultdict
from t6_scan import encoded, integer, require

FAMILIES = {"entry", "domain/frame", "auth", "ipc/transport", "copy/materialize",
            "view/map", "effect", "load", "startup", "profile", "directory", "enter",
            "return", "abi", "runtime", "kernel-other"}
LIFECYCLE_STAGES = ("startup", "profile", "directory", "enter", "user", "service", "return")
STAGES = {"entry/ecall", "domain/frame", "auth/Grant", "view/map",
          "copy/materialize", "effect/commit/abort", "reclaim/reset",
          "eviction/rebuild"}


def stage_observation(tx):
    """Validate direct VM boundary evidence without turning counts into time."""
    observation = tx["receipt"]["workload_observation"]
    value = observation.get("stage_observation")
    require(isinstance(value, dict)
            and value.get("schema") == "txplane.e06-stage-observation.v1"
            and value.get("error") is None, "missing/incomplete VM stage observation")
    require(value.get("scope") ==
            "real VM boundary events and inclusive operation spans; records are diagnostic and not additive",
            "stage observation scope is not explicit")
    require(set(value.get("required", [])) == STAGES, "stage observation required set changed")
    records = value.get("records")
    require(isinstance(records, list) and len(records) <= len(STAGES),
            "invalid stage observation records")
    seen = set()
    for row in records:
        require(isinstance(row, dict) and row.get("stage") in STAGES
                and row["stage"] not in seen, "unknown/duplicate VM stage record")
        seen.add(row["stage"])
        for field in ("calls", "completed", "failed", "span_samples", "total_ns",
                      "bytes", "pages", "cache_hits", "cache_misses"):
            require(type(row.get(field)) is int and row[field] >= 0,
                    "invalid VM stage counter")
        require(row.get("min_ns") is None or
                (type(row["min_ns"]) is int and row["min_ns"] >= 0),
                "invalid VM stage minimum")
        require(type(row.get("max_ns")) is int and row["max_ns"] >= 0
                and (row["span_samples"] == 0
                     or row["max_ns"] >= (row.get("min_ns") or 0)),
                "invalid VM stage maximum")
    require(set(value.get("unobserved", [])) == STAGES - seen,
            "stage observation unobserved list does not match records")
    unavailable = value.get("unavailable")
    require(isinstance(unavailable, list)
            and "exclusive guest wall time per stage" in unavailable,
            "stage observation unavailable scope is missing")
    return value


def reset_observation(sequence):
    """Validate post-reclaim snapshots for VM transactions.

    Deployment is a ledger publication path and does not enter the guest VM,
    so it cannot produce a post-reclaim VM snapshot.  The reset protocol is
    therefore keyed to non-deploy sequence receipts; requiring a synthetic
    deployment row would turn an absent observation into fabricated evidence.
    """
    value = sequence.get("e06_reset_observation")
    require(isinstance(value, dict)
            and value.get("schema") == "txplane.e06-reset-observation.v1"
            and value.get("scope") ==
            "post-reclaim VM authority/container snapshot; retained immutable caches excluded",
            "missing/incomplete reset observation")
    rows = value.get("transactions")
    observed = [tx for tx in sequence["transactions"] if tx.get("role") != "deploy"]
    require(isinstance(rows, list) and len(rows) == len(observed),
            "reset observation transaction count differs from VM transactions")
    for row, tx in zip(rows, observed):
        require(row.get("transaction_id") == tx["receipt"]["transaction_id"],
                "reset observation transaction identity differs")
        counts = row.get("counts")
        require(isinstance(counts, list) and len({item.get("name") for item in counts}) == len(counts),
                "invalid reset count set")
        for item in counts:
            require(isinstance(item, dict) and isinstance(item.get("name"), str)
                    and type(item.get("value")) is int and item["value"] >= 0,
                    "invalid reset count")
    unavailable = value.get("unavailable", [])
    require("physical reclaimed bytes" in unavailable and "OS/CPU cache state" in unavailable,
            "reset unavailable scope is incomplete")
    return value


def guest_cost(tx):
    observation = tx["receipt"]["workload_observation"]
    guest = observation.get("guest_cost")
    require(isinstance(guest, dict) and guest.get("schema") == "txplane.guest-cost-counts.v1"
            and guest.get("classification") == "kernel-rx-symbol-exclusive-pc-v1"
            and guest.get("error") is None, "missing/incomplete guest PC evidence")
    require(integer(guest.get("kernel_steps")) and integer(guest.get("unclassified_steps")), "invalid guest counts")
    regions = guest.get("regions")
    require(isinstance(regions, list) and 0 < len(regions) <= 4096, "missing guest symbol regions")
    counts, end = defaultdict(int), 0
    for r in regions:
        require(integer(r.get("start"), end) and integer(r.get("end"), r["start"]+1)
                and r["end"] <= 0x100000000 and r["start"] % 4 == r["end"] % 4 == 0
                and integer(r.get("steps")) and r.get("family") in FAMILIES
                and isinstance(r.get("symbol"), str) and r["symbol"], "invalid/overlapping guest function ranges")
        end = r["end"]
        counts[r["family"]] += r["steps"]
    require(sum(counts.values()) + guest["unclassified_steps"] == guest["kernel_steps"]
            == observation["instruction_mix"]["kernel_steps"], "guest counts do not reconcile with Kernel bodies")
    return {"transaction_id":tx["receipt"]["transaction_id"], "role":tx["role"],
            "kernel_steps":guest["kernel_steps"], "unclassified_steps":guest["unclassified_steps"],
            "families":dict(counts), "regions":regions}


def guest_lifecycle(tx):
    """Check the actual attribution of PC intervals; reject any missing boundaries or non-conservation cases. Do not disguise the counting as time consumption."""
    guest = guest_cost(tx)
    observation = tx["receipt"]["workload_observation"]
    value = observation["guest_cost"].get("lifecycle")
    require(isinstance(value, dict) and value.get("schema") == "txplane.guest-lifecycle-counts.v1"
            and value.get("error") is None, "missing/incomplete guest lifecycle evidence")
    require(value.get("missing_anchors") == [], "guest lifecycle anchors missing")
    require(isinstance(value.get("boundary"), str) and "stage_root_success" in value["boundary"]
            and isinstance(value.get("scope"), str) and "not wall time" in value["scope"],
            "guest lifecycle interpretation is missing")
    anchors = value.get("anchors")
    require(isinstance(anchors, list) and len(anchors) == 4
            and len({a.get("symbol") for a in anchors}) == 4, "guest lifecycle anchor count differs")
    for anchor in anchors:
        require(isinstance(anchor.get("symbol"), str) and anchor["symbol"]
                and integer(anchor.get("start")) and integer(anchor.get("end"), anchor["start"] + 1)
                and anchor["end"] <= 0x100000000, "invalid guest lifecycle anchor")
    phases = value.get("phases")
    require(isinstance(phases, list) and [r.get("stage") for r in phases] == list(LIFECYCLE_STAGES),
            "guest lifecycle stage list differs")
    totals = {}
    for row in phases:
        require(all(integer(row.get(key)) for key in ("steps", "entries", "loads", "stores", "unclassified_steps"))
                and (row["entries"] > 0 or (row["stage"] == "service" and row["steps"] == 0))
                and row["loads"] + row["stores"] <= row["steps"]
                and row["unclassified_steps"] <= row["steps"], "invalid guest lifecycle counters")
        totals[row["stage"]] = row["steps"]
    region_totals = dict.fromkeys(LIFECYCLE_STAGES, 0)
    for region in guest["regions"]:
        per_stage = region.get("steps_by_stage")
        require(isinstance(per_stage, dict) and set(per_stage) == set(LIFECYCLE_STAGES)
                and all(integer(v) for v in per_stage.values())
                and sum(per_stage.values()) == region["steps"] and per_stage["user"] == 0
                and integer(region.get("entries")) and region["entries"] <= region["steps"],
                "guest function/stage counters do not reconcile")
        for stage, steps in per_stage.items():
            region_totals[stage] += steps
    require(integer(value.get("kernel_steps")) and value["kernel_steps"] == guest["kernel_steps"]
            and sum(v for stage,v in totals.items() if stage != "user") == guest["kernel_steps"]
            and integer(value.get("user_steps")) and totals["user"] == value["user_steps"],
            "guest lifecycle instruction totals do not reconcile")
    user_views = observation["instruction_mix"].get("user_steps_by_view")
    require(isinstance(user_views, dict) and all(integer(v) for v in user_views.values())
            and sum(user_views.values()) == value["user_steps"],
            "guest lifecycle USER total differs from instruction mix")
    for phase in phases:
        if phase["stage"] == "user":
            require(phase["unclassified_steps"] == 0, "USER instructions classified as unknown Kernel")
        else:
            require(region_totals[phase["stage"]] + phase["unclassified_steps"] == phase["steps"],
                    "guest lifecycle phase/function counts do not reconcile")
    require(sum(r["unclassified_steps"] for r in phases) == guest["unclassified_steps"],
            "guest lifecycle unknown counts differ")
    return value


def host_path(sequence):
    native = sequence.get("e06_host_path")
    require(isinstance(native, dict) and native.get("schema") == "txplane.e06-host-path.v1"
            and native.get("service") == "host_call::compute::host_call_sha256_impl"
            and native.get("equivalence_scope") == "operation" and native.get("semantic_equivalence") == "partial"
            and native.get("science_pass") is False, "invalid HOST-PATH scope/service")
    for field, value in (("samples_per_case",32), ("batch_size",32), ("warmup_operations",8), ("independent_processes",1)):
        require(type(native.get(field)) is int and native[field] == value, "changed native sample policy")
    require(native.get("cpu_clock") == "CLOCK_THREAD_CPUTIME_ID" and native.get("wall_clock") == "std::time::Instant",
            "wrong native clock domain")
    expected = {}
    for tx in sequence["transactions"]:
        if tx["role"] == "deploy": continue
        funcs = tx["receipt"]["workload_observation"]["function_invocations"]
        require(funcs["error"] is None, "incomplete guest FUNCTION calls")
        for ci, call in enumerate(funcs["calls"]):
            for si, svc in enumerate(call["sha256"]):
                require(svc["hcall_id"] == 0x83000001, "not COMPUTE_SHA256")
                data = bytes.fromhex(svc["input_hex"])
                require(hashlib.sha256(data).hexdigest() == svc["output_hex"], "guest SHA256 differs from independent oracle")
                row = expected.setdefault(svc["input_hex"], {"output_hex":svc["output_hex"], "matches":[]})
                row["matches"].append({"transaction_id":tx["receipt"]["transaction_id"], "role":tx["role"],
                                       "call_index":ci,"service_index":si})
    cases = native.get("cases")
    require(isinstance(cases, list) and len(cases) == len(expected) <= 128, "missing/extra native service cases")
    seen = set()
    for case in cases:
        key = case.get("input_hex")
        require(key in expected and key not in seen, "unmatched/duplicate native input")
        seen.add(key)
        require(case.get("output_hex") == expected[key]["output_hex"]
                and encoded(case.get("matches")) == encoded(expected[key]["matches"]), "HOST-PATH mismatched guest outcome/identity")
        samples = case.get("samples")
        require(isinstance(samples, list) and len(samples) == 32 and all(
            isinstance(s, dict) and set(s) == {"wall_ns", "thread_cpu_ns"}
            and integer(s["wall_ns"],1) and integer(s["thread_cpu_ns"],1) for s in samples), "invalid native service timings")
    return native


def validate(sequence):
    require(sequence.get("diagnostic") is True, "guest fine observation requires separate diagnostic sequence")
    return {"schema":"txplane.e06-fine-diagnostics.v1", "cell_id":sequence["cell_id"],
        "sequence_id":sequence["sequence_id"], "kernel_sha256":sequence["kernel_sha256"],
        "symbol_source":sequence["execution_request"]["configuration"]["e06_diagnostics"]["kernel_symbols"],
        "guest":[guest_cost(tx) for tx in sequence["transactions"] if tx["role"] != "deploy"],
        "stages":[stage_observation(tx) for tx in sequence["transactions"] if tx["role"] != "deploy"],
        "reset":reset_observation(sequence),
        "host_path":host_path(sequence), "science_pass":False,
        "limits":["exclusive instruction-body counts, not wall time or inclusive callee cost",
                  "native samples share one process; no independent CI/p95/p99 or overall speedup",
                  "DIRECT-COPY and IPC-COPY transaction-equivalent arms remain pending"]}
