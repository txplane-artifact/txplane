"""Independent streaming checks for real domain eviction + governance activation.

Counters cover only the canonical chain domain-template cache, not all caches.
No formal tails or resident-VM claims are derived from this lifecycle sequence.
"""
import hashlib
import json
import os
from collections import defaultdict

from t6_scan import read, require, sha


def validate_spec(request):
    spec = request["residency"]
    cycle = spec["access_cycle"]
    require(request["workload"] == "cache-activation" and not request.get("mix"), "incompatible workload")
    require(1 <= spec["cache_entries"] <= 128 and 1 <= len(cycle) <= 256 and
            set(cycle) <= {"bench", "state", "depth3"} and
            spec["before_cycles"] > 0 and spec["after_cycles"] > 0, "invalid cache recipe")
    require(request["max_transactions"] == len(cycle)*(spec["before_cycles"]+spec["after_cycles"])+3,
            "transaction budget must equal complete frozen activation sequence")


class CacheOracle:
    def __init__(self, capacity):
        self.capacity, self.resident, self.built = capacity, set(), set()
        self.totals = {k: 0 for k in ("hits", "misses", "builds", "rebuilds", "evictions", "bypasses")}

    def accept(self, observation):
        before = self.totals.copy()
        require(observation["capacity_entries"] == self.capacity, "cache budget changed")
        pending = set()
        for event in observation["events"]:
            kind = event["kind"]
            require(kind in ("lookup", "build", "evict", "bypass-pinned"), "cache trace overflow/unknown event")
            key = bytes(event["key"])
            require(len(key) == 32, "invalid domain key")
            if kind == "lookup":
                hit = key in self.resident
                require(event["hit"] == hit, "cache hit contradicts retained keys")
                self.totals["hits" if hit else "misses"] += 1
                if not hit: pending.add(key)
            elif kind == "build":
                require(key in pending and key not in self.resident, "build without real miss")
                pending.remove(key)
                self.totals["builds"] += 1
                self.totals["rebuilds"] += int(key in self.built)
                self.built.add(key)
                self.resident.add(key)
            elif kind == "evict":
                require(key in self.resident and len(self.resident) > self.capacity, "non-capacity eviction")
                self.resident.remove(key)
                self.totals["evictions"] += 1
            else:
                require(key in self.resident and len(self.resident) > self.capacity, "invalid pinned bypass")
                self.resident.remove(key)
                self.totals["bypasses"] += 1
        keys = [bytes(k) for k in observation["keys"]]
        require(not pending and len(keys) == len(set(keys)) and set(keys) == self.resident and
                observation["resident_entries"] == len(keys) <= self.capacity and
                observation["builds"] == self.totals["builds"], "cache trace/retention mismatch")
        # Bounded recipe: three business domains plus governance domain. Reject
        # runaway key churn rather than growing verifier history without limit.
        require(len(self.built) <= 16, "unexpected domain working set growth")
        return {k: self.totals[k]-before[k] for k in before}


def verify_raw(raw, request, driver_sha, observe=None):
    validate_spec(request)
    spec = request["residency"]
    summary = read(raw / "summary.json")
    require(summary["schema"] == "txplane.long-run.result.v1" and summary["driver_sha256"] == driver_sha and
            read(raw / "request.json") == request and sha((raw / "request.json").read_bytes()) == summary["request_sha256"],
            "wrong driver/request")
    files, size = set(), 0
    with os.scandir(raw) as entries:
        for entry in entries:
            require(entry.is_file() and not entry.is_symlink() and not entry.name.endswith(".partial"), "incomplete evidence")
            size += entry.stat().st_size
            if entry.name.startswith("segment-"): files.add(entry.name)
    oracle = CacheOracle(spec["cache_entries"])
    tx = segments = service = writes = last_end = 0
    initial_config = initial_digest = active_digest = None
    activation = None
    groups = defaultdict(lambda: {"count": 0, "service_ns": 0, "max_service_ns": 0, "rss_first_kib": None,
                                  "rss_last_kib": 0, "rss_max_kib": 0, "hits": 0, "misses": 0, "builds": 0,
                                  "rebuilds": 0, "evictions": 0, "bypasses": 0})
    cycle = spec["access_cycle"]
    before = len(cycle)*spec["before_cycles"]
    with (raw / "segments.jsonl").open("rb") as manifest:
        while line := manifest.readline(4097):
            require(len(line) <= 4096, "oversized segment header")
            item = json.loads(line)
            name = f"segment-{segments:08}.jsonl"
            require(item["file"] == name and item["first_transaction_id"] == tx+1 and
                    1 <= item["rows"] <= request["segment_transactions"], "segment order/bound")
            files.remove(name)
            digest, rows = hashlib.sha256(), 0
            with (raw / name).open("rb") as handle:
                while line := handle.readline(131073):
                    require(len(line) <= 131072 and line.endswith(b"\n"), "row bound/truncation")
                    digest.update(line)
                    row = json.loads(line)
                    tx += 1; rows += 1
                    receipt = row["receipt"]
                    require(row["transaction_id"] == receipt["transaction_id"] == tx and
                            row["runner_history_counts_before_archive"] == [rows,tx], "transaction/history gap")
                    position = tx-3
                    role = ("deploy" if tx <= 2 else "before" if position < before else
                            "governance" if position == before else "scheduled-before-activation" if position == before+1 else
                            "activation-first" if position == before+2 else "post-activation-first-normal" if position == before+3 else
                            "post-activation-followup")
                    require(row["role"] == role and last_end <= row["preparing_ns"] <= row["service_start_ns"] <= row["service_end_ns"],
                            "role/time ordering")
                    last_end = row["service_end_ns"]
                    denied = role == "activation-first"
                    require(receipt["status"] == ("Rejected" if denied else "Committed"), "unexpected status")
                    if denied:
                        require(receipt["raw_status"] == "Rejected(InvalidEffect)" and receipt["failure"]["error_code"] == 77, "wrong activation denial")
                    if initial_config is None:
                        initial_config, initial_digest = row["config_version"], row["frozen_config_sha256"]
                    require(row["config_version"] == initial_config + int(position >= before), "governance config write missing/extra")
                    if position < before+2:
                        require(row["frozen_config_sha256"] == initial_digest and row["activation"] is None, "premature activation")
                    elif denied:
                        activation = row["activation"]
                        active_digest = row["frozen_config_sha256"]
                        require(active_digest != initial_digest and activation["height"] == 2 and
                                row["preparing_ns"] <= activation["start_ns"] <= activation["end_ns"] <= row["service_start_ns"], "activation barrier missing")
                    else:
                        require(row["frozen_config_sha256"] == active_digest and row["activation"] is None, "active config drift")
                    if request["execution"]["configuration"].get("host_stage_probe"):
                        require(len(row["stages"]) == 1 and row["stages"][0]["transaction_id"] == tx and row["stages"][0]["error"] is None, "stage observation missing")
                    else: require(row["stages"] is None, "unrequested stage probes")
                    if tx > 2:
                        require(receipt["native_instructions"] > 0, "no guest execution")
                        service += row["service_end_ns"]-row["service_start_ns"]
                        probing = role in ("scheduled-before-activation", "activation-first")
                        module = "kernel_governance" if role == "governance" else "state" if probing else cycle[(position if position < before else position-before-3) % len(cycle)]
                        function = "extend_security_module" if role == "governance" else "update" if probing else {"bench":"minimal","state":"scan","depth3":"walk"}[module]
                        require(row["module"] == module and row["function"] == function, "access sequence differs")
                        expected = ""
                        if module == "state":
                            require(row["imports"] == [{"id":97,"version":writes}], "state version reset")
                            if not denied:
                                writes += 1
                                expected = ((writes*1024)&0xffffffff).to_bytes(4,"little").hex()
                        elif module == "depth3":
                            value = 4
                            for _ in range(256): value = (value*1664525+1013904223)&0xffffffff
                            expected = value.to_bytes(4,"little").hex()
                        if role == "governance":
                            require(row["imports"] == [{"id":81,"version":1},{"id":95,"version":0},{"id":111,"version":0}], "governance inputs")
                            require(receipt["changed_objects"] == [91] and len(receipt["events"]) == 1, "missing real governance effects")
                        else:
                            if module != "state": require(row["imports"] == [], "unexpected business imports")
                            require(receipt["changed_objects"] == ([97] if module == "state" and not denied else []) and
                                    all(receipt[k] == [] for k in ("created_objects","deleted_objects","events","events_hex")), "wrong business effects")
                        require(receipt["returned_hex"] == expected, "business result differs")
                    require(row["object_version"] == writes, "object version differs")
                    delta = oracle.accept(row["cache"])
                    cache_class = "rebuild" if delta["rebuilds"] else "cold-build" if delta["builds"] else "hit" if delta["hits"] else "no-domain-lookup"
                    group = groups[role + ":" + row["module"] + ":" + cache_class]
                    latency, rss = row["service_end_ns"]-row["service_start_ns"], row["process_rss_kib"]
                    group["count"] += 1; group["service_ns"] += latency
                    group["max_service_ns"] = max(group["max_service_ns"],latency)
                    if group["rss_first_kib"] is None: group["rss_first_kib"] = rss
                    group["rss_last_kib"] = rss; group["rss_max_kib"] = max(group["rss_max_kib"],rss)
                    for key, count in delta.items(): group[key] += count
                    if observe: observe(row,delta)
            require(rows == item["rows"] and item["last_transaction_id"] == tx and digest.hexdigest() == item["sha256"], "segment changed")
            segments += 1
    require(not files and size <= request["max_output_bytes"] and tx <= request["max_history_ids"], "archive/resource bound")
    require(summary["segments"] == segments and summary["completed_invocations"] == max(0,tx-2) and
            summary["service_ns"] == service and summary["history_counts"] == [0,tx] and summary["elapsed_ns"] >= last_end, "summary accounting")
    obj = summary["final_object"]
    require(obj == {"id":97,"version":writes,"data_hex":((writes&0xffffffff).to_bytes(4,"little")*1024).hex(),"valid":True}, "final state differs")
    completed = summary["stop_reason"] == "transaction-limit"
    require(summary["terminal_status"] == ("completed" if completed else "stopped"), "stop misclassified")
    if completed:
        require(tx-2 == request["max_transactions"] and activation == summary["activation"] and activation is not None, "incomplete activation sequence")
    return {"status":"MEASUREMENTS_VALIDATED" if completed else "NOT_ADMITTED", "transactions":tx,
            "cache":oracle.totals,"distinct_domain_keys":len(oracle.built),"groups":dict(groups),"activation":activation,
            "coverage":{"actual_hit":oracle.totals["hits"]>0,"capacity_eviction":oracle.totals["evictions"]>0,
                        "rebuild_after_eviction":oracle.totals["rebuilds"]>0,"governance_activation":completed},
            "cache_scope":"chain-domain-load-template-only", "formal_p95_p99":"UNAVAILABLE",
            "steady_state":"followup label only; stability not established", "science_pass":False}
