"""Validate explicit per-service host observations; never promote them to admission."""
from t6_scan import require


def nonnegative(value):
    return type(value) is int and value >= 0


def validate(sequence):
    observation = sequence.get("host_execution_diagnostics", {})
    require(observation.get("schema") == "txplane.host-execution-diagnostics.v1"
            and observation.get("admission") == "DIAGNOSTIC_ONLY", "invalid host diagnostic envelope")
    require(observation.get("counter_scope") == "calling thread, user instructions only", "unknown PMU scope")
    available = observation.get("counter_availability")
    require(isinstance(available, dict) and available, "missing PMU availability")
    for event in available.values():
        require(isinstance(event, dict) and event.get("status") in ("AVAILABLE", "UNAVAILABLE"), "invalid PMU availability")
        require(event["status"] != "UNAVAILABLE" or isinstance(event.get("reason"), str) and event["reason"],
                "unavailable PMU needs a reason")
    names = {name for name, row in available.items() if row["status"] == "AVAILABLE"}
    rows, transactions = observation.get("transactions"), sequence.get("transactions", [])
    require(isinstance(rows, list) and 0 < len(rows) == len(transactions) <= 4096, "missing/extra host windows")
    identities = set()
    for row, tx in zip(rows, transactions):
        identity = row.get("transaction_id")
        require(type(identity) is int and identity == tx["receipt"]["transaction_id"] and identity not in identities,
                "host window/transaction identity mismatch")
        identities.add(identity)
        require(nonnegative(row.get("window_wall_ns"))
                and row["window_wall_ns"] >= tx["service_end_ns"]-tx["service_start_ns"], "host window does not enclose service")
        require(all(type(row.get(k)) is int and row[k] >= -1 for k in ("cpu_before", "cpu_after")), "invalid CPU endpoint")
        scheduler = row.get("scheduler", {})
        require(all(nonnegative(scheduler.get(k)) for k in ("user_cpu_ns", "system_cpu_ns", "voluntary_switches",
                "involuntary_switches", "minor_faults", "major_faults")), "missing/invalid scheduler counters")
        pmu = row.get("pmu", {})
        status = pmu.get("status")
        require(status in ("MEASURED", "UNAVAILABLE", "NOT_SCHEDULED", "ERROR"), "unknown PMU status")
        if status in ("UNAVAILABLE", "ERROR"):
            require(pmu.get("counters") is None and isinstance(pmu.get("reason"), str) and pmu["reason"],
                    "unavailable counters must not become numeric values")
            require(status != "UNAVAILABLE" or not names, "available events reported as unavailable group")
            continue
        counters = pmu.get("counters")
        enabled, running = pmu.get("time_enabled_ns"), pmu.get("time_running_ns")
        require(nonnegative(enabled) and nonnegative(running) and running <= enabled, "invalid PMU coverage")
        require(isinstance(counters, dict) and names and set(counters) == names
                and all(nonnegative(v) for v in counters.values()) and pmu.get("scaling") == "none", "invalid raw PMU counts")
        require((status == "MEASURED") == (enabled > 0 and enabled == running),
                "unscheduled/multiplexed PMU cannot claim measured")
    return rows
