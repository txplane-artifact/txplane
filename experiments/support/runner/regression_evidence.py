"""Read-only bridge to each run's frozen validators (including older builds).

Run in a separate interpreter: never mix current and archived oracle modules.
Only small, independently validated summaries leave this process.
"""
import json
from pathlib import Path
import statistics
import sys


def snapshot(run, tools):
    sys.path.insert(0, str(tools))
    from t6_scan import read, require, sha, encoded
    metadata = read(run / "run.json")
    build = read(run / "config/build/build.json")
    stage = metadata.get("schema") in ("txplane.stage-run.v1", "txplane.stage-run.v2")
    if stage:
        from stage_experiment import collect
        from stage_stats import comparison_arms, analyze
        _, _, samples = collect(run)
        selection = read(run / "config/selection.json")
        plan, mode = selection["plan"], selection["comparison"]
        require(mode in ("reference-aa", "formal-loop"), "unsupported historical arm")
        # Also validates spans and failures, not just the business endpoints.
        chart = analyze(samples, mode)
        require(all(r["status"] == "HOST_TERMINAL_BOUNDARY_OBSERVED"
                    for r in chart["failure_termination"]), "missing failure boundary")
        arms = comparison_arms(mode)
        sequences = [("left" if s["probe"] == arms[0] else "right", s["sequence"]) for s in samples]
    else:
        from application_admission import load
        load(run)  # sealed raw, application business model and perf profile
        plan = read(run / "config/build/handoff/plan.json")
        mode = "application"
        sequences = [("left", read(p)) for p in sorted(run.glob("raw/*/sequence.json"))
                     if not read(p)["diagnostic"]]
    rows = []
    for arm, sequence in sequences:
        groups = {}
        for tx in sequence["transactions"]:
            if tx["role"] not in ("measure", "recovery"):
                continue
            key = (tx["role"], tx["receipt"]["raw_status"], tx["lifecycle_phase"])
            groups.setdefault(key, []).append(tx)
        for (role, status, phase), txs in groups.items():
            metrics = {"service_ns": statistics.mean(t["service_end_ns"]-t["service_start_ns"] for t in txs)}
            for field in ("copied_bytes", "peak_memory_bytes"):
                values = [t["receipt"].get(field) for t in txs]
                require(all(type(v) is int and v >= 0 for v in values), "missing receipt resource: " + field)
                metrics[field] = statistics.mean(values)
            rows.append(dict(arm=arm, cell_id=sequence["cell_id"], seed=sequence["seed"],
                repetition=sequence["repetition"], role=role, raw_status=status, lifecycle_phase=phase,
                process=sequence["process_instance_id"], transactions=len(txs), metrics=metrics))
    rss, rss_missing = [], []
    for path in sorted(run.glob("raw/*/sequence.json")):
        value = read(path)
        if not value.get("diagnostic"):
            continue
        samples = value.get("resource_samples", [])
        # The requested budget is a per-diagnostic sampled RSS ceiling, not
        # a repeated RSS regression statistic or a continuous process limit.
        if not samples:
            rss_missing.append({"cell_id": value["cell_id"], "seed": value["seed"]})
            continue  # old evidence stays missing, never becomes zero
        require(all(type(r.get("process_rss_kib")) is int and r["process_rss_kib"] > 0
                    for r in samples), "invalid diagnostic RSS")
        rss.append({"cell_id": value["cell_id"], "seed": value["seed"],
                    "sampled_peak_kib": max(r["process_rss_kib"] for r in samples)})
    kind = build["workload"]
    if kind != "t6":
        expected = {(s["cell_id"], s["seed"]) for s in plan["schedule"]}
        require(len(rss) + len(rss_missing) == len(expected) and
                {(r["cell_id"], r["seed"]) for r in rss + rss_missing} == expected,
                "incomplete RSS diagnostics")
    attempts = [read(p) for p in run.glob("raw/*/attempt.json")]
    def stamp(a, start):
        return a["host_before" if start else "host_after"]["unix_ns"] if stage else a["started_at_unix_ns" if start else "ended_at_unix_ns"]
    manifest = read(run / "config/build/handoff/manifest.json")
    # All runtime artifacts, including SECURITY/FUNCTION TXARs, not only BPA.
    artifacts = {k: v["sha256"] for k, v in manifest["files"].items()
                 if k.endswith((".bpa", ".txar", ".elf"))}
    return {"workload": kind, "mode": mode, "plan": plan, "rows": rows, "rss": rss, "rss_missing": rss_missing,
        "identity": {"environment": read(run / "prepare.json")["environment"],
                     "kernel": build["kernel_sha256"], "host_build": build["host_build"], "artifacts": artifacts},
        "build": {k: build[k] for k in ("source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")},
        "seal": sha((run / "checksums.json").read_bytes()),
        "started": min(stamp(a, True) for a in attempts), "ended": max(stamp(a, False) for a in attempts)}


if __name__ == "__main__":
    # stdout is the machine-readable bridge; validator chatter stays on stderr.
    from contextlib import redirect_stdout
    with redirect_stdout(sys.stderr):
        value = snapshot(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else Path(sys.argv[1]).resolve()/"config/tools")
    print(json.dumps(value, sort_keys=True, allow_nan=False))
