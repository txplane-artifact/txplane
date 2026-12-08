"""Explicit immutable version baseline plus scoped resource admission.

Existing A/A service thresholds are retained. Receipt resources use an explicit
pre-candidate percentage budget; diagnostic RSS uses an absolute ceiling.
No promotion, no tail/allocator/cache-exclusive memory claim.
"""
import argparse
from collections import defaultdict
import math
from pathlib import Path
import statistics
import shutil
import subprocess
import sys
import tempfile
import time

from noise_admission import KEYS, calibrate, validate_policy
from stage_matrix import BATCHES, protect_output
from t6_scan import encoded, read, require, sha, write_new

KINDS = (*BATCHES, "application")
PASS = "NO_REGRESSION_WITHIN_FROZEN_BUDGETS"


def snapshot(path):
    # Source-layout bootstrap works outside the checkout without modifying
    # archived tools or granting them a private performance execution lock.
    with tempfile.TemporaryDirectory(prefix="txplane-frozen-validator-") as temp:
        tools = Path(temp)/"experiments/support/runner"
        shutil.copytree(path/"config/tools", tools, ignore=shutil.ignore_patterns("__pycache__"))
        process = subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("regression_evidence.py")), str(path), str(tools)],
                                 capture_output=True, text=True, timeout=1800)
    require(process.returncode == 0, "frozen evidence validation failed: " + process.stderr[-4000:])
    import json
    return json.loads(process.stdout)


def bindings(items):
    result = {}
    for item in items:
        kind, path = item.split("=", 1)
        require(kind in KINDS and kind not in result, "unknown/duplicate batch")
        result[kind] = Path(path).resolve()
    require(set(result) == set(KINDS), "all five batches plus application required")
    return result


def compatible_build(kind, path, build, record, environment):
    """Reject incomparable inputs before expensive timing, never after the fact."""
    baseline = record["batches"][kind]["sources"]["baseline"]["snapshot"]
    manifest = read(path / "handoff/manifest.json")
    identity = {"environment": environment, "kernel": build["kernel_sha256"], "host_build": build["host_build"],
                "artifacts": {k: v["sha256"] for k,v in manifest["files"].items() if k.endswith((".bpa", ".txar", ".elf"))}}
    require(identity == baseline["identity"] and read(path / "handoff/plan.json") == baseline["plan"],
            "incomparable historical baseline: " + kind + "; version workload/baseline explicitly, do not relax the gate")


def groups(data, arm):
    result = defaultdict(dict)
    processes = {}
    for row in data["rows"]:
        if row["arm"] != arm:
            continue
        key = tuple(row[k] for k in KEYS)
        sample = row["seed"], row["repetition"]
        require(sample not in result[key], "duplicate sample")
        owner = row["cell_id"], *sample
        require(row["process"] not in processes or processes[row["process"]] == owner, "reused independent process")
        processes[row["process"]] = owner
        require(set(row["metrics"]) == {"service_ns", "copied_bytes", "peak_memory_bytes"}, "missing resource metric")
        require(all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in row["metrics"].values())
                and row["metrics"]["service_ns"] > 0, "invalid metric")
        result[key][sample] = row
    require(result and all(len(v) >= 7 for v in result.values()), "at least seven independent repeats required")
    return result


def noise(left, right, left_arm="left", right_arm="right", *, method=None):
    require(left["identity"] == right["identity"] and left["plan"] == right["plan"] and left["build"] == right["build"],
            "A/A source/plan/environment differs")
    a, b = groups(left, left_arm), groups(right, right_arm)
    require(a.keys() == b.keys(), "A/A strata differ")
    pairs = []
    for key in sorted(a):
        require(a[key].keys() == b[key].keys(), "A/A repeats differ")
        for sample, row in a[key].items():
            other = b[key][sample]
            require(row["process"] != other["process"], "same process on both A/A arms")
            pairs.append({**dict(zip(KEYS, key)), "seed": sample[0], "repetition": sample[1],
                          "off_mean_ns": row["metrics"]["service_ns"], "on_mean_ns": other["metrics"]["service_ns"]})
    return calibrate({"comparison": "reference-aa", "pairs": pairs}, method=method)


def check(record, revalidate=True):
    require(record["schema"] == "txplane.regression-baseline.v1" and set(record["batches"]) == set(KINDS), "baseline schema/coverage")
    budgets = record["resources"]
    require(type(budgets["max_diagnostic_rss_kib"]) is int and budgets["max_diagnostic_rss_kib"] > 0 and
            type(budgets["receipt_regression_percent"]) in (int, float) and
            math.isfinite(budgets["receipt_regression_percent"]) and budgets["receipt_regression_percent"] >= 0,
            "invalid frozen resource budgets")
    cache = {}
    for kind, item in record["batches"].items():
        require(set(item["sources"]) == {"baseline", "aa_left", "aa_right"}, "baseline source roles differ")
        for source in item["sources"].values():
            path = Path(source["path"])
            require(sha((path / "checksums.json").read_bytes()) == source["snapshot"]["seal"], "historical seal changed")
            if revalidate:
                if path not in cache:
                    cache[path] = snapshot(path)
                require(cache[path] == source["snapshot"], "historical evidence changed")
        data = item["sources"]
        base, aa = data["baseline"]["snapshot"], data["aa_left"]["snapshot"]
        require(base["workload"] == kind and base["mode"] == ("application" if kind == "application" else "formal-loop"),
                "historical baseline arm differs")
        require(base["identity"] == aa["identity"] and base["plan"] == aa["plan"] and base["build"] == aa["build"],
                "historical baseline/A/A mismatch")
        require(record["created_unix_ns"] > max(s["snapshot"]["ended"] for s in data.values()), "baseline precedes its evidence")
        require(item["noise"] == noise(data["aa_left"]["snapshot"], data["aa_right"]["snapshot"],
                    right_arm="left" if data["aa_right"]["snapshot"]["mode"] == "application" else "right",
                    method=item["noise"]["method"]),
                "historical thresholds changed")
    return record


def freeze(paths, app_policy, output, rss_kib, resource_percent):
    policy = read(app_policy)
    protect_output(output, [*paths.values(), Path(policy["left"]), Path(policy["right"])])
    batches, cache = {}, {}
    def source(path):
        path = path.resolve()
        if path not in cache:
            cache[path] = snapshot(path)
        return {"path": str(path), "snapshot": cache[path]}
    for kind, path in paths.items():
        base = source(path)
        require(base["snapshot"]["workload"] == kind, "wrong baseline workload")
        require(base["snapshot"]["plan"] == read(path / "config/build/handoff/plan.json"), "historical baseline must cover the complete build plan")
        groups(base["snapshot"], "left" if kind == "application" else "right")
        if kind == "application":
            a, b = source(Path(policy["left"])), source(Path(policy["right"]))
            require(policy["seals"] == [a["snapshot"]["seal"], b["snapshot"]["seal"]], "application A/A seal differs")
            n = noise(a["snapshot"], b["snapshot"], right_arm="left")
            require(all(n[k] == policy["policy"][k] for k in ("schema", "method", "strata")), "application noise policy differs")
        else:
            require(base["snapshot"]["mode"] == "formal-loop", "historical baseline must be the real candidate path")
            a = b = source(path / "config/noise-reference")
            require(a["snapshot"]["mode"] == "reference-aa", "missing historical A/A")
            n = noise(a["snapshot"], b["snapshot"])
        require(base["snapshot"]["plan"] == a["snapshot"]["plan"] and base["snapshot"]["identity"] == a["snapshot"]["identity"]
                and base["snapshot"]["build"] == a["snapshot"]["build"], "baseline is not matched to its A/A")
        batches[kind] = {"sources": {"baseline": base, "aa_left": a, "aa_right": b}, "noise": n}
    record = {"schema": "txplane.regression-baseline.v1", "created_unix_ns": time.time_ns(), "batches": batches,
              "resources": {"max_diagnostic_rss_kib": rss_kib, "receipt_regression_percent": resource_percent},
              "baseline_promoted": False, "scope": "same artifact/kernel/host, version service means and receipt resources; sampled diagnostic RSS ceiling"}
    check(record, revalidate=False)
    write_new(output, record)


def evaluate(record, candidates, daily=False):
    require(set(candidates) == set(KINDS), "candidate coverage incomplete")
    rows = []
    for kind, candidate in candidates.items():
        item = record["batches"][kind]
        validate_policy(item["noise"])
        baseline = item["sources"]["baseline"]["snapshot"]
        require(candidate["workload"] == kind, "candidate batch differs")
        require(candidate["started"] > record["created_unix_ns"], "baseline/budgets must be frozen before candidate")
        require(candidate["identity"] == baseline["identity"], "incomparable artifacts/kernel/host: " + kind)
        if daily:
            from daily_selection import selected_plan
            expected = selected_plan(kind, baseline["plan"])
        else:
            expected = baseline["plan"]
        require(candidate["plan"] == expected, "missing/extra/changed candidate cells: " + kind)
        require(candidate["mode"] == baseline["mode"], "candidate execution arm differs")
        require(candidate["rss_missing"] == [] and (kind == "t6" or candidate["rss"]),
                "candidate diagnostic RSS missing: " + kind)
        arm = "left" if kind == "application" else "right"
        before, after = groups(baseline, arm), groups(candidate, arm)
        limits = {tuple(r[k] for k in KEYS): r["allowed_regression_percent"] for r in item["noise"]["strata"]}
        require(set(after) <= set(before) and (daily or after.keys() == before.keys()), "candidate strata differ")
        for key, samples in after.items():
            require(samples.keys() == before[key].keys(), "candidate repeats differ")
            for metric in ("service_ns", "copied_bytes", "peak_memory_bytes"):
                a, b, delta = [], [], []
                for pair, sample in sorted(samples.items()):
                    old = before[key][pair]
                    require(sample["process"] != old["process"] and sample["transactions"] == old["transactions"], "reused process or changed workload count")
                    left, right = old["metrics"][metric], sample["metrics"][metric]
                    a.append(left); b.append(right)
                    delta.append(0 if left == right == 0 else 200 * (right-left)/(right+left))
                limit = limits[key] if metric == "service_ns" else record["resources"]["receipt_regression_percent"]
                # Receipt budget uses ordinary relative growth; zero baseline
                # allows no growth. Service preserves existing symmetric A/A.
                failed = statistics.median(delta) > limit if metric == "service_ns" else any(
                    new > old * (1 + limit / 100) for old, new in zip(a, b))
                rows.append({"batch": kind, **dict(zip(KEYS, key)), "metric": metric, "baseline": a, "candidate": b,
                             "status": "REGRESSION" if failed else "WITHIN_BUDGET", "limit_percent": limit})
        for sample in candidate["rss"]:
            rows.append({"batch": kind, **sample, "metric": "diagnostic_process_rss_kib",
                         "limit": record["resources"]["max_diagnostic_rss_kib"],
                         "status": "REGRESSION" if sample["sampled_peak_kib"] > record["resources"]["max_diagnostic_rss_kib"] else "WITHIN_BUDGET"})
    return {"status": "REGRESSION" if any(r["status"] == "REGRESSION" for r in rows) else PASS,
            "rows": rows, "baseline_promoted": False, "tails": "NOT_ADMITTED",
            "scope": "fixed historical baseline; receipt resource budgets and sampled diagnostic RSS ceiling (T6 RSS unavailable); not allocator/live-byte or full Host memory admission"}


def report(baseline, paths, output, daily=False):
    record = read(baseline)
    historical = [Path(s["path"]) for item in record["batches"].values() for s in item["sources"].values()]
    protect_output(output, list(paths.values()) + historical)
    require(output.resolve() != baseline.resolve(), "cannot overwrite baseline")
    record = check(record)
    candidates = {kind: snapshot(path) for kind, path in paths.items()}
    value = evaluate(record, candidates, daily)
    value.update(baseline_sha256=sha(baseline.read_bytes()),
                 candidate_seals={kind: c["seal"] for kind, c in candidates.items()})
    write_new(output, value)
    return value


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("freeze", "report"))
    p.add_argument("--run", action="append", default=[], help="kind=sealed run (all six)")
    p.add_argument("--application-policy", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--max-diagnostic-rss-kib", type=int)
    p.add_argument("--receipt-regression-percent", type=float, default=0)
    p.add_argument("--daily", action="store_true")
    a = p.parse_args()
    if a.command == "freeze":
        require(a.application_policy is not None and a.max_diagnostic_rss_kib is not None, "explicit A/A policy and RSS budget required")
        freeze(bindings(a.run), a.application_policy.resolve(), a.output, a.max_diagnostic_rss_kib, a.receipt_regression_percent)
    else:
        require(a.baseline is not None, "explicit immutable baseline required")
        result = report(a.baseline.resolve(), bindings(a.run), a.output, a.daily)
        raise SystemExit(0 if result["status"] == PASS else 1)
