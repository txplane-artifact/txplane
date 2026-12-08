#!/usr/bin/env python3
"""Stream verified normal/mixed runs into disk-backed exact grouped statistics.

No p95/p99 is published until every independent run passes frozen within-run
window checks and both arms have enough repetitions. This is an engineering
stability rule, NOT proof of stationarity or a confidence interval.
"""
import argparse
import csv
import json
import math
from pathlib import Path
import sqlite3
import tempfile

from long_run import check_plan, file_sha, verify_raw, TAIL_POLICY
from t6_scan import encoded, read, require, sha, write_new


def identity(plan, request):
    mix = request.get("mix")
    require(mix is not None and plan["tail_policy"] == TAIL_POLICY, "mixed/control plan and frozen tail policy required")
    return {"build": plan["build_sha256"], "driver": plan["driver_sha256"], "cpu": plan["cpu"],
            "host": plan["host"], "topology": plan["topology"], "policy": plan["tail_policy"],
            "independent_runs": plan["independent_runs"],
            "configuration": request["execution"]["configuration"],
            "request": {k: v for k, v in request.items() if k not in ("execution", "bpa", "kernel", "mix")},
            "mix": {k: v for k, v in mix.items() if k not in ("mode", "early_txar", "late_txar")}}


def quantile(db, where, args, fraction, offset=0, count=None):
    n = count if count is not None else db.execute("SELECT COUNT(*) FROM samples WHERE "+where, args).fetchone()[0]
    if not n: return None
    # Window restriction is based on stream position, NOT latency rank.
    return db.execute("SELECT ns FROM (SELECT ns FROM samples WHERE "+where+
                      " ORDER BY ordinal LIMIT ? OFFSET ?) ORDER BY ns LIMIT 1 OFFSET ?",
                      (*args, n, offset, max(0, math.ceil(n*fraction)-1))).fetchone()[0]


def tail_gate(db, arm, category, fraction, both_arms_ready):
    policy = TAIL_POLICY
    minimum = policy["p95_minimum_samples" if fraction == .95 else "p99_minimum_samples"]
    where, args = "arm=? AND category=?", (arm, category)
    counts = db.execute("SELECT run,COUNT(*) FROM samples WHERE "+where+" GROUP BY run", args).fetchall()
    n = sum(c for _, c in counts)
    reasons = []
    if not both_arms_ready or len(counts) < policy["minimum_independent_runs"]:
        reasons.append("insufficient-independent-runs")
    if n < minimum: reasons.append("insufficient-samples")
    windows, run_medians, run_tails = [], [], []
    for run, count in counts:
        run_medians.append(quantile(db, where+" AND run=?", (*args,run), .5))
        run_tails.append(quantile(db, where+" AND run=?", (*args,run), fraction))
        if count < 4*policy["minimum_window_samples"]:
            reasons.append("insufficient-window-samples")
            continue
        medians, tails = [], []
        for w in range(4):
            start, end = count*w//4, count*(w+1)//4
            medians.append(quantile(db, where+" AND run=?", (*args, run), .5, start, end-start))
            tails.append(quantile(db, where+" AND run=?", (*args, run), fraction, start, end-start))
        stable = all((max(values)-min(values))/max(1, min(values)) <= policy["maximum_window_relative_spread"]
                     for values in (medians, tails))
        if not stable: reasons.append("unstable-ordered-windows")
        windows.append({"run": run, "p50_ns": medians, "tail_ns": tails, "stable": stable})
    if counts and any((max(v)-min(v))/max(1,min(v)) > policy["maximum_window_relative_spread"] for v in (run_medians,run_tails)):
        reasons.append("unstable-independent-runs")
    return {"value_ns": quantile(db, where, args, fraction) if not reasons else None,
            "status": "ENGINEERING_ELIGIBLE" if not reasons else "UNAVAILABLE",
            "reasons": sorted(set(reasons)), "samples": n, "independent_runs": len(counts), "windows": windows}


def report(pairs, output):
    require(not output.exists() and not output.is_symlink(), "report output must be new")
    roots = [Path(p).resolve() for pair in pairs for p in pair]
    require(not any(output.resolve().is_relative_to(p) for p in roots), "report may not change frozen evidence")
    output.mkdir(parents=True)
    expected, seen, runs, arm_counts = None, set(), [], {"mixed": 0, "zero-failure": 0}
    repetitions = {arm:set() for arm in arm_counts}
    plan_times, run_intervals = [], []
    with tempfile.TemporaryDirectory(prefix="txplane-long-report-") as tmp, \
         sqlite3.connect(str(Path(tmp)/"samples.sqlite")) as db, \
         (output/"timeline.tsv").open("x") as timeline:
        db.execute("PRAGMA cache_size=-4096")
        db.execute("PRAGMA temp_store=FILE")
        db.execute("CREATE TABLE samples (run INTEGER,arm TEXT,category TEXT,ordinal INTEGER,ns INTEGER)")
        writer = csv.writer(timeline, delimiter="\t")
        writer.writerow(["run", "arm", "tx", "scheduled", "operation", "category", "status", "service_ns", "rss_kib", "receipt_cache", "dedup_ids"])
        for run_id, (bundle, directory) in enumerate(pairs):
            bundle, directory = Path(bundle).resolve(), Path(directory).resolve()
            plan, request = check_plan(bundle)
            current = identity(plan, request)
            require(expected is None or current == expected, "runs differ in build, host, recipe or budgets")
            expected = current
            supervisor = read(directory/"supervisor.json")
            require(supervisor["exit_code"] == 0 and not supervisor["interrupted"] and
                    supervisor["host"] == plan["host"] and supervisor["cpu"] == plan["cpu"] and
                    supervisor["plan_sha256"] == file_sha(bundle/"checksums.json"), "wrong or incomplete supervised run")
            require(supervisor["evidence"] == {name: file_sha(directory/"raw"/name)
                    for name in ("summary.json", "segments.jsonl")}, "raw index/summary seal changed")
            run_key = (supervisor["host"][1], supervisor["started_unix_ns"], supervisor["evidence"]["summary.json"])
            require(run_key not in seen, "duplicate independent run")
            seen.add(run_key)
            arm = request["mix"]["mode"]
            plan_times.append(plan["created_unix_ns"])
            run_intervals.append((supervisor["started_unix_ns"],supervisor["ended_unix_ns"]))
            require(plan["repetition"] not in repetitions[arm], "duplicate repetition; cannot count reruns as independent replicas")
            repetitions[arm].add(plan["repetition"])
            resource = {"first_rss_kib": None, "last_rss_kib": None, "max_rss_kib": 0}
            def observe(row, category, failure):
                duration = row["service_end_ns"]-row["service_start_ns"]
                db.execute("INSERT INTO samples VALUES (?,?,?,?,?)", (run_id,arm,category,row["transaction_id"],duration))
                rss = row["process_rss_kib"]
                if resource["first_rss_kib"] is None: resource["first_rss_kib"] = rss
                resource["last_rss_kib"], resource["max_rss_kib"] = rss, max(rss,resource["max_rss_kib"])
                writer.writerow([run_id,arm,row["transaction_id"],row["scheduled_kind"],row["operation"],category,
                                 row["receipt"]["raw_status"],duration,rss,*row["runner_history_counts_before_archive"]])
            verified = verify_raw(directory/"raw", request, plan["driver_sha256"], observe)
            require(verified["status"] == "MEASUREMENTS_VALIDATED", "resource-stopped run not eligible")
            summary = read(directory/"raw/summary.json")
            elapsed = summary["elapsed_ns"]/1e9
            runs.append({"run":run_id, "arm":arm, "directory":str(directory), "plan":str(bundle),
                         "evidence":supervisor["evidence"], "successful":verified["successful"], "rejected":verified["rejected"],
                         "success_tps":verified["successful"]/elapsed, "rejected_tps":verified["rejected"]/elapsed,
                         "elapsed_ns":summary["elapsed_ns"], "resources":resource})
            arm_counts[arm] += 1
            db.commit()
        require(all(arm_counts.values()), "include a zero-failure reference AND mixed traffic")
        require(max(plan_times) < min(start for start,_ in run_intervals), "all compared plans must predate the first measured run")
        intervals=sorted(run_intervals)
        require(all(a[1] <= b[0] for a,b in zip(intervals,intervals[1:])), "overlapping measurements are not independent serial repeats")
        db.execute("CREATE INDEX grouping ON samples(arm,category,run,ordinal)")
        groups = []
        both_ready = min(arm_counts.values()) >= TAIL_POLICY["minimum_independent_runs"] and all(
            ids == set(range(expected["independent_runs"])) for ids in repetitions.values())
        for arm, category, count, total, low, high in db.execute("SELECT arm,category,COUNT(*),SUM(ns),MIN(ns),MAX(ns) FROM samples GROUP BY arm,category").fetchall():
            groups.append({"arm":arm,"category":category,"samples":count,"mean_ns":total/count,"min_ns":low,"max_ns":high,
                           "p50_ns":quantile(db,"arm=? AND category=?",(arm,category),.5),
                           "p95":tail_gate(db,arm,category,.95,both_ready),"p99":tail_gate(db,arm,category,.99,both_ready)})
        result = {"schema":"txplane.long-run.mixed-report.v1","identity":expected,"tail_policy":TAIL_POLICY,
                  "runs":runs,"groups":groups,"science_pass":False,
                  "scope":"first/recovery/result strata separate; control replaces failure slots with updates; NOT pure rollback difference",
                  "timing":"TPS uses elapsed including deploy, preparation, archive and checks; no summed inverse service TPS",
                  "tail_status":"per-stratum eligibility only; engineering rule, no confidence interval"}
        write_new(output/"report.json",result)
        timeline.flush()
        write_new(output/"checksums.json",{name:file_sha(output/name) for name in ("report.json","timeline.tsv")})
        return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-run",nargs=2,action="append",required=True,metavar=("PLAN","RUN"))
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    try:
        result=report(args.plan_run,args.output)
        print(json.dumps({"runs":len(result["runs"]),"strata":len(result["groups"]),"science_pass":False}))
    except (ValueError,OSError,KeyError,TypeError) as error:
        parser.exit(2,f"long-run report error: {error}\n")


if __name__=="__main__": main()
