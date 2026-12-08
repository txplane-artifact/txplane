#!/usr/bin/env python3
"""Recompute cache/activation timeline from sealed real sequence evidence."""
import argparse
import csv
from pathlib import Path

from long_run import check_plan, file_sha
from residency_run import verify_raw
from t6_build import inventory
from t6_scan import read, require, sha, write_new


def report(plan_dir, run_dir, output):
    plan, request = check_plan(plan_dir)
    require(request.get("residency"), "cache/activation plan required")
    require(not output.exists() and not output.is_symlink() and
            not any(output.resolve().is_relative_to(p.resolve()) for p in (plan_dir,run_dir)), "new report outside evidence required")
    supervisor = read(run_dir / "supervisor.json")
    require(supervisor["exit_code"] == 0 and not supervisor["interrupted"] and
            supervisor["plan_sha256"] == sha((plan_dir / "checksums.json").read_bytes()) and
            supervisor["cpu"] == plan["cpu"] and supervisor["host"] == plan["host"] and
            plan["created_unix_ns"] < supervisor["started_unix_ns"] < supervisor["ended_unix_ns"], "wrong/incomplete supervisor")
    require(supervisor["evidence"] == {n:file_sha(run_dir/"raw"/n) for n in ("summary.json","segments.jsonl")}, "unsealed evidence")
    output.mkdir(parents=True)
    with (output / "timeline.tsv").open("x") as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(["tx","role","module","service_start_ns","service_ns","rss_kib","resident_domains",
                         "hits","misses","builds","rebuilds","evictions","bypasses","activation_barrier_ns"])
        def observe(row, delta):
            activation = row["activation"]
            writer.writerow([row["transaction_id"],row["role"],row["module"],row["service_start_ns"],
                row["service_end_ns"]-row["service_start_ns"],row["process_rss_kib"],row["cache"]["resident_entries"],
                *[delta[k] for k in ("hits","misses","builds","rebuilds","evictions","bypasses")],
                activation["end_ns"]-activation["start_ns"] if activation else ""])
        result = verify_raw(run_dir/"raw", request, plan["driver_sha256"], observe)
    require(result["status"] == "MEASUREMENTS_VALIDATED", "stopped sequence not admitted")
    result["plan_sha256"] = supervisor["plan_sha256"]
    result["run_evidence"] = supervisor["evidence"]
    result["timing"] = "governance service, activation barrier, first and followup separate; overlapping candidate timings must not be summed"
    write_new(output/"report.json",result)
    write_new(output/"checksums.json",inventory(output))
    return result


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("plan","run","output"): parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    try:
        result=report(args.plan.resolve(),args.run.resolve(),args.output)
        print(result["status"], result["cache"])
    except (ValueError,OSError,KeyError,TypeError) as error:
        parser.exit(2,f"residency report: {error}\n")
