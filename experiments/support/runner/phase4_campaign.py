#!/usr/bin/env python3
"""Preregister serial lifecycle repetitions; preserve every run and old baseline.

This coordinates existing drivers/validators, not a new performance protocol.
No retry, ledger resume, best-run selection or relaxation of tail admission.
"""
import argparse
from copy import deepcopy
from pathlib import Path
import shutil
import subprocess
import sys
import time

from long_run import file_sha, TAIL_POLICY
from t6_scan import encoded, read, require, sha, write_new

TOOLS = Path(__file__).resolve().parent
CYCLE = "update,update,update,update,update,early,update,update,update,update,late,update,update,update,update,oog,update,update,update,update"
PENDING = ["Kernel/FUNCTION activation long-run (short governance/replay sequences are assessed separately)",
           "successive same-kind activations", "eviction outside domain-template cache"]


def schedule(repetitions, transactions, soak_ms):
    require(7 <= repetitions <= 20 and transactions >= 8000 and transactions % 20 == 0,
            "at least seven repeats, >=8000 calls and complete failure cycles required")
    require(soak_ms >= 60000, "soak duration must be at least one minute")
    cases = []
    for rep in range(repetitions):
        # Counterbalance order in advance; never order by observed performance.
        for arm in (("zero-failure", "mixed") if rep % 2 == 0 else ("mixed", "zero-failure")):
            cases.append(dict(id=f"mix-{rep}-{arm}", kind="mixed", arm=arm, repetition=rep,
                              transactions=transactions, duration_ms=900000))
        for budget in ((2, 4) if rep % 2 == 0 else (4, 2)):
            cases.append(dict(id=f"activation-{rep}-budget{budget}", kind="activation", budget=budget,
                              repetition=rep, transactions=1403, duration_ms=300000))
    for arm in ("zero-failure", "mixed"):
        cases.append(dict(id=f"soak-{arm}", kind="soak", arm=arm, repetition=0,
                          transactions=1000000, duration_ms=soak_ms))
    return cases


def command(tool, *args, log=None):
    argv = [sys.executable, "-B", str(tool), *map(str, args)]
    if log:
        with log.open("x") as handle:
            subprocess.run(argv, stdout=handle, stderr=subprocess.STDOUT, check=True)
    else:
        subprocess.run(argv, check=True)


def prepare(args):
    root = args.directory.resolve()
    cases = schedule(args.repetitions, args.transactions, args.soak_ms)
    require(not args.directory.is_symlink() and not root.exists(), "campaign directory must be new")
    require(not root.is_relative_to(args.build.resolve()), "campaign cannot modify recorded build")
    history = read(args.history.resolve())
    require(history.get("schema") == "txplane.lifecycle.history.v1", "history schema")
    # Freeze references and content identities; never rewrite the old history.
    for record in history["records"]:
        for key in ("plan", "run"):
            if key in record:
                path = Path(record[key])
                record[key] = str((args.history.resolve().parent / path).resolve())
                require(not root.is_relative_to(Path(record[key])), "campaign cannot modify historical evidence")
    root.mkdir(parents=True)
    (root / "plans").mkdir()
    (root / "runs").mkdir()
    (root / "logs").mkdir()
    history_seals = {r["id"]: {"plan": file_sha(Path(r["plan"])/"checksums.json"),
                                "run": file_sha(Path(r["run"])/"supervisor.json")}
                     for r in history["records"] if "missing_reason" not in r}
    for case in cases:
        extra = (["--workload", "cache-activation", "--cache-entries", case["budget"],
                  "--before-cycles", 50, "--after-cycles", 150] if case["kind"] == "activation" else
                 ["--workload", "persistent-update", "--failure-cycle", CYCLE,
                  "--mix-mode", case["arm"], "--recovery-window", 4])
        command(TOOLS/"long_run.py", "prepare", "--build", args.build.resolve(),
                "--output", root/"plans"/case["id"], *extra,
                "--repetition", case["repetition"], "--independent-runs", args.repetitions,
                "--max-transactions", case["transactions"], "--max-duration-ms", case["duration_ms"],
                "--max-history-ids", case["transactions"] + (2 if case["kind"] == "activation" else 1),
                "--max-rss-kib", 524288, "--max-output-bytes", 2147483648 if case["kind"] == "soak" else 268435456,
                "--segment-transactions", 64, "--cpu", args.cpu, "--supervisor-grace-seconds", 120, "--stages")
        case["plan_sha256"] = file_sha(root/"plans"/case["id"]/"checksums.json")
    write_new(root/"campaign.json", {"schema": "txplane.phase4.campaign.v1", "created_unix_ns": time.time_ns(),
        "build_identity": {k: read(args.build.resolve()/"build.json")[k] for k in
                           ("source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")},
        "cases": cases, "repetitions": args.repetitions, "tail_policy": TAIL_POLICY,
        "history": history, "history_seals": history_seals, "pending": PENDING,
        "scope": "soaks excluded from repeated-tail population; per-run ledger; serial counterbalanced order",
        "stop": "abort campaign on error; no automatic retries or replacement samples",
        "budget_scope": "RSS per child and raw output per run; not a global hard quota"})
    write_new(root/"campaign-seal.json", {"campaign_sha256": file_sha(root/"campaign.json")})
    print(f"PREREGISTERED {len(cases)} runs: {root}", flush=True)


def check(root):
    require(file_sha(root/"campaign.json") == read(root/"campaign-seal.json")["campaign_sha256"], "campaign changed")
    campaign = read(root/"campaign.json")
    require(campaign["schema"] == "txplane.phase4.campaign.v1" and campaign["tail_policy"] == TAIL_POLICY, "campaign schema/policy")
    for case in campaign["cases"]:
        require(file_sha(root/"plans"/case["id"]/"checksums.json") == case["plan_sha256"], "plan seal changed")
    return campaign


def validate_order(campaign, supervisors):
    require(len(supervisors) == len(campaign["cases"]), "missing preregistered run")
    end = campaign["created_unix_ns"]
    for case, supervisor in zip(campaign["cases"], supervisors):
        require(supervisor["plan_sha256"] == case["plan_sha256"] and supervisor["exit_code"] == 0
                and not supervisor["interrupted"], "wrong or incomplete run")
        require(end < supervisor["started_unix_ns"] < supervisor["ended_unix_ns"],
                "run predates preregistration or differs from frozen serial order")
        end = supervisor["ended_unix_ns"]


def run(root):
    campaign = check(root)
    require(not any((root/"runs").iterdir()), "campaign already started; do not retry or replace runs")
    for number, case in enumerate(campaign["cases"], 1):
        plan = root/"plans"/case["id"]
        print(f'{number}/{len(campaign["cases"])} START {case["id"]}', flush=True)
        command(plan/"tools/long_run.py", "run", "--plan", plan, "--output", root/"runs"/case["id"],
                log=root/"logs"/(case["id"]+".log"))
        summary = read(root/"runs"/case["id"]/"raw/summary.json")
        require(summary["stop_reason"] == ("duration-limit" if case["kind"] == "soak" else "transaction-limit"),
                "planned duration/workload not completed; retain evidence, do not admit")
        print(f'{number}/{len(campaign["cases"])} COMPLETE {case["id"]}: '
              f'{summary["completed_invocations"]} calls, {summary["elapsed_ns"]/1e9:.3f}s', flush=True)


def historical_id(campaign, case_id):
    # Every periodic cycle uses a directory named "campaign". Identify the
    # frozen content, not that basename; relocation must not change the ID.
    return "campaign-" + sha(encoded(campaign)) + "-" + case_id


def report(root, output):
    campaign = check(root)
    require(not output.exists() and not output.is_symlink() and not output.is_relative_to(root)
            and not root.is_relative_to(output), "report must be new and outside campaign")
    supervisors = [read(root/"runs"/c["id"]/"supervisor.json") for c in campaign["cases"]]
    validate_order(campaign, supervisors)
    history = deepcopy(campaign["history"])
    for record in history["records"]:
        if "missing_reason" in record: continue
        require(not any(output.is_relative_to(Path(record[key])) or Path(record[key]).is_relative_to(output)
                        for key in ("plan", "run")), "report cannot modify historical evidence")
        seal = campaign["history_seals"][record["id"]]
        require(file_sha(Path(record["plan"])/"checksums.json") == seal["plan"] and
                file_sha(Path(record["run"])/"supervisor.json") == seal["run"], "old baseline seal changed")
    output.mkdir(parents=True)
    (output/"tools").mkdir()
    for tool in TOOLS.glob("*.py"):
        shutil.copy2(tool, output/"tools"/tool.name)
    write_new(output/"generator.json", {"script_sha256":file_sha(Path(__file__)), "python":sys.version,
        "scope":"offline campaign report; semantic validators and mixed statistics use frozen plan tools"})
    mixed, activation, soaks = [], [], []
    for case in campaign["cases"]:
        plan, directory = root/"plans"/case["id"], root/"runs"/case["id"]
        # G5/G6 below also independently revalidates every original run.
        command(plan/"tools/long_run.py", "verify", "--plan", plan, "--output", directory)
        summary = read(directory/"raw/summary.json")
        require(summary["stop_reason"] == ("duration-limit" if case["kind"] == "soak" else "transaction-limit"), "incomplete planned work")
        if case["kind"] == "mixed": mixed += ["--plan-run", plan, directory]
        elif case["kind"] == "activation":
            dest = output/case["id"]
            command(plan/"tools/residency_report.py", "--plan", plan, "--run", directory, "--output", dest)
            observed = read(dest/"report.json")
            # Exactly one sample of each first-event role per independent ledger.
            roles = {}
            for group, values in observed["groups"].items():
                role = group.split(":")[0]
                if role in ("governance", "activation-first", "post-activation-first-normal"):
                    require(role not in roles and values["count"] == 1, "first event is not one independent sample")
                    roles[role] = values
            require(len(roles) == 3, "missing independent activation first event")
            activation.append({"id":case["id"], "budget":case["budget"], "repetition":case["repetition"],
                "roles":roles, "activation":observed["activation"], "cache":observed["cache"]})
        else:
            soaks.append({"id":case["id"], "elapsed_ns":summary["elapsed_ns"],
                "calls":summary["completed_invocations"], "peak_rss_kib":summary["peak_sampled_process_rss_kib"],
                "history_counts":summary["history_counts"], "tail_admitted":False})
        # A periodic campaign must append without colliding with earlier case
        # names; never rename or overwrite the original history records.
        identity = historical_id(campaign, case["id"])
        require(identity not in {r["id"] for r in history["records"]}, "duplicate historical campaign ID")
        history["records"].append({"id":identity, "plan":str(plan), "run":str(directory)})
    tool_plan = root/"plans"/campaign["cases"][0]["id"]
    command(tool_plan/"tools/long_run_report.py", *mixed, "--output", output/"mixed")
    write_new(output/"activation-repetitions.json", {"independent_runs_per_budget":campaign["repetitions"],
        "samples":activation, "p95":None, "p99":None,
        "tail_status":"UNAVAILABLE: one first-event sample per independent run, insufficient samples/windows",
        "pending":campaign["pending"], "science_pass":False})
    write_new(output/"soaks.json", {"runs":soaks, "scope":"fixed-duration separate ledgers; not repeated-tail population or leak-free proof"})
    write_new(output/"history-input.json", history)
    command(TOOLS/"lifecycle_history.py", "--manifest", output/"history-input.json", "--output", output/"g5-g6")
    write_new(output/"campaign.json", campaign)
    write_new(output/"checksums.json", {str(p.relative_to(output)):file_sha(p) for p in sorted(output.rglob("*")) if p.is_file()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("prepare")
    for name in ("build", "directory", "history"): p.add_argument("--"+name, type=Path, required=True)
    p.add_argument("--cpu", type=int, required=True)
    p.add_argument("--repetitions", type=int, default=7)
    p.add_argument("--transactions", type=int, default=10000)
    p.add_argument("--soak-ms", type=int, default=900000)
    for name in ("run", "report"):
        p = sub.add_parser(name); p.add_argument("--directory", type=Path, required=True)
        if name == "report": p.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare": prepare(args)
        elif args.command == "run": run(args.directory.resolve())
        else: report(args.directory.resolve(), args.output.resolve())
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"phase4 campaign: {error}\n")


if __name__ == "__main__": main()
