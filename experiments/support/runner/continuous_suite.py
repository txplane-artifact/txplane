#!/usr/bin/env python3
"""Freeze daily or periodic regression jobs; no silent skips or baseline promotion.

Daily selects representatives from all six perf plans. Periodic runs all cells
and a fresh phase-4 campaign. Both require an explicit fixed version baseline.
"""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from t6_scan import ROOT, read, require, write_new
from t6_build import check_build
from long_run import file_sha
from noise_admission import METHOD, validate_policy
from stage_matrix import BATCHES
from daily_selection import CELLS, VERSION, selected_plan
from execution_protocol import require_software_workflow
import regression_gate

TOOLS = Path(__file__).resolve().parent


def build_identity(record):
    return {key: record[key] for key in
            ("source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")}


def check_sampling(plan, profile):
    from main import profile_config
    frozen = profile_config(profile)
    expected = {(c["id"], seed, repetition) for c in plan["cells"]
                for seed in frozen["seeds"] for repetition in range(frozen["repetitions"])}
    actual = [(s["cell_id"], s["seed"], s["repetition"]) for s in plan["schedule"]]
    require(expected and set(actual) == expected and len(actual) == len(expected),
            "build sampling schedule differs from profile; no omitted/duplicated cells")


def phase4_identity(root, expected):
    from phase4_campaign import check
    campaign = check(root)
    require(campaign["cases"], "empty phase4 campaign")
    require(not any((root/"runs").iterdir()), "phase4 must be fresh, not a historical completed campaign")
    for case in campaign["cases"]:
        from long_run import check_plan
        plan = root/"plans"/case["id"]
        check_plan(plan)
        require(build_identity(read(plan/"recorded-build.json")) == expected,
                "phase4 and periodic builds differ")
    return campaign


def required(tier):
    require(tier in ("daily", "periodic"), "unknown suite tier")
    return ["application", "normal", "sensitive", "shape", "scale", "t6"]


def stage_job(kind, build, prefix, mode, daily=False, reference=None):
    identity = kind + ("-aa" if mode == "reference-aa" else "-candidate")
    path = ROOT / "experiments/results/E06/perf" / (prefix + "-" + identity)
    argv = [sys.executable, "-B", str(TOOLS / "stage_experiment.py"), "run", "--build", str(build),
            "--output", str(path), "--comparison", mode]
    if reference is not None:
        argv += ["--noise-reference", str(reference)]
    if daily:
        for cell in CELLS[kind]:
            argv += ["--cell", cell]
    return {"id": identity, "kind": kind, "comparison": mode, "argv": argv, "run": str(path)}


def aggregate_admission(version, matrix, application, extensions=None):
    statuses = (version, matrix, application, *(extensions or {}).values())
    if "REGRESSION" in statuses:
        return "REGRESSION"
    if version != regression_gate.PASS or matrix != "ENGINEERING_MATRIX_NO_REGRESSION" or application != "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE":
        return "NOT_ADMITTED"
    if any(v != "SCOPED_NO_REGRESSION" for v in (extensions or {}).values()):
        return "NOT_ADMITTED"
    return "ENGINEERING_CONTINUOUS_NO_REGRESSION"


def prepare(args):
    out = args.directory.resolve()
    require(not out.exists() and not args.directory.is_symlink(), "suite directory must be new")
    require(re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", args.prefix), "safe unique run prefix required")
    require(getattr(args, "baseline", None) is not None, "explicit fixed historical --baseline required")
    baseline_path = args.baseline.resolve()
    baseline = regression_gate.check(read(baseline_path))
    for batch in baseline["batches"].values():
        validate_policy(batch["noise"])
    require(baseline["created_unix_ns"] < time.time_ns(), "invalid baseline chronology")
    bindings = {}
    for item in args.build:
        key, path = item.split("=", 1)
        require(key not in bindings, "duplicate build")
        bindings[key] = Path(path).resolve()
    require(set(bindings) == set(required(args.tier)), "missing/extra suite builds; no implicit skips")
    profile = "perf"
    jobs, identities = [], []
    from t6_experiment import host_environment
    environment = host_environment()
    for kind, path in bindings.items():
        build = check_build(path)
        require_software_workflow(build, "daily/periodic formal-loop suite")
        regression_gate.compatible_build(kind, path, build, baseline, environment)
        identities.append(build_identity(build))
        sources = read(path/"source-files.json")
        require(all(sources.get("experiments/support/runner/"+p.name) == file_sha(p)
                    for p in TOOLS.glob("*.py")), "suite tools changed after build")
        require(build["workload"] == kind, "wrong workload build")
        require(not out.is_relative_to(path), "do not write into builds")
        check_sampling(read(path/"handoff/plan.json"), profile)
        if args.tier == "daily" and kind != "application":
            job = stage_job(kind, path, args.prefix, "reference-aa", daily=True)
            jobs.append({**job, "id": kind, "build": str(path), "build_sha256": file_sha(path/"build.json")})
            continue
        case = {"application": "E06-APPLICATION", "normal": "E06-MATRIX", "sensitive": "E06-SENSITIVE",
                "shape": "E06-STAGES", "scale": "E06-STAGES", "t6": "E03-DOMAIN"}[kind]
        run_id = args.prefix+"-"+kind
        argv = [sys.executable, "-B", str(TOOLS/"main.py"), "all", "E03" if kind == "t6" else "E06",
                "--case", case, "--profile", profile, "--run-id", run_id,
                "--t6-build" if kind == "t6" else "--stage-build" if kind in ("shape", "scale") else "--workload-build", str(path)]
        if kind in ("shape", "scale"):
            argv += ["--stage-comparison", "reference-aa"]
        if kind == "t6":
            require(args.t6_pilot is not None, "full periodic T6 requires a validated same-build pilot")
            argv += ["--t6-pilot-run", str(args.t6_pilot.resolve())]
        jobs.append({"id": kind, "argv": argv, "build": str(path), "build_sha256": file_sha(path/"build.json"),
                     "run": str(ROOT/"experiments/results"/("E03" if kind == "t6" else "E06")/profile/run_id)})
    require(all(value == identities[0] for value in identities), "mixed source/driver/Kernel builds in suite")
    matrix_jobs, matrix_runs, candidate_runs = [], {}, {}
    for kind in BATCHES:
        # Daily and existing shape/scale jobs already produce reference-aa.
        if args.tier == "daily" or kind in ("shape", "scale"):
            aa = next(job for job in jobs if job["id"] == kind)
        else:
            aa = stage_job(kind, bindings[kind], args.prefix, "reference-aa")
            matrix_jobs.append(aa)
        matrix_runs[kind] = {"reference-aa": aa["run"]}
    # All five A/A runs finish before any candidate starts.
    for kind in BATCHES:
        job = stage_job(kind, bindings[kind], args.prefix, "formal-loop", args.tier == "daily",
                        matrix_runs[kind]["reference-aa"])
        matrix_jobs.append(job)
        matrix_runs[kind]["formal-loop"] = job["run"]
        candidate_runs[kind] = job["run"]
    candidate_runs["application"] = next(j["run"] for j in jobs if j["id"] == "application")
    if args.tier == "periodic":
        require(args.phase4 is not None, "periodic suite requires frozen long-run campaign")
        phase4_identity(args.phase4.resolve(), identities[0])
    out.mkdir(parents=True)
    shutil.copytree(TOOLS, out/"tools", ignore=shutil.ignore_patterns("__pycache__", "tests"))
    # Rewrite only the entry script to the frozen copy; main discovers repo
    # root from its ancestry and checks all tools against each recorded build.
    for job in jobs + matrix_jobs:
        job["argv"][2] = str(out/"tools"/Path(job["argv"][2]).name)
    plan = {"schema": "txplane.continuous-suite.v1", "tier": args.tier, "profile": profile,
            "created_unix_ns": time.time_ns(), "prefix": args.prefix, "jobs": jobs,
            "matrix_jobs": matrix_jobs, "matrix_runs": matrix_runs, "candidate_runs": candidate_runs,
            "daily_selection": VERSION if args.tier == "daily" else None,
            "step_timeout_seconds": args.step_timeout_seconds,
            "baseline": str(baseline_path), "baseline_sha256": file_sha(baseline_path),
            "build_identity": identities[0],
            "arrival_build": str(bindings["application"]), "phase4": str(args.phase4.resolve()) if args.phase4 else None,
            "phase4_seal": file_sha(args.phase4.resolve()/"campaign-seal.json") if args.phase4 else None,
            "noise_policy": str(args.noise_policy.resolve()) if args.noise_policy else None,
            "noise_policy_sha256": file_sha(args.noise_policy) if args.noise_policy else None,
            "policy": {"semantic": "all planned cells and raw checksums required; unexpected rejection fails",
                "missing": "INCOMPLETE, never PASS", "noise": METHOD,
                "performance_admission": "fixed historical version/resources AND five-batch pre-candidate A/A admission",
                "tail": "existing per-stratum sample/repeat/stability gates; no averaged p99",
                "resources": "profile CPU pinning/timeouts; RAM/disk profile declarations are not cgroup enforcement; phase4 enforces its frozen stops",
                "baseline": "explicit immutable history only; no automatic promotion",
                "retry": "stop on failure; preserve attempt; no best-run replacement"}}
    write_new(out/"suite.json", plan)
    write_new(out/"seal.json", {"plan": file_sha(out/"suite.json"),
        "tools": {p.name: file_sha(p) for p in (out/"tools").glob("*.py")}})


def run(root):
    plan, seal = read(root/"suite.json"), read(root/"seal.json")
    require(file_sha(root/"suite.json") == seal["plan"] and
            {p.name: file_sha(p) for p in (root/"tools").glob("*.py")} == seal["tools"], "suite modified")
    require(not (root/"started.json").exists(), "suite already attempted; preserve it and use a new plan")
    for job in plan["jobs"]:
        require(file_sha(Path(job["build"])/"build.json") == job["build_sha256"], "build changed")
        require(build_identity(check_build(Path(job["build"]))) == plan["build_identity"], "build identity changed")
        require(not Path(job["run"]).exists(), "run ID already used")
    if plan["phase4"]:
        phase4_identity(Path(plan["phase4"]), plan["build_identity"])
    require(file_sha(Path(plan["baseline"])) == plan["baseline_sha256"], "historical baseline changed")
    regression_gate.check(read(Path(plan["baseline"])))
    require(all(not Path(j["run"]).exists() for j in plan["matrix_jobs"]), "matrix run already exists")
    write_new(root/"started.json", {"unix_ns": time.time_ns()})
    results = []
    admission = {"status": "NOT_CALIBRATED"}
    matrix_status, version_status = "INCOMPLETE", "INCOMPLETE"
    extension_status = {name: "INCOMPLETE" for name in ("authorization", "market-observation")} if plan["phase4"] else {}
    def execute(identity, argv, admission_path=None):
        from process_budget import run as supervised
        with (root/(identity+".log")).open("x") as log:
            code, elapsed, outcome = supervised(argv, stdout=log, stderr=subprocess.STDOUT, cwd=ROOT,
                timeout=plan["step_timeout_seconds"])
        write_new(root/(identity+"-process.json"), {"exit_code": code, "elapsed_seconds": elapsed,
            "outcome": outcome, "timeout_seconds": plan["step_timeout_seconds"]})
        measured_regression = (code == 1 and admission_path is not None and admission_path.is_file()
                               and read(admission_path).get("status") == "REGRESSION")
        require((code == 0 or measured_regression) and outcome == "finished", "suite stopped at "+identity+": "+outcome+"; log retained")
    try:
        if plan["tier"] == "periodic":
            from stage_matrix import prepare as prepare_matrix
            prepare_matrix([Path(j["build"]) for j in plan["jobs"] if j["id"] in BATCHES], root/"matrix.json")
        for job in plan["jobs"]:
            execute(job["id"], job["argv"])
            if job["id"] in ("shape", "scale") or (plan["tier"] == "daily" and job["id"] != "application"):
                from stage_experiment import collect
                collect(Path(job["run"]))  # independently validates full paired matrix
                verdict = {"status": "MEASUREMENTS_VALIDATED"}
            else:
                verdict = read(Path(job["run"])/"derived/verification.json")
            require(verdict["status"] == "MEASUREMENTS_VALIDATED", "invalid measurements: "+job["id"])
            results.append({"id": job["id"], "status": verdict["status"], "run": job["run"]})
            if job["id"] == "application" and plan["noise_policy"]:
                from application_admission import admit
                policy = Path(plan["noise_policy"])
                require(file_sha(policy) == plan["noise_policy_sha256"], "noise policy changed")
                require(read(policy)["created_unix_ns"] < plan["created_unix_ns"], "noise policy must precede suite")
                admission = admit(policy, Path(job["run"]), root/"application-admission.json")
                # Preserve a complete periodic measurement even if the
                # performance gate rejects it. Never relabel that as PASS.
        for job in plan["matrix_jobs"]:
            execute(job["id"], job["argv"])
        if plan["tier"] == "periodic":
            from stage_matrix import report as matrix_report
            matrix = matrix_report(root/"matrix.json", [Path(p) for pair in plan["matrix_runs"].values() for p in pair.values()],
                                   root/"matrix-admission.json")
        else:
            from stage_experiment import collect
            from stage_matrix import evaluate, check_reference
            from stage_stats import analyze
            from t6_scan import sha
            batches = {}
            for kind, runs in plan["matrix_runs"].items():
                batches[kind] = {}
                for mode, path in runs.items():
                    path = Path(path)
                    meta, build, samples = collect(path)
                    require(build_identity(build) == plan["build_identity"], "daily candidate build mismatch")
                    selected = read(path/"config/selection.json")["plan"]
                    require(selected == selected_plan(kind, read(path/"config/build/handoff/plan.json")), "daily selection differs")
                    chart = analyze(samples, mode)
                    chart.update(source_run_id=meta["run_id"], source_checksums_sha256=sha((path/"checksums.json").read_bytes()))
                    batches[kind][mode] = chart
                check_reference(read(Path(runs["formal-loop"])/"config/noise-policy.json"), batches[kind]["reference-aa"])
            matrix = evaluate(batches)
            matrix["scope"] = "daily-representatives-v1 only; not the complete five-batch matrix"
            write_new(root/"matrix-admission.json", matrix)
        matrix_status = matrix["status"]
        require(file_sha(Path(plan["baseline"])) == plan["baseline_sha256"], "historical baseline changed")
        version = regression_gate.report(Path(plan["baseline"]), {k: Path(p) for k,p in plan["candidate_runs"].items()},
                                         root/"version-resource-admission.json", plan["tier"] == "daily")
        version_status = version["status"]
        # Daily uses the frozen historical application A/A; periodic additionally
        # retains its current-build application A/A check.
        if not plan["noise_policy"]:
            admission = {"status": "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE" if version_status == regression_gate.PASS else "REGRESSION"}
        results.append({"id": "continuous-gates", "matrix": matrix_status, "historical_version_resources": version_status})
        execute("arrival-prepare", [sys.executable, "-B", str(root/"tools/arrival_experiment.py"),
            "prepare", "--build", plan["arrival_build"], "--plan", str(root/"arrival-plan"), "--profile", plan["profile"]])
        execute("arrival-run", [sys.executable, "-B", str(root/"arrival-plan/tools/arrival_experiment.py"),
            "run", "--plan", str(root/"arrival-plan"), "--output", str(root/"arrival-run")])
        arrival_status = read(root/"arrival-run/report.json")["status"]
        require(arrival_status == "MEASUREMENTS_VALIDATED", "arrival validation failed")
        results.append({"id": "arrival", "status": arrival_status})
        execute("market-arrival-prepare", [sys.executable, "-B", str(root/"tools/arrival_experiment.py"),
            "prepare", "--build", plan["arrival_build"], "--plan", str(root/"market-arrival-plan"),
            "--profile", plan["profile"], "--workload", "market"])
        execute("market-arrival-run", [sys.executable, "-B", str(root/"market-arrival-plan/tools/arrival_experiment.py"),
            "run", "--plan", str(root/"market-arrival-plan"), "--output", str(root/"market-arrival-run")])
        require(read(root/"market-arrival-run/report.json")["status"] == "MEASUREMENTS_VALIDATED", "invalid market arrivals")
        results.append({"id": "market-arrival", "status": "MEASUREMENTS_VALIDATED", "scope": "single worker, existing three assets"})
        if plan["phase4"]:
            campaign = Path(plan["phase4"])
            normal = next(job["build"] for job in plan["jobs"] if job["id"] == "normal")
            budgets = regression_gate.check(read(Path(plan["baseline"])), revalidate=False)["resources"]
            for name, build in (("market-observation", plan["arrival_build"]), ("authorization", normal)):
                extension = root/(name+"-campaign")
                execute(name+"-campaign", [sys.executable, "-B", str(root/"tools/extension_admission.py"), "run",
                    "--kind", name, "--build", build, "--directory", str(extension),
                    "--receipt-growth-percent", str(budgets["receipt_regression_percent"]),
                    "--max-diagnostic-rss-kib", str(budgets["max_diagnostic_rss_kib"])], extension/"admission.json")
                extension_status[name] = read(extension/"admission.json")["status"]
                results.append({"id": name, **read(extension/"candidate/report.json"),
                                "performance_admission": extension_status[name]})
            execute("activation-replay", [sys.executable, "-B", str(root/"tools/activation_replay.py"),
                "--build", normal, "--output", str(root/"activation-replay")])
            results.append({"id": "activation-replay", **read(root/"activation-replay/report.json")})
            require(file_sha(campaign/"campaign-seal.json") == plan["phase4_seal"], "phase4 plan changed")
            execute("phase4", [sys.executable, "-B", str(root/"tools/phase4_campaign.py"), "run", "--directory", str(campaign)])
            report = root/"phase4-report"
            execute("phase4-report", [sys.executable, "-B", str(root/"tools/phase4_campaign.py"),
                "report", "--directory", str(campaign), "--output", str(report)])
            from phase5_delivery import sealed
            sealed(report)
            results.append({"id": "phase4", "status": "MEASUREMENTS_VALIDATED", "report": str(report),
                            "tail_scope": "see mixed and activation-repetitions reports; not blanket admission"})
            by_id = {job["id"]: job["run"] for job in plan["jobs"]}
            argv = [sys.executable, "-B", str(root/"tools/phase5_delivery.py"),
                "--application", by_id["application"], "--t6", by_id["t6"], "--phase4", str(report),
                "--arrival-plan", str(root/"arrival-plan"), "--arrival-run", str(root/"arrival-run"),
                "--output", str(root/"delivery")]
            if plan["noise_policy"]:
                argv += ["--noise-policy", plan["noise_policy"]]
            for name in ("authorization", "market-observation"):
                argv += ["--"+name+"-plan", str(root/(name+"-campaign/plan")),
                         "--"+name+"-run", str(root/(name+"-campaign/candidate")),
                         "--"+name+"-campaign", str(root/(name+"-campaign"))]
            execute("delivery", argv)
            results.append({"id": "delivery", "status": "GENERATED_AND_VALIDATED", "path": str(root/"delivery")})
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        write_new(root/"result.json", {"status": "REGRESSION" if admission["status"] == "REGRESSION" else "INCOMPLETE",
            "completed": results, "reason": str(error) or type(error).__name__,
            "business_status": "INCOMPLETE", "measurement_status": "INCOMPLETE",
            "performance_admission": aggregate_admission(version_status, matrix_status, admission["status"], extension_status)})
        raise
    from coverage_index import extension_rows, pending, load_extensions
    campaigns = {name: root/(name+"-campaign") for name in extension_status}
    extensions = load_extensions({name: (p/"plan", p/"candidate") for name, p in campaigns.items()}, campaigns)
    write_new(root/"coverage.json", {"schema": "txplane.delivery.coverage.v1", "build_identity": plan["build_identity"],
        "extensions": extension_rows(extensions), "pending": pending(extensions),
        "scope": "this suite only; extension admission is not implied by the historical six-batch gate"})
    write_new(root/"result.json", {"status": "MEASUREMENTS_VALIDATED", "completed": results,
                                  "build_identity": plan["build_identity"],
                                  "coverage": {"formal_workloads": [j["id"] for j in plan["jobs"]],
                                    "arrival": "update + market, one worker", "market_scale": "8/32 sequential swaps; periodic extension 1/4/16/64 existing wallets and retained records",
                                    "policy": "root/child builtin/allow/deny/escalation" if plan["phase4"] else "NOT_RUN",
                                    "activation": "SECURITY governance long-run; transaction-governed FUNCTION/Kernel first/steady sequence" if plan["phase4"] else "NOT_RUN",
                                    "historical_replay": "exact governance/business wire bytes from pre-governance snapshot" if plan["phase4"] else "NOT_RUN",
                                    "pending": pending(extensions)},
                                  "business_status": "VALIDATED", "measurement_status": "VALIDATED",
                                  "performance_scope": "fixed historical six-batch gate; five-batch candidates; periodic extensions service/receipt gate and market diagnostic RSS; authorization RSS and all tails excluded; daily representative-only",
                                  "performance_admission": aggregate_admission(version_status, matrix_status, admission["status"], extension_status),
                                  "extension_admission": extension_status,
                                  "matrix_admission": matrix_status, "version_resource_admission": version_status,
                                  "baseline_sha256": plan["baseline_sha256"], "baseline_promoted": False})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("prepare", "run"))
    p.add_argument("--directory", type=Path, required=True)
    p.add_argument("--tier", choices=("daily", "periodic"), default="daily")
    p.add_argument("--prefix", default="phase5-daily")
    p.add_argument("--build", action="append", default=[], help="workload=/absolute/recorded-build")
    p.add_argument("--t6-pilot", type=Path)
    p.add_argument("--phase4", type=Path)
    p.add_argument("--noise-policy", type=Path)
    p.add_argument("--baseline", type=Path, help="explicit frozen regression_gate baseline; distinct from G5/G6 history")
    p.add_argument("--step-timeout-seconds", type=int, default=86400, help="frozen outer deadline for each step, including phase4")
    a = p.parse_args()
    require(a.step_timeout_seconds > 0, "positive step timeout required")
    prepare(a) if a.command == "prepare" else run(a.directory.resolve())
    if a.command == "run" and read(a.directory.resolve()/"result.json")["performance_admission"] != "ENGINEERING_CONTINUOUS_NO_REGRESSION":
        raise SystemExit(1)
