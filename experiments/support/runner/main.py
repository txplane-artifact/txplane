#!/usr/bin/env python3
"""Stage-0 experiment lifecycle; scientific adapters are explicitly opt-in."""
from __future__ import annotations
from experiment_timing import timed
from experiment_profile import protocol_profile, public_profile

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
import uuid
from loop_artifacts import freeze as freeze_loop_artifacts, load_manifest as load_loop_manifest

try:
    import tomllib
except ModuleNotFoundError:
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        raise SystemExit("Python 3.11+ or tomli is required for experiments TOML.")

import e09_cases
from build_storage import tracked_patch
from workspace_paths import RELEASE_MAINTENANCE, experiment_status, require_root
from result_layout import RESULTS_RELATIVE, run_directory, batch_directory, batch_parent
ROOT = require_root(__file__)
sys.path.insert(0, str(ROOT / "scripts"))
EXP = ROOT / "experiments"
RESULTS = ROOT / RESULTS_RELATIVE
ACTIONS = ("list", "prepare", "run", "collect", "verify", "plot", "accept", "all")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")

LOOP_CASES = {"E08-LOOP-PAIR": ("loop_pair.py", "loop_pair_verify.py"),
              "E06-LOOP-COST": ("loop_cost.py", "loop_cost_verify.py")}
LOOP_WORKLOADS = {
    "steady": "experiments/workloads/opt003-fib-diagnostic.json",
    "redeploy": "experiments/workloads/opt003-fib-redeploy.json",
    "oog": "experiments/workloads/opt003-fib-oog.json",
    "cross-domain": "experiments/workloads/opt003-cross-domain.json",
    "reentry": "experiments/workloads/opt003-reentry.json",
    "reentry-32": "experiments/workloads/opt003-reentry-32.json",
    "fib-32": "experiments/workloads/opt003-fib-32.json",
    "loop-mix": "experiments/workloads/opt003-loop-mix.json",
    "object-effects": "experiments/workloads/opt003-object-effects.json",
    "object-effects-security": "experiments/workloads/opt003-object-effects-security.json",
    "object-bulk": "experiments/workloads/opt003-object-bulk.json",
}

class Invalid(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


def now():
    return datetime.now(timezone.utc).isoformat()


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")
    temporary.replace(path)


def read(path):
    return json.loads(path.read_text())


def toml(path):
    with path.open("rb") as source:
        return tomllib.load(source)


def contained(base, relative):
    path = (base / relative).resolve()
    require(path.is_relative_to(base.resolve()), f"path outside {base}: {relative}")
    return path


def git(*args):
    result = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=True)
    return result.stdout


def source_identity():
    changes = experiment_status(ROOT, nul=True)
    tracked = git("diff", "--name-only", "--no-ext-diff", "--no-renames", "-z", "HEAD").split(b"\0")
    paths = [os.fsdecode(name) for name in tracked if name and os.fsdecode(name) not in RELEASE_MAINTENANCE]
    extra = {}
    for row in changes.split(b"\0"):
        if row.startswith(b"?? "):
            name = os.fsdecode(row[3:])
            path = ROOT / name
            if path.is_file() and not path.is_symlink():
                extra[name] = digest(path)
    return {
        "commit": git("rev-parse", "HEAD").decode().strip(),
        "dirty": bool(changes),
        "status_sha256": digest_bytes(changes),
        "diff_sha256": digest_bytes(tracked_patch(ROOT, paths)),
        "untracked_sha256": digest_bytes(encoded(extra)),
    }


def registries():
    registry = toml(EXP / "manifests/experiments.toml")
    require(registry.get("schema_version") == 1, "unsupported experiment schema")
    experiments = registry["experiments"]
    require([e["id"] for e in experiments] == [f"E{i:02}" for i in range(1, 11)], "expected ordered E01–E10 registry")
    shared = {}
    for name in ("claims", "evidence", "techniques", "scores"):
        # JSON is used intentionally: it is a portable subset of YAML 1.2.
        shared[name] = read(EXP / f"manifests/{name}.yaml")
        require(shared[name].get("schema_version") == 1, f"unsupported {name} schema")
    claim_ids = {c["id"] for c in shared["claims"]["claims"]}
    evidence_ids = {e["id"] for e in shared["evidence"]["evidence"]}
    seen = set()
    for e in experiments:
        directory = contained(EXP, e["directory"])
        defaults = toml(directory / "experiment.toml")
        if e.get("cases_from") == "experiment.toml":
            require("cases" not in e and defaults["role"] == e["role"], "conflicting experiment registry")
            e["cases"] = defaults["cases"]
        require(defaults["id"] == e["id"] and defaults["cases"] == e["cases"], f"registry drift: {e['id']}")
        e["case_configs"] = []
        for name in e["cases"]:
            case = toml(contained(directory, name))
            for key in ("schema_version", "id", "status", "primary_claim", "claim_role", "claims_supported",
                        "claims_not_supported", "required_evidence", "evidence_kinds", "run_kind", "fixture_kind",
                        "profiles", "research_question", "independent_variables", "controls", "baseline",
                        "semantic_equivalence", "oracle", "expected_trend", "falsifier", "known_failure",
                        "downscale_validity", "command"):
                require(key in case, f"{name}: missing {key}")
            require(case["schema_version"] == 1 and ID.fullmatch(case["id"]), f"invalid case schema/id: {name}")
            require(case["id"].startswith(e["id"] + "-") and case["id"] not in seen, f"duplicate/mismatched case: {case['id']}")
            seen.add(case["id"])
            require(case["status"] in ("ready", "planned", "conditional"), f"invalid status: {name}")
            require(case["claim_role"] in ("claim", "gate_only", "background"), f"invalid claim role: {name}")
            if case["claim_role"] == "claim":
                require(case["primary_claim"] in claim_ids and case["required_evidence"], f"missing claim/evidence: {name}")
            else:
                require(not case["primary_claim"], f"gate/background must not advertise a primary claim: {name}")
            require(set(case["required_evidence"]) <= evidence_ids, f"unknown evidence: {name}")
            require(set(case["claims_supported"]) <= claim_ids, f"unknown supported claim: {name}")
            require(case["run_kind"] in ("fixture-only", "partial-real", "production-real"), f"invalid run_kind: {name}")
            require(case["fixture_kind"] in ("synthetic", "hand-assembled", "real-guest", "production-deploy"), f"invalid fixture_kind: {name}")
            require(case["semantic_equivalence"] in ("full", "partial", "none", "not-applicable"), f"invalid equivalence: {name}")
            if "ablation" in case["evidence_kinds"]:
                require(len(case["independent_variables"]) <= 1, f"multiple causal variables: {name}")
            if case["status"] == "ready":
                require(case["command"] and case.get("oracle_command") and case.get("inputs"), f"ready case lacks executable contract: {name}")
            for key in ("command", "oracle_command"):
                require(isinstance(case.get(key, []), list) and all(isinstance(x, str) for x in case.get(key, [])), f"{key} must be argv: {name}")
            case["manifest_path"] = str(contained(directory, name).relative_to(ROOT))
            e["case_configs"].append(case)
    return experiments


def profile_config(name):
    name = protocol_profile(name)
    require(ID.fullmatch(name), "invalid profile name")
    profile = toml(contained(EXP / "profiles", name + ".toml"))
    require(profile.get("schema_version") == 1 and profile.get("name") == name, "profile schema/name mismatch")
    for key in ("repetitions", "timeout_seconds", "cpus", "memory_mb", "disk_mb"):
        require(type(profile.get(key)) is int and profile[key] > 0, f"invalid profile {key}")
    require(type(profile.get("warmup")) is int and profile["warmup"] >= 0, "invalid warmup")
    require(profile.get("seeds") and all(type(s) is int for s in profile["seeds"]), "invalid seeds")
    require(len(set(profile["seeds"])) == len(profile["seeds"]), "duplicate seeds")
    require(profile.get("mode") in ("trace", "measure", "both"), "invalid mode")
    require(profile.get("probe_mode") in ("off", "count", "trace"), "invalid probe mode")
    require(profile.get("TraceLevel") in ("EFFECT", "LINEAGE"), "invalid TraceLevel")
    return profile


def resolved(e, case, profile, loop_manifest=None, loop_workload="steady"):
    from science_acceptance import semantic_profile
    profile = semantic_profile(e['id'], case['id'], profile)
    if e['id'] == 'E07' and profile['name'] == 'paper' and 'paper_command' in case:
        case = dict(case, command=case['paper_command'], oracle_command=case['paper_oracle_command'])
    if e["id"] == "E01":
        profile = dict(profile, mode="trace", probe_mode="trace", timeout_seconds=max(profile["timeout_seconds"], 300), memory_mb=4096, disk_mb=32768,
                       build_budget={"cpus":4,"memory_mb":8192,"disk_mb":8192,"timeout_seconds":1800})
    if case["id"] in LOOP_CASES:
        case = dict(case)
        workload_path = LOOP_WORKLOADS[loop_workload]
        case["command"] = [*case["command"][:-1], workload_path]
        case["oracle_command"] = [*case["oracle_command"][:-1], workload_path]
        case["inputs"] = [workload_path]
    inputs = set(case.get("inputs", []))
    if e["id"] == "E01":
        inputs.update(("scripts/build_tools/check-build-toolchains.py", "kernel/Makefile",
                       "contract-examples/txplane_foundation_acceptance/module_artifacts.mk"))
        for directory in (EXP / "workloads/w-transaction-v2", EXP / "support/transaction-driver"):
            inputs.update(str(p.relative_to(ROOT)) for p in directory.rglob("*") if p.is_file()
                          and not {"target", "out"}.intersection(p.relative_to(directory).parts))
    if case.get("contract") in ({"E08-W-SMOKE-v1"} | e09_cases.CONTRACTS):
        profile = dict(profile, timeout_seconds=max(profile["timeout_seconds"], 300),
                       memory_mb=4096, disk_mb=32768)
        if e["id"] == "E09":
            inputs.update(str(p.relative_to(ROOT)) for p in e09_cases.sources(ROOT, case["id"]))
        else:
            directory = EXP / "workloads/w-smoke-v1"
            inputs.update(str(p.relative_to(ROOT)) for p in directory.rglob("*") if p.is_file()
                          and not {"out", "target", "__pycache__"}.intersection(p.relative_to(directory).parts))
    if e["id"] == "E08" and case["id"] == "E08-F":
        from e08_mwe import RECONSTRUCTION_BUDGET
        profile = dict(profile, timeout_seconds=max(profile["timeout_seconds"], RECONSTRUCTION_BUDGET["total_timeout_seconds"]),
                       cpus=RECONSTRUCTION_BUDGET["cpus"], memory_mb=RECONSTRUCTION_BUDGET["memory_mb"],
                       disk_mb=RECONSTRUCTION_BUDGET["disk_mb"], reconstruction_budget=dict(RECONSTRUCTION_BUDGET))
    if e["id"] == "E09":
        inputs.update(e09_cases.catalog_files())
        adapter = EXP / "e09-application" / "adapter" / "src"
        inputs.update(str(path.relative_to(ROOT)) for path in adapter.rglob("*.rs"))
    inputs.add(case["manifest_path"])
    inputs.add(f"experiments/{e['directory']}/experiment.toml")
    inputs.add(f"experiments/profiles/{profile['name']}.toml")
    inputs.update(("Cargo.lock", "rust-toolchain.toml", "experiments/requirements.txt"))
    inputs.update(str(p.relative_to(ROOT)) for p in (EXP / "manifests").iterdir()
                  if p.is_file() and p.suffix in {".yaml", ".yml", ".toml", ".json", ".py"})
    inputs.update(str(p.relative_to(ROOT)) for p in (EXP / "support").rglob("*.py"))
    for command in (case["command"], case.get("oracle_command", [])):
        inputs.update(arg for arg in command if arg != "{python}" and (ROOT / arg).is_file())
    hashes = {}
    for name in sorted(inputs):
        path = contained(ROOT, name)
        require("target" not in path.relative_to(ROOT).parts, f"target/ is not an evidence input: {name}")
        hashes[name] = digest(path) if path.is_file() else None
    config = {"schema_version": 1, "experiment_id": e["id"], "case": case, "profile": profile,
              "input_sha256": hashes, "TraceLevel": profile["TraceLevel"], "abi_trace_level": profile["TraceLevel"]}
    if case.get("workload_id") == "W-T6-SCAN":
        from t6_scan import plan
        # The shared chain builder uses LINEAGE. Record the effective value,
        # never label this production path with the generic EFFECT default.
        config["profile"] = {**profile, "TraceLevel": "LINEAGE"}
        config["TraceLevel"] = config["abi_trace_level"] = "LINEAGE"
        try:
            config["workload_plan"] = plan(profile, EXP / "workloads/t6-scan/v1")
        except ValueError as error:
            # Discovery must still list unsupported profiles, never silently
            # reinterpret outer process warmup as a hot transaction sequence.
            config["workload_plan_error"] = str(error)
    elif case.get("workload_id") == "OPT004-APPLICATION-V3":
        config["profile"] = {**profile, "TraceLevel": "LINEAGE"}
        config["TraceLevel"] = config["abi_trace_level"] = "LINEAGE"
        from application_workloads import plan
        try:
            config["workload_plan"] = plan(profile)
        except ValueError as error:
            config["workload_plan_error"] = str(error)
    elif case.get("workload_id") == "OPT004-SENSITIVE-V1":
        config["profile"] = {**profile, "TraceLevel": "LINEAGE"}
        config["TraceLevel"] = config["abi_trace_level"] = "LINEAGE"
        from sensitive_workloads import plan
        try:
            config["workload_plan"] = plan(profile, EXP / "workloads/sensitive/v1")
        except ValueError as error:
            config["workload_plan_error"] = str(error)
    elif case.get("workload_id") == "OPT004-NORMAL-V1":
        config["profile"] = {**profile, "TraceLevel": "LINEAGE"}
        config["TraceLevel"] = config["abi_trace_level"] = "LINEAGE"
        from normal_workloads import plan
        try:
            config["workload_plan"] = plan(profile, EXP / "workloads/normal/v1")
        except ValueError as error:
            config["workload_plan_error"] = str(error)
    if "workload_plan" in config:
        from execution_protocol import preview
        config["execution_protocol"] = preview()
    if case["id"] in LOOP_CASES:
        config["loop_artifact_manifest"] = loop_manifest
        config["loop_workload"] = loop_workload
        if case["id"] == "E06-LOOP-COST":
            config["loop_measurement"] = {"cpu": 0, "warmup_per_variant": 5, "pairs": 7,
                "order": "alternating-R-O-O-R", "semantic_probe": False,
                "initialization": "fresh-process-each-attempt",
                "window": "supervised-process-wall-clock-including-output"}
    return config


def executable(config):
    case, profile = config["case"], config["profile"]
    if config["experiment_id"] == "E05":
        raise Invalid("E05 requires its sealed composition/evolution adapter")
    if case.get("workload_id") == "OPT004-APPLICATION-V3":
        raise Invalid("OPT004-APPLICATION-V3 requires the recorded --workload-build adapter")
    if case.get("workload_id") == "OPT004-SENSITIVE-V1":
        raise Invalid("OPT004-SENSITIVE-V1 requires the recorded --workload-build adapter; failure smoke is not a failure-cost benchmark")
    if case.get("workload_id") == "OPT004-NORMAL-V1":
        raise Invalid("OPT004-NORMAL-V1 requires the recorded --workload-build adapter; business observations are not performance samples")
    if case.get("workload_id") == "W-T6-SCAN":
        # Explicit capability gate, also if somebody merely flips status=ready.
        # Real execution belongs to the specialized recorded-build adapter,
        # not this generic fixture-command path.
        raise Invalid("W-T6-SCAN requires the t6-sequence-v2 adapter and a recorded --t6-build; artifact handoff alone is not a performance run")
    require(case["status"] == "ready", f"{case['id']} is {case['status']}; no experiment executed")
    require(profile["name"] in case["profiles"], f"{case['id']} is not enabled for {profile['name']}")
    require(all(config["input_sha256"].values()), f"missing input: {[k for k,v in config['input_sha256'].items() if v is None]}")
    if config["experiment_id"] == "E01":
        directory = "e01-functional"
        role = "gate_only"
        require(case.get("contract") == "design-20260921" and case["claim_role"] == role and
                case["run_kind"] == "production-real" and case["fixture_kind"] == "production-deploy", "incomplete real experiment contract")
        require(case["oracle_command"] == ["{python}", f"experiments/{directory}/oracle.py"], "independent oracle missing")
        require(case["command"] == ["{python}", "experiments/support/runner/real_execute.py"], "real adapter missing")
        if profile["name"] == "paper":
            expected = ([0,1,2],1,0) if profile.get('semantic_sampling')=='finite-matrix-v1' else ([0,1,2],30,5)
            require((profile["seeds"], profile["repetitions"], profile["warmup"]) == expected,
                    "E01 finite semantic population differs from the frozen protocol")
        return
    if case.get("contract") == "E08-W-SMOKE-v1":
        require(config["experiment_id"] == "E08" and case["id"] in ("E08-A", "E08-B", "E08-C", "E08-D", "E08-E", "E08-F"), "unknown E08 native case")
        if profile['name']=='paper':
            seeds=[0] if case['id']=='E08-F' else [0,1,2]
            require(profile.get('semantic_sampling')=='finite-matrix-v1' and
                    (profile['seeds'],profile['repetitions'],profile['warmup'])==(seeds,1,0),
                    'E08 paper requires the complete finite semantic population')
        else:
            require(profile["name"] in ("quick", "debug") and not profile["paper_candidate"], "invalid E08 profile flags")
        require(case["run_kind"] == "production-real" and case["fixture_kind"] == "production-deploy", "E08 requires real deployed W-SMOKE")
        adapter, oracle = ("e08_rebuild.py", "e08_archive_oracle.py") if case["id"] == "E08-F" else ("e08_adapter.py", "e08_oracle.py")
        require(case["command"] == ["{python}", "experiments/support/runner/" + adapter] and
                case["oracle_command"] == ["{python}", "experiments/support/runner/" + oracle], "E08 frozen adapter/oracle required")
        return
    if case.get("contract") in e09_cases.CONTRACTS:
        require(config["experiment_id"] == "E09" and case["id"] in e09_cases.NAMES and case["contract"] == e09_cases.CATALOG[case["id"]]["contract"], "unknown application")
        # Paper is accepted only when checking a sealed historical config.
        # Current manifests and request validation no longer create R09 batches.
        modes = ("quick", "debug", "paper") if case["id"] in e09_cases.SEQUENCE_CASES else ("quick", "debug")
        require(profile["name"] in modes, "E09 profile is outside the registered case scope")
        require(profile["paper_candidate"] == (profile["name"] == "paper"), "E09 sampling scope and paper flag differ")
        if profile["name"] == "paper":
            require((profile["seeds"],profile["repetitions"],profile["warmup"]) == (list(range(10)),1,0), "E09 requires ten independent 1+2+100 blocks")
        require(case["claim_role"] == "background" and case["run_kind"] == "production-real" and
                case["fixture_kind"] == "production-deploy", "E09 business admission")
        require(case["command"] == ["{python}", "experiments/support/runner/e09_adapter.py"] and
                case["oracle_command"] == ["{python}", "experiments/support/runner/e09_oracle.py"], "E09 frozen adapter/oracle required")
        return
    # Stage 0 deliberately cannot advertise scientific evidence or paper results.
    require(not profile["paper_candidate"], "paper execution not admitted: scientific adapters and independent oracles pending")
    require(case["claim_role"] == "gate_only", "The scientific claims have not yet been admitted")
    if case["id"] in LOOP_CASES:
        require(profile["name"] == "debug" and case["run_kind"] == "partial-real"
                and case["fixture_kind"] == "real-guest", "Real pairing is only available for admission debug diagnosis/descriptive statistics")
        require(config.get("loop_artifact_manifest") is not None, "For real pairing, it is necessary to declare the identity of artifacts using --loop-artifacts")
        workload_path = LOOP_WORKLOADS[config["loop_workload"]]
        adapter, oracle = LOOP_CASES[case["id"]]
        require(case["command"] == ["{python}", f"experiments/support/runner/{adapter}", "--artifacts", "{loop_artifacts}", "--workload", workload_path], "Unadmitted genuine paired adapter")
        require(case["oracle_command"] == ["{python}", f"experiments/support/runner/{oracle}", "--artifacts", "{loop_artifacts}", "--workload", workload_path], "Unadmitted genuine paired oracle")
    else:
        require(case["run_kind"] == "fixture-only", "Other real adapters have not been admitted yet")



def run_path(eid, profile, run_id):
    require(re.fullmatch(r"E(?:0[1-9]|10)", eid), "select one E ID for a saved run")
    return run_directory(RESULTS, eid, profile, run_id)


def run_g2(args):
    require(args.profile in ("quick", "paper"), "G2 supports quick or full")
    from e07_g2_scale_main import lifecycle
    return lifecycle(args, sys.modules[__name__])


def batch_path(eid, profile, batch_id):
    return batch_directory(RESULTS, eid, profile, batch_id)


def batch_root(eid, profile):
    return batch_parent(RESULTS, eid, profile)


def set_status(run, state, **fields):
    old = read(run / "status.json") if (run / "status.json").exists() else {}
    write(run / "status.json", {**old, "schema_version": 1, "state": state, "updated_at": now(), **fields})


def evidence_files(run):
    files = [run / name for name in ("run.json", "prepare.json", "stdout.log", "stderr.log")]
    for name in ("config", "raw", "events"):
        files.extend(p for p in (run / name).rglob("*") if p.is_file())
    return {str(p.relative_to(run)): digest(p) for p in sorted(files) if p.is_file()}


@timed('archive and seal')
def seal(run):
    write(run / "checksums.json", {"schema_version": 1, "files": evidence_files(run)})


def integrity(run, *, readonly=False):
    try:
        expected = read(run / "checksums.json")
        require(isinstance(expected, dict) and expected.get("schema_version") == 1 and
                expected.get("files") == evidence_files(run), f"checksum mismatch: {run}")
    except (OSError, ValueError):
        if not readonly:
            set_status(run, "infrastructure-fail", reason="evidence checksum verification failed")
        raise


def unchanged(run, previous):
    """Allow appended attempts, never bless mutations of already recorded bytes."""
    for name, checksum in previous.items():
        path = contained(run, name)
        require(path.is_file() and digest(path) == checksum, f"previous evidence changed: {name}")


@contextmanager
def locked(run):
    require(run.is_dir(), f"run does not exist: {run}")
    with (run / ".lock").open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Invalid(f"run is in use: {run}") from None
        yield


@timed('Prepare')
def prepare(config, identity, run_id=None):
    if config['experiment_id'] == 'E09' and config['profile']['name'] == 'paper':
        from e09_scope import RETIRED
        raise Invalid(RETIRED)
    executable(config)
    if config["experiment_id"] == "E01":
        require(config.get("real", {}).get("artifact_manifest_sha256"), "real experiment requires frozen batch artifacts")
    if config["case"].get("contract") in ({"E08-W-SMOKE-v1"} | e09_cases.CONTRACTS):
        require(config.get("e08" if config["experiment_id"] == "E08" else "e09", {}).get("artifact_manifest_sha256"), "native experiment requires batch-bound artifacts")
    if run_id is None:
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:12]
    run = run_path(config["experiment_id"], config["profile"]["name"], run_id)
    run.mkdir(parents=True, exist_ok=False)
    for directory in ("config/inputs", "events", "raw", "derived", "figures", "tables"):
        (run / directory).mkdir(parents=True, exist_ok=True)
    for name, checksum in config["input_sha256"].items():
        target = contained(run / "config/inputs", name)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(contained(ROOT, name), target)
        require(digest(target) == checksum, f"input changed during prepare: {name}")
    write(run / "config/effective.json", config)
    if config.get("loop_artifact_manifest") is not None:
        manifest_path = run / "config/loop-artifact-inputs.json"
        write(manifest_path, config["loop_artifact_manifest"])
        freeze_loop_artifacts(ROOT, manifest_path, run / "config/loop-artifacts")
    key = digest_bytes(encoded({"config": config, "source": identity}))
    metadata = {"schema_version": 1, "run_id": run_id, "created_at": now(), "source": identity,
                "execution_key": key, "experiment_id": config["experiment_id"], "case_id": config["case"]["id"],
                "profile": config["profile"]["name"], "command_line": sys.argv,
                "run_kind": config["case"]["run_kind"], "fixture_kind": config["case"]["fixture_kind"],
                "abi_trace_level": config["abi_trace_level"], "TraceLevel": config["TraceLevel"],
                "artifact_instance_digest": digest_bytes(encoded(config["input_sha256"])),
                "semantic_profile_digest": None, "guest_elf_sha256": None, "bpa_sha256": None,
                "module_sha256": None, "science_pass": False, "paper_candidate": False}
    write(run / "run.json", metadata)
    environment = {"platform": platform.platform(), "python": sys.version, "python_executable": sys.executable,
                   "cpu_count": os.cpu_count(), "affinity": sorted(os.sched_getaffinity(0)),
                   "rustc_path": shutil.which("rustc"), "cargo_path": shutil.which("cargo"),
                   "pmu": "not-collected", "kvm": "not-required", "environment_variables": "not-captured"}
    write(run / "prepare.json", {"schema_version": 1, "environment": environment,
                                  "resource_budget": config["profile"], "prepared_at": now()})
    (run / "stdout.log").write_text("")
    (run / "stderr.log").write_text("")
    set_status(run, "prepared", science_pass=False, paper_candidate=False)
    seal(run)
    write(EXP / "provenance" / config["experiment_id"] / config["profile"]["name"] / (run_id + ".json"),
          {"schema_version": 1, "run": str(run.relative_to(EXP)), "run_json_sha256": digest(run / "run.json")})
    return run


def frozen_command(run, command):
    result = []
    for arg in command:
        if arg == "{python}":
            result.append(sys.executable)
        elif arg == "{loop_artifacts}":
            result.append(str(run / "config/loop-artifacts"))
        else:
            copy = contained(run / "config/inputs", arg) if not Path(arg).is_absolute() else None
            result.append(str(copy) if copy is not None and copy.is_file() else arg)
    return result


def environment(run, sample, seed, iteration):
    env = os.environ.copy()
    env.update(TXPLANE_RUN_DIR=str(run), TXPLANE_SAMPLE_DIR=str(sample),
               TXPLANE_INPUT_DIR=str(run / "config/inputs"), TXPLANE_SEED=str(seed),
               TXPLANE_ITERATION=str(iteration), PYTHONDONTWRITEBYTECODE="1")
    return env


def invoke(command, env, stdout, stderr, timeout, cwd=None):
    from process_budget import run
    started = time.monotonic()
    pending_signal = None

    def interrupted(signum, _frame):
        nonlocal pending_signal
        # Log creation has no child handle yet. Remember cancellation without
        # interrupting context-manager entry, then let run supervise the tree.
        pending_signal = signum

    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        for sig in previous:
            signal.signal(sig, interrupted)
        with stdout.open("wb") as out, stderr.open("wb") as err:
            if pending_signal is not None:
                return None, time.monotonic() - started, "interrupted"
            code, _, outcome = run(command, timeout=timeout, cwd=cwd or ROOT,
                                   env=env, stdout=out, stderr=err,
                                   cancelled=lambda: pending_signal is not None)
        if pending_signal is not None:
            outcome = "interrupted"
        return code, time.monotonic() - started, outcome
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def samples(run):
    return [read(p) for p in sorted((run / "raw").glob("*/attempt.json"))]


@timed('execute')
def execute(run):
    integrity(run)
    config = read(run / "config/effective.json")
    case, profile = config["case"], config["profile"]
    state = read(run / "status.json")["state"]
    require(state in ("prepared", "interrupted", "running"), f"cannot run state {state}; use a new run-id")
    completed = {(s["seed"], s["iteration"]) for s in samples(run) if s["state"] == "executed"}
    set_status(run, "running")
    for seed in profile["seeds"]:
        for iteration in range(-profile["warmup"], profile["repetitions"]):
            if (seed, iteration) in completed:
                continue
            sample = run / "raw" / (f"s{seed}-i{iteration}-" + uuid.uuid4().hex[:8])
            sample.mkdir()
            record = {"schema_version": 1, "sample": str(sample.relative_to(run)), "seed": seed,
                      "iteration": iteration, "warmup": iteration < 0, "started_at": now(),
                      "command": frozen_command(run, case["command"])}
            previous = read(run / "checksums.json")["files"]
            try:
                code, elapsed, outcome = invoke(record["command"], environment(run, sample, seed, iteration),
                                                sample / "stdout.log", sample / "stderr.log", profile["timeout_seconds"])
                # Exit zero alone is never an oracle verdict.
                state = "executed" if outcome == "finished" and code == 0 and (sample / "result.json").is_file() else "infrastructure-fail"
                if outcome == "interrupted":
                    state = "interrupted"
                if outcome == "finished" and (sample / "result.json").is_file():
                    state = "executed"  # oracle decides whether a recorded business rejection is valid
                if config["experiment_id"] == "E01" and outcome == "finished" and code != 0:
                    state = "infrastructure-fail"  # a controlled VM fault is data, never a driver crash
                record.update(returncode=code, elapsed_seconds=elapsed, outcome=outcome, state=state)
            except OSError as exc:
                record.update(returncode=None, elapsed_seconds=None, outcome=str(exc), state="infrastructure-fail")
            record["ended_at"] = now()
            write(sample / "attempt.json", record)
            try:
                unchanged(run, previous)
            except Invalid:
                set_status(run, "infrastructure-fail", ended_at=now(), reason="previous evidence changed during adapter execution")
                raise
            seal(run)
            if record["state"] != "executed":
                set_status(run, record["state"], ended_at=now(), reason=record["outcome"])
                return False
    set_status(run, "executed", ended_at=now())
    return True


@timed('Data recalculation')
def collect(run):
    integrity(run)
    require(read(run / "status.json")["state"] in ("executed", "collected", "verified", "semantic-fail", "infrastructure-fail", "interrupted"), "run has no samples")
    rows = []
    config = read(run / "config/effective.json")
    for sample in samples(run):
        path = run / sample["sample"] / "result.json"
        value = None
        error = None
        if path.exists():
            try:
                value = read(path)
                require(value.get("schema_version") == 1, "raw schema_version must be 1")
                for key, expected in (("case_id", config["case"]["id"]), ("run_kind", config["case"]["run_kind"]),
                                      ("fixture_kind", config["case"]["fixture_kind"]), ("seed", sample["seed"]),
                                      ("iteration", sample["iteration"])):
                    require(value.get(key) == expected, f"raw {key} mismatch")
                require(isinstance(value.get("terminal_status"), str), "missing terminal_status")
            except (ValueError, AttributeError) as exc:
                error = str(exc)
        else:
            error = "missing result.json"
        if config["case"].get("contract") == "design-20260921":
            # Raw evidence already has an immutable archive. Reference it here
            # instead of retaining/pretty-printing a whole paper batch twice.
            rows.append({**sample, "raw_ref":str(path.relative_to(run)),
                         "raw_sha256":digest(path) if path.exists() else None,"schema_error":error})
        else:
            rows.append({**sample, "raw": value, "schema_error": error})
    write(run / "derived/samples.json", {"schema_version": 1, "samples": rows,
                                        "raw_checksums_sha256": digest(run / "checksums.json")})
    if read(run / "status.json")["state"] == "executed":
        set_status(run, "collected")
    return rows


@timed('Verify')
def verify(run):
    rows = collect(run)
    config = read(run / "config/effective.json")
    case, profile = config["case"], config["profile"]
    verdicts = []
    attempt_dir = run / "derived" / ("verification-" + uuid.uuid4().hex[:12])
    attempt_dir.mkdir()
    for n, row in enumerate(rows):
        if row["state"] == "interrupted":
            verdicts.append({"sample": row["sample"], "status": "interrupted", "reason": "retained partial attempt"})
            continue
        verdict = {"status": "infrastructure-fail", "reason": row["schema_error"] or row["state"]}
        if row["state"] == "executed" and not row["schema_error"] and ((config["experiment_id"] not in ("E01", "E09") and case.get("contract") != "E08-W-SMOKE-v1") or row["returncode"] == 0):
            out, err = attempt_dir / f"{n}.stdout.log", attempt_dir / f"{n}.stderr.log"
            try:
                code, _, outcome = invoke(frozen_command(run, case["oracle_command"]),
                                          environment(run, run / row["sample"], row["seed"], row["iteration"]), out, err, profile["timeout_seconds"])
                value = read(out)
                require(isinstance(value, dict), "oracle report must be a JSON object")
                require(value.get("schema_version") == 1 and value.get("status") in ("pass", "semantic-fail"), "invalid oracle report")
                require(outcome == "finished" and code == (0 if value["status"] == "pass" else 1), "oracle exit/report disagreement")
                if config["experiment_id"] == "E01":
                    requirements = value.get("requirements")
                    require(isinstance(requirements, list) and requirements, "missing E01 requirement judgments")
                    require((value["status"] == "pass") == all(v["status"] == "pass" for v in requirements), "E01 requirement/status disagreement")
                verdict = value
            except (OSError, ValueError) as exc:
                verdict = {"status": "infrastructure-fail", "reason": str(exc)}
        verdicts.append({**verdict, "sample": row["sample"]})
    integrity(run)  # oracles must not rewrite input or raw
    expected = {(s, i) for s in profile["seeds"] for i in range(-profile["warmup"], profile["repetitions"])}
    completed = {(r["seed"], r["iteration"]) for r, v in zip(rows, verdicts) if v["status"] == "pass"}
    failed = [v for v in verdicts if v["status"] not in ("pass", "interrupted")]
    successful_rows = [(r["seed"], r["iteration"]) for r, v in zip(rows, verdicts) if v["status"] == "pass"]
    recorded = [(r["seed"],r["iteration"]) for r in rows if r["state"]=="executed" and r["returncode"]==0 and not r["schema_error"]]
    passed = completed == expected and sum(v["status"] == "pass" for v in verdicts) == len(expected) and not failed
    state = "verified" if passed else ("semantic-fail" if any(v["status"] == "semantic-fail" for v in failed) else "infrastructure-fail")
    report = {"schema_version": 1, "status": state, "verdicts": verdicts, "science_pass": False,
              "paper_candidate": False, "expected_samples": len(expected), "complete_samples": len(completed),
              "measured_samples": sum(1 for _, i in successful_rows if i >= 0),
              "warmup_samples": sum(1 for _, i in successful_rows if i < 0),
              "sample_inventory_complete":set(recorded)==expected and len(recorded)==len(expected),
              "recorded_samples":len(recorded), "recorded_measured":sum(i>=0 for _,i in recorded),
              "recorded_warmup":sum(i<0 for _,i in recorded),
              "raw_checksums_sha256": digest(run / "checksums.json"), "samples_sha256": digest(run / "derived/samples.json")}
    write(run / "derived/verification.json", report)
    reason = {"E01":"design-based H0 case; aggregate required", "E02":"E02 comparison v2 only; no full C1 or transaction equivalence claim"}.get(config["experiment_id"], "scoped consistency gate; no scientific claim evaluated" if case.get("contract") == "E08-W-SMOKE-v1" else "fixture gate only; no scientific claim evaluated")
    set_status(run, state, verified_at=now(), reason=reason)
    return passed


@timed('Charts and reports')
def plot(run):
    integrity(run)
    report = read(run / "derived/verification.json")
    require(report["status"] == "verified", "plot requires independent verification")
    require(report["raw_checksums_sha256"] == digest(run / "checksums.json") and
            report["samples_sha256"] == digest(run / "derived/samples.json"), "derived lineage mismatch")
    metadata = read(run / "run.json")
    (run / "tables").mkdir(exist_ok=True)
    # The fixture has no measured TxPlane performance: generate a gate table, not a benchmark figure.
    table = "case_id\trun_kind\tverified_samples\tscience_pass\tpaper_candidate\n"
    table += f"{metadata['case_id']}\t{metadata['run_kind']}\t{report['complete_samples']}\tfalse\tfalse\n"
    (run / "tables/gate.tsv").write_text(table)
    lineage = {"schema_version": 1, "run_id": metadata["run_id"], "verification_sha256": digest(run / "derived/verification.json"),
               "samples_sha256": report["samples_sha256"], "table_sha256": digest(run / "tables/gate.tsv")}
    write(run / "tables/lineage.json", lineage)
    # Aggregate exports are replaceable indices. Per-run evidence remains authoritative.
    for kind, source in (("raw", "checksums.json"), ("derived", "derived/verification.json"), ("tables", "tables/lineage.json")):
        write(RESULTS / kind / metadata["experiment_id"] / metadata["profile"] / (metadata["run_id"] + ".json"), {"schema_version": 1,
              "source": str((run / source).relative_to(EXP)), "sha256": digest(run / source)})


def cli(argv=None, *, reviewer_entry=False):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["paper-figures"]:
        sys.path.insert(0, str(EXP / "support/plot"))
        from render_paper_figures import main as paper_figures_main
        return paper_figures_main(argv[1:])
    if argv[:2] == ["crossover", "E08"]:
        from e08_crossover import main as crossover_main
        return crossover_main(argv[2:])
    if argv[:2] == ["timing", "E09"]:
        from e09_timing import main as e09_timing_main
        return e09_timing_main(argv[2:])
    parser = argparse.ArgumentParser(description=__doc__,
        epilog="E09 service timing: ./experiments/run.sh timing E09 --help; "
               "E08 backend study: ./experiments/run.sh crossover E08 --help; "
               "Paper figures: ./experiments/run.sh paper-figures --help")
    from txplane_config.integration import project
    project_config = project(ROOT)
    parser.add_argument("--profile", type=public_profile, choices=("quick", "full", "debug", "stress", "perf"),
                        help="E10 defaults to full for new measurements; other targets use the project default")
    parser.add_argument("--dry-run", action="store_true")
    reuse = parser.add_mutually_exclusive_group()
    reuse.add_argument("--resume", action="store_true")
    reuse.add_argument("--skip-existing", action="store_true")
    reuse.add_argument("--overwrite", action="store_true", help="create a fresh run ID, never delete earlier results")
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("target", nargs="?", default="all")
    parser.add_argument("--case")
    parser.add_argument("--jobs", type=int, default=project_config["effective"]["build"]["parallelism"]["component_jobs"], help="E02/E04 isolated workers (1..4)")
    parser.add_argument("--run-id")
    parser.add_argument("--batch-id")
    parser.add_argument("--e07-g2-study", choices=("both","write-locality","full-read"),
                        help="registered G2 object transport studies (quick/full default: both)")
    parser.add_argument("--e07-g3-config", type=Path,
                        help="R04 G3 v4 formal sampling config (registered capacity endpoints, exact hashed admission)")
    parser.add_argument("--e07-g4-config", type=Path,
                        help="R05 Coin/SyntheticFunction sampling with resource coordination and raw admission")
    parser.add_argument("--e10-config", type=Path, help="explicit R10 source, resource-owner, PGO and admission configuration")
    parser.add_argument("--e07-r06-admission", type=Path, help="R06 full: same-source strict regression JSON")
    parser.add_argument("--r07-resource-owner", type=Path, help="R07 current E03 or finite E06 diagnostics")
    from domain_workloads import DEVELOPMENT_PROFILES
    parser.add_argument("--r07-scope", choices=tuple(DEVELOPMENT_PROFILES), help="R07 E03 development catalog")
    parser.add_argument("--r07-staged-build", action="store_true", help="prepare or consume an in-place E03/E06 build")
    parser.add_argument("--r07-diagnostic-build", type=Path, help="use sealed E06 artifacts for a new diagnostic batch")
    parser.add_argument("--study", choices=["E09-APP-FIT","E09-PGO-HOLDOUT"], help="E09 application study")
    parser.add_argument("--r07-strict", type=Path, help="R07 E03 full: same-source strict regression directory")
    parser.add_argument("--e07-r06-owner", type=Path,
                        help="R06 current-source development batch using the recorded shared resource owner")
    parser.add_argument("--e07-g7-admission", type=Path,
                        help="G7 combined admission directory required before full collection")
    parser.add_argument("--loop-artifacts", type=Path, help="Explicit hash artifact list for E08-LOOP-PAIR/E06-LOOP-COST")
    parser.add_argument("--loop-workload", choices=tuple(LOOP_WORKLOADS), help="Explicitly select the registered frozen semantic scenarios")
    parser.add_argument("--until", choices=[f"E{i:02}" for i in range(1, 11)])
    parser.add_argument("--additional-run-id", action="append", default=[],
                        help="additional E06-STAGES run IDs for one same-build acceptance archive")
    parser.add_argument("--t6-build", help="recorded T6 build bundle; never a mutable target binary")
    parser.add_argument("--workload-build", help="recorded normal/sensitive/application build bundle for one E06 workload case")
    parser.add_argument("--stage-build", help="recorded build for explicit E06-STAGES execution")
    parser.add_argument("--stage-comparison", choices=("probe", "probe-count", "probe-trace", "formal-loop", "static-validation", "reference-aa", "cold-rebuild", "direct-copy", "ipc-copy"), default="probe")
    parser.add_argument("--stage-noise-reference", help="completed independent same-build E06-STAGES reference-aa run directory")
    parser.add_argument("--e06-archive", help="new output directory for E06 acceptance/archive bundle")
    parser.add_argument("--e06-campaign", help="pre-run frozen E06 campaign for cross-workload acceptance")
    parser.add_argument("--e06-admission-level", choices=("formal", "engineering"), default="formal",
                        help="accept exit criterion; both admission levels remain in the archive")
    parser.add_argument("--stage-cell", action="append", default=[])
    t6_scope = parser.add_mutually_exclusive_group()
    t6_scope.add_argument("--t6-cell", help="one candidate cell plus its matched D1 baseline, e.g. d2-partial-c1-b4")
    t6_scope.add_argument("--t6-pilot-run", help="validated paired-cell run required before this new full-matrix run")
    parser.add_argument("--baseline-run", help="verified E03 run for a same-artifact Host version comparison")
    parser.add_argument("--domain-build", help="sealed E03 domain workload build bundle")
    parser.add_argument("--domain-pilot", help="completed same-build perf pilot required before full collection")
    parser.add_argument("--domain-workers", type=int, choices=range(1, 9), help="E03 independent CPU/LLC lanes; default automatic, at most eight")
    parser.add_argument("--domain-checkpoints", help="new E03 full runs use a single fixed checkpoint of 20 whole blocks")
    parser.add_argument("--domain-samples-per-block", "--domain-paper-samples", dest="domain_paper_samples", type=int, choices=(50, 100),
                        help="E03 full steady transactions per block, frozen before sampling (default 50)")
    parser.add_argument("--domain-cell", action="append", default=[], help="diagnostic subset; never full-matrix completion")
    args = parser.parse_args(argv)
    if args.profile is None:
        args.profile = project_config["values"]["experiments"]["default_profile"]
        if args.target == "E10":
            args.profile = "paper"
            if args.run_id and args.action in ("verify", "accept", "collect", "plot"):
                if (not run_path("E10", "paper", args.run_id).exists()
                        and run_path("E10", "quick", args.run_id).is_dir()):
                    args.profile = "quick"
    args.profile = protocol_profile(args.profile)
    # Explicit native selectors (--case, --batch-id, --run-id, etc.) retain
    # their stage-specific behavior. A bare public target collects and exports.
    flags = {word.split('=', 1)[0] for word in argv if word.startswith('-')}
    if reviewer_entry and args.action == 'all' and args.profile in ('paper', 'quick') and flags <= {'--profile', '--dry-run'}:
        from reviewer_recipes import TARGETS
        if args.target in (*TARGETS, 'E07', 'all'):
            command = [str(ROOT/'experiments/reproduce-paper.sh'), '--full' if args.profile == 'paper' else '--quick',
                       '--target', args.target]
            if args.dry_run:
                command.append('--dry-run')
            return subprocess.run(command, check=False).returncode
    require(args.domain_paper_samples is None or (args.target == "E03" and args.profile == "paper"
            and (args.dry_run or args.action in ("prepare", "run", "all"))),
            "--domain-samples-per-block selects the steady transactions per block for a new E03 full run")
    require(args.domain_checkpoints is None or (args.target == "E03" and args.profile == "paper"
            and (args.dry_run or args.action in ("prepare", "run", "all"))),
            "--domain-checkpoints selects a checkpoint for a new E03 full run")
    require(not (args.r07_resource_owner and args.domain_cell), "R07 uses its registered catalog or --r07-scope")
    require(not args.study or args.target == 'E09', '--study requires E09')
    require(args.study != 'E09-PGO-HOLDOUT' or args.action == 'list',
            'collect the PGO holdout with ./experiments/run.sh timing E09 --study E09-PGO-HOLDOUT')
    from e09_scope import validate_request
    validate_request(args)
    if args.action == "list" or args.dry_run:
        return dispatch(args)
    from storage import maintenance_lock
    with maintenance_lock(ROOT):
        return dispatch(args)


def dispatch(args):
    require(platform.system() == "Linux", "runner targets Linux")
    from e09_scope import legacy_replay, validate_request
    validate_request(args)
    if legacy_replay(args):
        import e09_batch
        # Use the batch's frozen configs, never regenerate the retired matrix.
        return e09_batch.lifecycle(args, [], sys.modules[__name__])
    scope=getattr(args,'r07_scope',None)
    if scope:
        require(args.target=='E03' and args.profile in ('quick','perf') and args.r07_resource_owner,
                '--r07-scope requires E03 quick/perf and its recorded resource owner')
    frozen_build=getattr(args,'r07_diagnostic_build',None)
    staged=getattr(args,'r07_staged_build',False)
    if staged:
        require(args.target in ('E03','E06') and args.action in ('prepare','all') and args.r07_resource_owner
                and not frozen_build, '--r07-staged-build requires E03/E06 prepare/all and a resource owner')
    if frozen_build:
        require(args.target=='E06' and args.profile=='quick' and args.r07_resource_owner,
                '--r07-diagnostic-build requires E06 quick and its recorded resource owner')
    if getattr(args, 'r07_resource_owner', None):
        import r07
        require(args.target in r07.CASES and args.case in (None, r07.CASES[args.target]),
                '--r07-resource-owner requires E03-DOMAIN or E06-STAGES')
        samples = getattr(args, 'domain_paper_samples', None)
        checkpoints = getattr(args, 'domain_checkpoints', None)
        if args.action == 'list' or args.dry_run:
            print(json.dumps(r07.plan(args.profile,scope,paper_samples=samples,checkpoints=checkpoints),
                             ensure_ascii=False, indent=2));return
        require(args.action in ('prepare','all','collect','verify') and args.run_id,
                'R07 requires a unique run-id and prepare/all/collect/verify')
        out=ROOT/'experiments/results'/args.target/args.profile/args.run_id
        if args.action in ('collect', 'verify'):
            r07.verify(out, write_reports=args.action == 'collect')
        else:
            r07.run(args.target, out, args.r07_resource_owner, action=args.action, profile=args.profile,
                    strict=args.r07_strict, scope=scope, diagnostic_build=frozen_build,
                    checkpoints=checkpoints, paper_samples=samples, workers=getattr(args,'domain_workers',None), staged=staged)
        print(json.dumps(dict(status='COMPLETED', action=args.action, group=args.target, run_id=args.run_id)))
        return 0
    if getattr(args, 'e07_r06_owner', None):
        import e07_r06
        require(args.e07_g2_study is None or (args.case=='E07-SHARE-IPC' and args.e07_g2_study=='both'),
                'R06 runs both registered G2 studies; use the standalone case for an individual study')
        require(args.target == 'E07' and args.case in e07_r06.CASES.values(),
                '--e07-r06-owner requires an explicit R06 E07 case')
        require(args.profile in ('quick','paper') and args.action in ('prepare','all') and args.run_id,
                'R06 entry requires quick/full prepare/all and a fresh --run-id')
        if args.dry_run:
            print(json.dumps(e07_r06.plan(), ensure_ascii=False, indent=2))
            return
        group = next(k for k, v in e07_r06.CASES.items() if v == args.case)
        e07_r06.run(group, ROOT / 'experiments/results/E07' / args.profile / args.run_id,
                    args.e07_r06_owner, args.action, profile=args.profile, admission=args.e07_r06_admission)
        return 0
    require(not args.overwrite or not args.run_id, "--overwrite generates a new ID; do not specify --run-id")
    require(args.e06_admission_level == "formal" or
            (args.action == "accept" and args.target == "E06" and args.case == "E06-STAGES"),
            "--e06-admission-level engineering requires accept E06 --case E06-STAGES")
    require(not args.e06_campaign or
            (args.action == "accept" and args.target == "E06" and args.case == "E06-STAGES"),
            "--e06-campaign requires accept E06 --case E06-STAGES")
    loop_selected = (args.target, args.case) in (("E08", "E08-LOOP-PAIR"), ("E06", "E06-LOOP-COST"))
    require(not args.loop_artifacts or loop_selected, "The artifact manifest requires an explicit selection of E08-LOOP-PAIR or E06-LOOP-COST")
    require(not args.loop_workload or loop_selected, "Load selection can only be used for explicitly selected E08-LOOP-PAIR/E06-LOOP-COST artifacts")
    loop_manifest = load_loop_manifest(args.loop_artifacts) if args.loop_artifacts else None
    g2_selected = ((args.target == "E07" and args.case == "E07-SHARE-IPC") or
                   (args.target == "all" and args.case in (None,"E07-SHARE-IPC") and (not args.until or args.until >= "E07")))
    require(not args.e07_g2_study or (g2_selected and args.profile in ("quick","paper")),
            "--e07-g2-study requires G2 quick/full and a current study")
    placement_routes = {
        'E07-SEMANTIC-PLACEMENT-SEC': ('g3', args.e07_g3_config, 'e07_g3_r04', 'e07_security'),
        'E07-SEMANTIC-PLACEMENT-FUNC': ('g4', args.e07_g4_config, 'e07_g4', 'e07_coin'),
    }
    new_placement = args.profile == 'paper' and args.action in ('list', 'prepare', 'run', 'all')
    for case, (group, config, module, _) in placement_routes.items():
        included = ((args.target == 'E07' and args.case == case) or
                    (args.target == 'all' and args.case in (None, case) and
                     (not args.until or args.until >= 'E07')))
        require(not config or included, f'--e07-{group}-config requires selection of {case}')
        if (included and new_placement and not args.dry_run and
                (args.action in ('run', 'all') or (args.action == 'prepare' and args.target == 'all'))):
            require(config, f'{case} paper sampling requires --e07-{group}-config')
            require(args.run_id, f'{case} paper sampling requires an explicit --run-id')
            __import__(module).check_sampling_config(read(config))
    require(not args.e07_g7_admission or args.target in ("E07", "all") and
            args.case in (None, "E07-EXECUTION-ORGANIZATION"),
            "--e07-g7-admission requires a G7 selection")
    if args.target == "E07":
        require(args.case or args.action == "list" or args.dry_run,
                "E07 has multiple real cases; specify --case E07-COST-CLEANUP, E07-SHARE-IPC, E07-SEMANTIC-PLACEMENT-SEC, E07-SEMANTIC-PLACEMENT-FUNC or E07-EXECUTION-ORGANIZATION")
        if args.case == "E07-EXECUTION-ORGANIZATION":
            import e07_g7_experiment
            return e07_g7_experiment.lifecycle(args, sys.modules[__name__])
        if args.case == "E07-SHARE-IPC":
            return run_g2(args)
        if args.case == "E07-COST-CLEANUP":
            import e07_experiment
            return e07_experiment.lifecycle(args, sys.modules[__name__])
        if args.case in placement_routes:
            _, config, current, historical = placement_routes[args.case]
            use_current = bool(config) or new_placement
            if not use_current and args.run_id and args.action in ('collect', 'verify', 'plot'):
                directory = run_path('E07', args.profile, args.run_id)
                saved = directory / 'registration.json'
                if saved.is_file():
                    schema = read(saved).get('schema', '')
                    use_current = (current == 'e07_g3_r04' and schema.startswith('txplane.e07.g3-r04-registration.') or
                                   current == 'e07_g4' and schema.startswith('txplane.e07.g4-r05-plan.'))
                elif current == 'e07_g3_r04' and args.profile == 'paper' and (directory/'plan.json').is_file():
                    schema = read(directory/'plan.json').get('schema')
                    use_current = schema in ('txplane.e07.g3-x5-plan.v3','txplane.e07.g3-x5-plan.v4')
            return __import__(current if use_current else historical).lifecycle(args, sys.modules[__name__])
    if args.target == "E05":
        import e05_experiment
        return e05_experiment.lifecycle(args, sys.modules[__name__])
    if args.target == "E10":
        import e10_experiment
        return e10_experiment.lifecycle(args, sys.modules[__name__])
    if args.target == "E04":
        require(args.action in ("list", "prepare", "run", "all", "collect", "verify"),
                "E04 supports list/prepare/run/all/collect/verify")
        import control_experiment
        return control_experiment.lifecycle(args, sys.modules[__name__])
    experiments = registries()
    if args.target == "E02":
        sys.path.insert(0, str(EXP / "e02-authorization"))
        import pipeline
        return pipeline.lifecycle(args, sys.modules[__name__])
    legacy_e03 = any((args.t6_build, args.t6_cell, args.t6_pilot_run, args.baseline_run))
    if args.target == "E03" and args.run_id and args.action in ("collect", "verify", "plot"):
        saved = run_path("E03", args.profile, args.run_id) / "run.json"
        if saved.is_file():
            legacy_e03 = read(saved).get("adapter") == "t6-sequence-v2"
    if args.target == "E03" and not legacy_e03:
        import domain_experiment
        return domain_experiment.lifecycle(args, sys.modules[__name__])
    profile = profile_config(args.profile)
    require(args.target == "all" or args.target in {e["id"] for e in experiments}, "unknown E ID")
    selected = [e for e in experiments if args.target in ("all", e["id"]) and (not args.until or e["id"] <= args.until) and (e["id"] != "E10" or args.target == "E10")]
    if args.target == "E03" and legacy_e03:
        # Keep the existing T6 adapter and archived raw semantics addressable.
        # New E03 has its own workload/capability and never reinterprets T6 raw.
        for experiment in selected:
            for case in experiment["case_configs"]:
                case["workload_id"] = "W-T6-SCAN"
                case["profiles"] = ["quick", "debug", "perf"]
                case["inputs"] = [f"experiments/workloads/t6-scan/v1/{name}.json" for name in ("workload","matrix","expected")]
    configs = [resolved(e, c, profile, loop_manifest, args.loop_workload or "steady") for e in selected for c in e["case_configs"] if not args.case or args.case == c["id"]]
    require(configs, "no cases selected")
    is_stage = args.target == "E06" and args.case == "E06-STAGES"
    require(not (args.stage_build or args.stage_cell or args.stage_comparison != "probe") or is_stage,
            "stage options require E06 --case E06-STAGES")
    is_t6 = args.target == "E03" and len(configs) == 1 and configs[0]["case"].get("workload_id") == "W-T6-SCAN"
    is_batch = args.target == "E06" and len(configs) == 1 and configs[0]["case"].get("workload_id") in ("OPT004-NORMAL-V1", "OPT004-SENSITIVE-V1", "OPT004-APPLICATION-V3")
    require(not args.workload_build or is_batch, "--workload-build requires one E06 normal/sensitive/application case")
    require(not any((args.t6_build, args.t6_cell, args.t6_pilot_run, args.baseline_run)) or is_t6,
            "T6 options require E03 --case E03-DOMAIN")
    require(not args.t6_pilot_run or (args.action in ("prepare", "run", "all") and
                                    not args.resume and not args.skip_existing),
            "--t6-pilot-run applies only to a new full-matrix run")
    if args.t6_cell:
        from t6_scan import select_plan
        require("workload_plan" in configs[0], "T6 cell requires a valid sampling plan")
        configs[0]["workload_plan"] = select_plan(configs[0]["workload_plan"], args.t6_cell)
    if args.study == 'E09-APP-FIT' and args.action not in ('list',) and not args.case:
        configs = [c for c in configs if c["case"]["status"] == "ready"]
    if args.action == "list":
        if args.target == "E09":
            for study_id in ([args.study] if args.study else ["E09-APP-FIT","E09-PGO-HOLDOUT"]):
                path, definition = e09_cases.study(study_id)
                print(f"{study_id}  {definition['question']}  [{path.relative_to(ROOT)}]")
        for c in configs:
            case = c["case"]
            print(f"{c['experiment_id']} {case['id']:28} {case['status']:11} {case['claim_role']:10} {case['primary_claim'] or '-':8} profiles={','.join(map(public_profile, case['profiles']))} {case['run_kind']}")
        return 0
    if args.dry_run:
        print(json.dumps({"action": args.action, "configs": configs, "note": "plan preview only; real adapters require capability/build admission; no files written"}, ensure_ascii=False, indent=2))
        return 0
    if args.target == "E01" and not (args.run_id and args.action in ("collect", "verify", "plot")):
        import real_batch
        return real_batch.lifecycle(args, configs, sys.modules[__name__])
    if args.target == "E08" and (not args.case or args.case in ("E08-A", "E08-B", "E08-C", "E08-D", "E08-E", "E08-F")) and not args.run_id:
        import e08_batch
        return e08_batch.lifecycle(args, configs, sys.modules[__name__])
    if args.target == "E09" and not args.run_id:
        import e09_batch
        return e09_batch.lifecycle(args, configs, sys.modules[__name__])
    require(not args.batch_id, "--batch-id is supported only for E01/E02/E08/E09 production batches")
    if is_stage:
        from stage_experiment import run as run_stages, collect as collect_stages, report as report_stages, prepare as prepare_stages
        require(args.profile in ("quick", "perf"), "E06-STAGES supports quick/perf only")
        if args.action == "accept":
            require(args.run_id and args.e06_archive and not args.stage_build and not args.stage_cell,
                    "E06 acceptance requires --run-id and a new --e06-archive directory")
            require(not args.additional_run_id or args.profile in ("quick", "perf"),
                    "additional E06 runs require quick/perf profile")
            from e06_acceptance import accept, admission_ready
            result = accept(run_path("E06", args.profile, args.run_id), Path(args.e06_archive).resolve(),
                            additional_runs=[run_path("E06", args.profile, run_id)
                                             for run_id in args.additional_run_id],
                            campaign_path=args.e06_campaign)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if admission_ready(result, args.e06_admission_level) else 1
        require(not (args.resume or args.skip_existing or args.overwrite), "stages require a fresh explicit run; no retry/resume")
        if args.action in ("prepare", "run", "all"):
            require(args.stage_build, "--stage-build is required; no mutable-target fallback")
            bundle = Path(args.stage_build).resolve()
            from t6_scan import read as read_plan
            selected_plan = read_plan(bundle / "handoff/plan.json")
            repeats = sorted({s["repetition"] for s in selected_plan["schedule"]})
            require(repeats == list(range(profile["repetitions"])) and
                    {s["seed"] for s in selected_plan["schedule"]} == set(profile["seeds"]), "profile differs from frozen build")
            if args.action == "prepare":
                print(json.dumps(prepare_stages(bundle, args.stage_cell, args.stage_comparison), ensure_ascii=False, indent=2))
                return 0
            identity = args.run_id or ("stages-" + uuid.uuid4().hex[:12])
            run_stages(bundle, run_path("E06", args.profile, identity), args.stage_cell, args.stage_comparison,
                       Path(args.stage_noise_reference).resolve() if args.stage_noise_reference else None)
        else:
            require(args.action in ("collect", "verify", "plot") and args.run_id and not args.stage_build and not args.stage_cell,
                    "stages support run/all with a build, or collect/verify/plot of an existing --run-id")
            saved = run_path("E06", args.profile, args.run_id)
            if args.action == "plot": report_stages(saved)
            else: collect_stages(saved)
        return 0
    if len(configs) == 1 and configs[0]["case"].get("workload_id") == "W-T6-SCAN":
        from t6_experiment import dispatch
        return dispatch(args, configs[0])
    if is_batch:
        from workload_experiment import dispatch
        return dispatch(args, configs[0])
    require(not args.t6_build and not args.baseline_run, "T6 build/baseline options require --case E03-DOMAIN")
    if args.action in ("collect", "verify", "plot"):
        require(args.run_id and args.target != "all", "saved stages require one E and --run-id")
        run = run_path(args.target, args.profile, args.run_id)
        with locked(run):
            if args.action == "collect":
                collect(run)
            elif args.action == "verify":
                return 0 if verify(run) else 1
            else:
                plot(run)
        return 0
    success = True
    handled_real = False
    if args.target == "all":
      for eid in ("E01", "E02"):
        real_configs = [c for c in configs if c["experiment_id"] == eid]
        if real_configs:
            import real_batch
            real_args = argparse.Namespace(**vars(args))
            real_args.target = eid
            if eid == "E02":
                sys.path.insert(0, str(EXP / "e02-authorization"))
                import pipeline
                success = (pipeline.lifecycle(real_args, sys.modules[__name__]) == 0) and success
            else:
                success = (real_batch.lifecycle(real_args, real_configs, sys.modules[__name__]) == 0) and success
            handled_real = True
            configs = [c for c in configs if c["experiment_id"] != eid]
    if args.target == "all":
        if any(c["experiment_id"] == "E05" for c in configs):
            import e05_experiment
            e05_args = argparse.Namespace(**vars(args))
            e05_args.target = "E05"
            success = e05_experiment.lifecycle(e05_args, sys.modules[__name__]) == 0 and success
            handled_real = True
            configs = [c for c in configs if c["experiment_id"] != "E05"]
        if any(c["case"]["id"] == "E07-EXECUTION-ORGANIZATION" for c in configs):
            import e07_g7_experiment
            e07_args = argparse.Namespace(**vars(args))
            e07_args.target, e07_args.case = "E07", "E07-EXECUTION-ORGANIZATION"
            if args.run_id and args.case is None:
                e07_args.run_id = args.run_id + "-g7"
            success = e07_g7_experiment.lifecycle(e07_args, sys.modules[__name__]) == 0 and success
            handled_real = True
            configs = [c for c in configs if c["case"]["id"] != "E07-EXECUTION-ORGANIZATION"]
        if any(c["case"]["id"] == "E07-SHARE-IPC" for c in configs):
            e07_args = argparse.Namespace(**vars(args))
            e07_args.target, e07_args.case = "E07", "E07-SHARE-IPC"
            if args.run_id and args.case is None:
                e07_args.run_id = args.run_id + "-g2"
            success = run_g2(e07_args) == 0 and success
            handled_real = True
            configs = [c for c in configs if c["case"]["id"] != "E07-SHARE-IPC"]
        if any(c["case"]["id"] == "E07-COST-CLEANUP" for c in configs):
            import e07_experiment
            e07_args = argparse.Namespace(**vars(args))
            e07_args.target, e07_args.case = "E07", "E07-COST-CLEANUP"
            if args.run_id and args.case is None:
                e07_args.run_id = args.run_id + "-g1"
            success = e07_experiment.lifecycle(e07_args, sys.modules[__name__]) == 0 and success
            handled_real = True
            configs = [c for c in configs if c["case"]["id"] != "E07-COST-CLEANUP"]
        for case, (group, config, current, historical) in placement_routes.items():
            e07_configs = [c for c in configs if c["case"]["id"] == case and args.profile in c["case"]["profiles"]]
            if not e07_configs or (group == 'g4' and not (config or new_placement)):
                continue
            e07_args = argparse.Namespace(**vars(args))
            e07_args.target, e07_args.case = "E07", case
            if args.run_id and args.case is None:
                e07_args.run_id = f'{args.run_id}-{group}'
            adapter = __import__(current if config or new_placement else historical)
            success = adapter.lifecycle(e07_args, sys.modules[__name__]) == 0 and success
            handled_real = True
            configs = [c for c in configs if c not in e07_configs]
        for eid, module in (("E08", "e08_batch"), ("E09", "e09_batch")):
            native = [c for c in configs if c["experiment_id"] == eid and
                      (eid == "E09" or c["case"]["id"] in ("E08-A", "E08-B", "E08-C", "E08-D", "E08-E", "E08-F"))]
            if native:
                native_args = argparse.Namespace(**vars(args))
                native_args.target = eid
                success = __import__(module).lifecycle(native_args, native, sys.modules[__name__]) == 0 and success
                handled_real = True
                configs = [c for c in configs if c not in native]
    ready = [c for c in configs if c["case"]["status"] == "ready" and args.profile in c["case"]["profiles"]]
    excluded = [c["case"]["id"] for c in configs if c not in ready]
    if excluded:
        print("Not run (planned/conditional/profile not enabled): " + ", ".join(excluded))
    require(ready or handled_real, "no ready cases in selected profile; no pass result generated")
    if not ready:
        return 0 if success else 1
    require(not args.run_id or len(ready) == 1, "--run-id requires --case when multiple cases are selected")
    require(not args.resume or args.action in ("run", "all"), "--resume applies to run/all")
    identity = source_identity()
    for config in ready:
        executable(config)
        key = digest_bytes(encoded({"config": config, "source": identity}))
        run = None
        if args.resume or args.skip_existing:
            parent = RESULTS / config["experiment_id"] / args.profile
            candidates = sorted(parent.glob("*/run.json"), key=lambda p: p.stat().st_mtime, reverse=True)
            if args.run_id:
                candidates = [run_path(config["experiment_id"], args.profile, args.run_id) / "run.json"]
            for candidate in candidates:
                metadata = read(candidate)
                if metadata["execution_key"] != key:
                    continue
                state = read(candidate.parent / "status.json")["state"]
                if args.skip_existing and state == "verified":
                    with locked(candidate.parent):
                        integrity(candidate.parent)
                        require(verify(candidate.parent), "existing run verification failed")
                    run = candidate.parent
                    print(f"Skipped verified run: {run.relative_to(EXP)}")
                    break
                if args.resume and state in ("prepared", "running", "interrupted", "executed", "collected"):
                    run = candidate.parent
                    break
            if args.skip_existing and run is not None:
                continue
            require(not args.resume or run is not None, "no matching resumable run; inputs/source changed or terminal run already finished")
        if run is None:
            run = prepare(config, identity, args.run_id)
        print(f"Run: {run.relative_to(EXP)} ({config['case']['run_kind']}, science_pass=false)")
        if args.action == "prepare":
            continue
        with locked(run):
            integrity(run)
            state = read(run / "status.json")["state"]
            if state in ("prepared", "running", "interrupted") and not execute(run):
                success = False
                continue
            if args.action == "all":
                collect(run)
                if verify(run):
                    plot(run)
                else:
                    success = False
    return 0 if success else 1


def terminated(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminated)
    try:
        from experiment_timing import stage
        with stage('Experiment entry', ' '.join(sys.argv[1:])) as timing:
            code=cli(reviewer_entry=True)
            timing['status']='COMPLETED' if code in (0,None) else 'FAILED: '+str(code)
        raise SystemExit(code)
    except (Invalid, OSError, KeyError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f"experiment error: {exc}", file=sys.stderr)
        raise SystemExit(2)
    except KeyboardInterrupt:
        print("experiment interrupted; previous raw retained", file=sys.stderr)
        raise SystemExit(130)
