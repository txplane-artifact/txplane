#!/usr/bin/env python3
"""Wait for a sealed collection, then accept, replay and report without copying raw data."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


def read(path):
    return json.loads(Path(path).read_text())


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def state(output, status, **details):
    value = {"status": status, "updated_unix_ns": time.time_ns(), "science_pass": False, **details}
    save(output / "status.json", value)
    with (output / "history.jsonl").open("a") as stream:
        stream.write(json.dumps(value, ensure_ascii=False) + "\n")
    print(json.dumps(value, ensure_ascii=False), flush=True)


def ready(progress, completion, service_state, exit_status, total):
    return (service_state == "inactive" and exit_status == 0
            and progress.get("status") == "EXECUTED_NOT_ADMITTED"
            and progress.get("active") == []
            and progress.get("entries_complete") == total
            and completion.get("status") == "EXECUTED_NOT_ADMITTED"
            and len(completion.get("runs", [])) == total)


def service(name):
    result = subprocess.run(
        ["systemctl", "--user", "show", name, "-p", "ActiveState", "-p", "ExecMainStatus", "-p", "LoadState"],
        check=True, text=True, capture_output=True)
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if fields.get("LoadState") != "loaded":
        raise ValueError("collection service is missing")
    return fields["ActiveState"], int(fields["ExecMainStatus"])


def archive_command(config, action, archive, result):
    operator = Path(config["operator"])
    if digest(operator / "operator.json") != config["operator_sha256"]:
        raise ValueError("frozen postprocessing operator changed")
    command = [sys.executable, "-B", str(operator / "e06_archive_operator.py"), action,
               "--repository", config["repository"], "--operator", str(operator),
               "--collection", config["collection"], "--archive", str(archive),
               "--storage-mode", "reference", "--result-file", str(result)]
    parallel = config.get("parallel")
    if parallel:
        command.extend(["--workers", str(parallel["workers"]), "--memory-gib", str(parallel["memory_gib"]),
                        "--checkpoints", parallel["checkpoints"],
                        "--processing-progress", str(Path(config["output"]) / "processing-progress.json")])
    log = Path(config["output"]) / (action + ".log")
    with log.open("a") as stream:
        result_process = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT)
    if result_process.returncode < 0:
        raise OSError(f"{action} interrupted by signal {-result_process.returncode}; see {log}")
    if result_process.returncode:
        raise ValueError(f"{action} failed with exit {result_process.returncode}; see {log}")


def check_collection_binding(config, archive):
    collection = Path(config["collection"])
    if digest(collection / "campaign.json") != config["campaign_sha256"]:
        raise ValueError("collection campaign changed")
    if read(archive / "campaign.json") != read(collection / "campaign.json"):
        raise ValueError("archive belongs to another campaign")
    completion = read(collection / "completed.json")
    if read(archive / "collection/completed.json") != completion:
        raise ValueError("archive completion differs from current collection")
    expected = [str((collection / name).resolve()) for name in completion["runs"]]
    actual = [r["path"] for r in read(archive / "source-references.json")["sources"]]
    if actual != expected:
        raise ValueError("archive source roots differ from selected collection attempts")


def validate_parallel(config):
    options = config.get("parallel")
    if not options:
        return
    if (type(options.get("workers")) is not int or not 1 <= options["workers"] <= 4
            or type(options.get("memory_gib")) is not int or not 1 <= options["memory_gib"] <= 112):
        raise ValueError("invalid postprocessing resource budget")
    checkpoint = Path(options["checkpoints"]).resolve()
    sources = [Path(config["collection"]).resolve(), Path(config["output"]).resolve() / "archive",
               Path(config["operator"]).resolve()]
    if any(checkpoint.is_relative_to(source) or source.is_relative_to(checkpoint) for source in sources):
        raise ValueError("postprocessing checkpoints overlap immutable evidence or operator")


def replay_identity(config, archive):
    """Bind a completed replay to unchanged local evidence, without reading raw again.

    This resumes an already completed audit; it never substitutes an acceptance
    checkpoint for an independent replay. Legacy/unbound callers still replay.
    """
    if not config.get("operator") or not config.get("operator_sha256"):
        return None
    from e06_processing import fingerprint
    operator = Path(config["operator"])
    if digest(operator / "operator.json") != config["operator_sha256"]:
        raise ValueError("frozen postprocessing operator changed")
    manifest = read(operator / "operator.json")
    for name, expected in manifest["files"].items():
        if Path(name).name != name or digest(operator / name) != expected:
            raise ValueError("postprocessing operator package changed")
    # Skipping the archive subprocess must not skip its dependency checks.
    if config.get("repository"):
        repository = str(Path(config["repository"]).resolve())
        git = lambda *args: subprocess.check_output(
            ["git", "-C", repository, *args], text=True).strip()
        if (manifest["measurement_repository"] != repository
                or git("rev-parse", "HEAD") != manifest["measurement_commit"]
                or git("status", "--porcelain")):
            raise ValueError("archive dependency repository changed")
    roots = [str(archive), str(operator)]
    reference = archive / "source-references.json"
    if reference.exists():
        sources = read(reference)
        roots.extend(row["path"] for row in
                     sources["sources"] + list(sources.get("retained", {}).values()))
    identity = {"config": config, "inputs": fingerprint(roots),
                "postprocessor_sha256": digest(Path(__file__)),
                "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    return hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def check_replay_result(archive, result):
    acceptance = read(archive / "acceptance.json")
    if (result.get("status") != "E06_ARCHIVE_REPRODUCED"
            or result.get("acceptance_status") != acceptance.get("status")
            or result.get("run_id") != acceptance.get("run_id")):
        raise ValueError("archive replay result does not match acceptance")
    return acceptance


def completed_replay(output, identity):
    if identity is None:
        return False
    try:
        receipt = read(output / "replay-completion.json")
        return (receipt["schema"] == "txplane.e06-replay-completion.v1"
                and receipt["identity"] == identity
                and receipt["result_sha256"] == digest(output / "replay-result.json"))
    except (OSError, ValueError, KeyError, TypeError):
        return False


def pipeline(config, *, command=None, reporter=None):
    validate_parallel(config)
    output = Path(config["output"])
    output.mkdir(parents=True, exist_ok=True)
    archive = output / "archive"
    command = command or (lambda action, archive, result: archive_command(config, action, archive, result))
    if reporter is None:
        executor = None
        if config.get("parallel"):
            from e06_processing import Executor
            options = config["parallel"]
            executor = Executor(options["checkpoints"], workers=options["workers"],
                memory_bytes=options["memory_gib"] * 2**30, binding=config["operator_sha256"],
                namespace="report", progress=output / "processing-progress.json")
        reporter = lambda archive, destination: report(archive, destination, executor=executor)
    try:
        binding = output / "postprocess-binding.json"
        if binding.exists():
            if read(binding) != config:
                raise ValueError("postprocessing output binding changed")
        else:
            if archive.exists():
                raise ValueError("existing archive has no postprocessing output binding")
            save(binding, config)
        if shutil.disk_usage(output).free < config["minimum_output_free_bytes"]:
            raise OSError("postprocessing output disk below reserved free space")
        if not (archive / "archive-seal.json").is_file():
            if archive.exists():
                # Keep interrupted derivatives, never overwrite their audit trail.
                archive.rename(output / f"incomplete-archive-{time.time_ns()}")
            state(output, "VALIDATING_AND_ACCEPTING", archive=str(archive))
            command("accept", archive, output / "accept-result.json")
        if "collection" in config:
            check_collection_binding(config, archive)
        identity = replay_identity(config, archive)
        reused = completed_replay(output, identity)
        if not reused:
            state(output, "REPLAYING", archive=str(archive))
            command("verify", archive, output / "replay-result.json")
        acceptance = check_replay_result(archive, read(output / "replay-result.json"))
        if not reused and identity is not None:
            if replay_identity(config, archive) != identity:
                raise ValueError("evidence changed during replay; completion cannot be reused")
            save(output / "replay-completion.json", {
                "schema": "txplane.e06-replay-completion.v1", "identity": identity,
                "result_sha256": digest(output / "replay-result.json"),
                "completed_unix_ns": time.time_ns()})
        state(output, "REPORTING", archive=str(archive), acceptance_status=acceptance["status"],
              replay_reused=reused)
        reporter(archive, output / "report")
        state(output, "READY_FOR_FORMAL_REVIEW" if acceptance["status"] == "READY_FOR_FORMAL_PROMOTION"
              else "COMPLETE_NOT_ADMITTED", archive=str(archive), report=str(output / "report"),
              acceptance_status=acceptance["status"])
    except BaseException as error:
        state(output, "FAILED", error=f"{type(error).__name__}: {error}", archive=str(archive))
        raise


def _plot(arguments):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    archive, output = Path(arguments["archive"]), Path(arguments["output"])
    stages = read(archive / "derived/stage-costs.json")["rows"]
    field, scale, title, ylabel, filename = arguments["spec"]
    groups = {}
    for row in stages:
        if row.get("role") not in ("measure", "recovery"):
            continue
        groups.setdefault(row["comparison"], []).append(row)
    fig, ax = plt.subplots(figsize=(10, 5))
    for index, (comparison, rows) in enumerate(sorted(groups.items())):
        values = [row[field] / scale for row in rows if row.get(field) is not None]
        ax.scatter([index] * len(values), values, alpha=.35, s=12)
    ax.set_xticks(range(len(groups)), sorted(groups), rotation=25, ha="right")
    ax.set_title(title + " — E06 observations")
    ax.set_ylabel(ylabel)
    fig.tight_layout()
    fig.savefig(output / (filename + ".svg"))
    fig.savefig(output / (filename + ".png"), dpi=160)
    plt.close(fig)
    return {"files": [str(output / (filename + suffix)) for suffix in (".png", ".svg")]}


def report(archive, output, *, executor=None, replay_status="COMPLETED"):
    """Derived report only. Plot recorded per-stratum summaries, never pooled p99."""
    if replay_status not in ("PENDING", "COMPLETED"):
        raise ValueError("unknown report replay status")
    output.mkdir(parents=True, exist_ok=True)
    acceptance = read(archive / "acceptance.json")
    coverage = read(archive / "derived/coverage-matrix.json")
    baseline = read(archive / "derived/baseline-equivalence.json")
    uncovered = read(archive / "derived/uncovered-pending.json")
    statistics = read(archive / "derived/sample-statistics.json")
    specs = (
        ("mean_wall_ns", 1e6, "Per-stratum mean service latency", "Mean latency (ms)", "latency"),
        ("residual_ratio_max", 1, "Per-stratum maximum residual ratio", "Residual ratio", "residual"),
    )
    jobs = [{"id": spec[-1], "arguments": {"archive": str(archive), "output": str(output), "spec": spec},
             "inputs": [str(archive / "derived/stage-costs.json")], "memory_bytes": 2 * 2**30,
             "checkpoint": False} for spec in specs]
    if executor is None:
        for job in jobs:
            _plot(job["arguments"])
    else:
        executor.map("figures", jobs, _plot)
    replay_note = ("Archive replay is complete. Review the formal acceptance manifest separately." if replay_status == "COMPLETED" else
                   "Archive replay is pending. This report shows the initial acceptance results. Final reproduction and formal acceptance are pending.")
    lines = ["# E06 matrix report", "", f"Overall acceptance: `{acceptance['status']}`.",
             replay_note, "",
             "This archive references the original results directory and compressed images. Retain both.", "",
             "## Acceptance and coverage", "", "| Criterion | Result |", "|---|---|"]
    lines.extend(f"| {name} | {'PASS' if passed else 'FAIL'} |"
                 for name, passed in acceptance["gates"].items())
    lines.extend(["", f"Coverage: `{coverage['status']}`. Observed measurement sequences: "
                  f"{coverage['observed_measurement_jobs']}/{coverage['expected_measurement_jobs']}.",
                  f"Sample counts: `{json.dumps(statistics['counts'], ensure_ascii=False)}`.",
                  "", "## Baselines", "", "| Baseline | Observation status |", "|---|---|"])
    lines.extend(f"| {r['baseline']} | {r['execution_status']} |" for r in baseline["rows"])
    lines.extend(["", "## Charts and cost tables", "",
                  "Each point summarizes one stratum. Workloads and execution arms have separate latencies. "
                  "Use the p95/p99 status in the cost table and the overall acceptance result to determine whether tail latencies are usable.", "",
                  "![Service latency by stratum](latency.svg)", "", "![Residual by stratum](residual.svg)", "",
                  "[Cost table](../archive/derived/stage-costs.tsv) · "
                  "[Residuals](../archive/derived/residuals.tsv) · "
                  "[Probe overhead](../archive/derived/probe-overhead.tsv)", "",
                  "## Failed and outstanding items", "",
                  f"{len(uncovered['items'])} items. See the complete list in "
                  "[uncovered-pending.json](../archive/derived/uncovered-pending.json).",
                  "", "Failed formal checks: " + ", ".join(k for k, v in acceptance["gates"].items() if not v)])
    (output / "report.md").write_text("\n".join(lines) + "\n")
    save(output / "report.json", {"acceptance_status": acceptance["status"],
         "archive_seal_sha256": digest(archive / "archive-seal.json"),
         "replay_status": replay_status, "science_pass": False})


def watch(config):
    output, collection = Path(config["output"]), Path(config["collection"])
    output.mkdir(parents=True, exist_ok=True)
    with (output / "postprocess.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prior = None
        while True:
            if digest(collection / "campaign.json") != config["campaign_sha256"]:
                raise ValueError("postprocessing campaign changed")
            campaign = read(collection / "campaign.json")
            progress = read(collection / "progress.json")
            completed = read(collection / "completed.json") if (collection / "completed.json").exists() else {}
            active, code = service(config["collection_service"])
            if ready(progress, completed, active, code, len(campaign["entries"])):
                break
            if active in ("failed", "inactive") and (code != 0 or progress.get("status") == "STOPPED_NOT_ADMITTED"):
                raise ValueError("collection stopped without successful completion; raw evidence retained")
            if time.time_ns() >= config["wait_deadline_unix_ns"]:
                raise ValueError("collection did not complete within authorized wait window")
            current = (progress.get("entries_complete"), active)
            if current != prior:
                state(output, "WAITING_FOR_COLLECTION", entries_complete=current[0],
                      total_entries=len(campaign["entries"]), collection_service=active)
                prior = current
            time.sleep(config.get("poll_seconds", 30))
        pipeline(config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--config-sha256", required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if digest(args.config) != args.config_sha256:
        raise ValueError("postprocessing configuration changed")
    config = read(args.config)
    validate_parallel(config)
    operator = Path(config["operator"])
    if digest(operator / "operator.json") != config["operator_sha256"]:
        raise ValueError("postprocessing operator manifest changed")
    manifest = read(operator / "operator.json")
    if Path(__file__).resolve() != operator / "e06_postprocess.py":
        raise ValueError("run the frozen postprocessor")
    for name, expected in manifest["files"].items():
        if Path(name).name != name or digest(operator / name) != expected:
            raise ValueError("postprocessing package changed")
    if digest(Path(config["collection"]) / "campaign.json") != config["campaign_sha256"]:
        raise ValueError("postprocessing campaign changed")
    output, collection = Path(config["output"]).absolute(), Path(config["collection"]).resolve()
    if output.resolve().is_relative_to(collection) or collection.is_relative_to(output.resolve()):
        raise ValueError("postprocessing output overlaps the collection")
    if args.check:
        import matplotlib
        print(json.dumps({"status": "POSTPROCESS_PREFLIGHT_PASS", "matplotlib": matplotlib.__version__,
                          "storage_mode": "reference", "sampling_started": False}))
        return
    try:
        watch(config)
    except BaseException as error:
        state(Path(config["output"]), "FAILED", error=f"{type(error).__name__}: {error}")
        raise


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        print(f"E06 postprocessing validation failure: {error}", file=sys.stderr, flush=True)
        sys.exit(2)
