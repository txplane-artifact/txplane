"""Frozen parallel E06 collection with bounded, retained supplemental attempts.

One workload's comparisons stay on one physical core. The coordinator owns
both existing global locks for its entire lifetime; workers inherit the lock
file descriptions, not a flag that disables coordination. Rejections are data,
not a reason to abandon independent work. Only an incomplete capture may be superseded by a whole new attempt;
complete noise rejections are never replaced by a better retry.
"""
from collections import deque
from datetime import datetime, timezone, timedelta
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

import performance_host
import e06_assignments as assignments
import e06_handoff as handoff
from t6_scan import encoded, read, require, sha, write_new

REQUEST_FIELDS = {"mode", "cpus", "controller_cpu", "deadline_unix_ns", "minimum_start_free_bytes",
                  "minimum_run_free_bytes", "reserve_per_worker_bytes", "maximum_attempts",
                  "retry_cooldown_seconds"}


def execution_config(request, entries, environments):
    require(isinstance(request, dict) and set(request) in (REQUEST_FIELDS, REQUEST_FIELDS | {"scheduling"}),
            "invalid parallel execution fields")
    require(request["mode"] in ("parallel-v1", "parallel-v2"), "unknown parallel execution mode")
    scheduling = {}
    if "scheduling" in request:
        from e06_work_queue import freeze as freeze_work
        require(request["mode"] == "parallel-v2", "shared work scheduling requires parallel-v2")
        scheduling = {"scheduling": freeze_work(request["scheduling"], entries)}
    cpus = request["cpus"]
    require(isinstance(cpus, list) and cpus and all(type(c) is int and c >= 0 for c in cpus)
            and len(set(cpus)) == len(cpus), "invalid worker CPUs")
    require(type(request["controller_cpu"]) is int and request["controller_cpu"] >= 0, "invalid controller CPU")
    for key in REQUEST_FIELDS - {"mode", "cpus", "controller_cpu"}:
        require(type(request[key]) is int and request[key] > 0, f"invalid parallel {key}")
    require(1 <= request["maximum_attempts"] <= 3, "maximum attempts must be 1 to 3")
    require(request["minimum_start_free_bytes"] >= request["minimum_run_free_bytes"]
            + request["reserve_per_worker_bytes"], "insufficient startup disk reserve")
    require(len(environments) == len(cpus), "missing lane environments")
    siblings, physical, common = set(), set(), None
    for cpu, env in zip(cpus, environments):
        require(env.get("affinity") == [cpu], "lane affinity differs from CPU assignment")
        topo = env.get("topology", {})
        pair = (topo.get("cpu_package_id"), topo.get("cpu_core_id"))
        threads = performance_host.cpu_list(topo.get("thread_siblings"))
        require(None not in pair and threads is not None and cpu in threads, "unknown physical core topology")
        require(pair not in physical and not siblings.intersection(threads), "workers overlap a physical core / SMT pair")
        siblings.update(threads)
        physical.add(pair)
        current = {k: v for k, v in env.items() if k not in ("affinity", "topology", "frequency_governor")}
        require(common is None or common == current, "parallel lanes mix host environments")
        common = current
    require(request["controller_cpu"] not in siblings, "controller overlaps a worker physical core")
    groups = {}
    assignments = []
    for entry in entries:
        key = (entry["build_sha256"], entry["plan_sha256"])
        if key not in groups:
            groups[key] = cpus[len(groups) % len(cpus)]
        assignments.append(groups[key])
    if scheduling:
        assignments = [None] * len(entries)  # Ownership is established by a durable claim at launch.
    return {**request, **scheduling, "schema": ("txplane.e06-parallel-execution.v2" if request["mode"] == "parallel-v2"
                                else "txplane.e06-parallel-execution.v1"), "entry_cpus": assignments,
            **({"assignment_policy": "claim-unstarted-whole-group-before-launch"} if request["mode"] == "parallel-v2" else {}),
            "environments": environments, "ordering": "workload-group-aa-first",
            "failure_policy": "continue-after-aa-rejection-or-incomplete-capture",
            "retry_selection": "first-complete-attempt-retain-all", "deadline_margin_seconds": 120,
            "measurement_condition": "concurrent-workers; per-entry occupancy recorded; not a serial speedup claim"}


def freeze(spec, entries):
    if "execution" not in spec:
        return {}
    from t6_experiment import host_environment
    require(spec.get("schema") == "txplane.e06-campaign-spec.v2", "parallel execution requires campaign v2")
    request = spec["execution"]
    require(isinstance(request, dict) and isinstance(request.get("cpus"), list), "invalid parallel execution request")
    environments = [host_environment(cpu) for cpu in request["cpus"]]
    return {"execution": execution_config(request, entries, environments),
            "environment": host_environment(request["controller_cpu"])}


def validate(campaign):
    """Pure replay check: do not consult the replay machine's CPU topology."""
    request = campaign.get("spec", {}).get("execution")
    policy = campaign.get("execution")
    if request is None and policy is None:
        return None
    require(campaign.get("schema") == "txplane.e06-campaign.v2" and request is not None
            and campaign.get("spec", {}).get("schema") == "txplane.e06-campaign-spec.v2"
            and isinstance(policy, dict), "missing parallel campaign binding")
    expected = execution_config(request, campaign["entries"], policy.get("environments", []))
    require(policy == expected, "parallel policy or lane assignment drift")
    return policy


def expected_environment(campaign, index, assignment=None):
    policy = validate(campaign)
    if policy is None:
        return campaign["environment"]
    from e06_assignments import cpu
    return policy["environments"][policy["cpus"].index(cpu(campaign, index, assignment))]


def check_run_binding(campaign, binding, build, plan, comparison, host, assignment=None):
    policy = validate(campaign) if campaign is not None else None
    if policy is None:
        require(binding is None and assignment is None, "unexpected parallel run binding")
        return
    require(isinstance(binding, dict) and set(binding) == {"entry", "attempt", "cpu"},
            "missing parallel run binding")
    index, attempt = binding["entry"], binding["attempt"]
    require(type(index) is int and 0 <= index < len(campaign["entries"]), "invalid bound entry")
    require(type(attempt) is int and 0 <= attempt < policy["maximum_attempts"], "invalid bound attempt")
    from e06_assignments import cpu
    require(type(binding["cpu"]) is int and binding["cpu"] == cpu(campaign, index, assignment), "run CPU assignment differs")
    entry = campaign["entries"][index]
    require((entry["build_sha256"], entry["plan_sha256"], entry["comparison"]) ==
            (sha(encoded(build)), sha(encoded(plan)), comparison), "parallel run build/plan/comparison differs")
    from e06_work_queue import check_work
    check_work(campaign, index, plan)
    require(host == expected_environment(campaign, index, assignment), "parallel run host differs")


def queues(policy, entries):
    from e06_work_queue import enabled
    if enabled(policy):
        return assignments.queues({"execution": policy, "entries": entries}, {})
    groups = {}
    for index, entry in enumerate(entries):
        groups.setdefault((entry["build_sha256"], entry["plan_sha256"]), []).append(index)
    result = {cpu: [] for cpu in policy["cpus"]}
    for indices in groups.values():
        result[policy["entry_cpus"][indices[0]]].extend(
            sorted(indices, key=lambda i: entries[i]["comparison"] != "reference-aa"))
    return result


def destination(output, index, entry, attempt):
    return (output / f"{index:03}-{entry['comparison']}" if attempt == 0 else
            output / "retries" / f"{index:03}" / f"attempt-{attempt+1:02}")


def retry_needed(policy, result, attempt):
    return attempt + 1 < policy["maximum_attempts"] and (
        result["capture"] == "INCOMPLETE" or
        (result["capture"] == "COMPLETE" and result.get("aa", {}).get("status") == "NOT_ADMITTED"))


def worker(campaign_path, output, index, attempt, lease):
    """One entry/attempt, with all original independent sequences and samples."""
    from e06_admission import aa_check
    from stage_experiment import run, CaptureIncomplete
    from t6_experiment import host_environment
    campaign = read(campaign_path)
    policy = validate(campaign)
    require(policy is not None and 0 <= index < len(campaign["entries"]), "invalid parallel worker entry")
    require(0 <= attempt < policy["maximum_attempts"], "attempt outside frozen retry budget")
    assignment = assignments.for_entry(output, campaign, index)
    cpu, entry = assignments.cpu(campaign, index, assignment), campaign["entries"][index]
    require(cpu in os.sched_getaffinity(0), "worker CPU is not allowed")
    os.sched_setaffinity(0, {cpu})
    os.environ["TXPLANE_PERF_CPU"] = str(cpu)
    require(host_environment() == expected_environment(campaign, index, assignment), "parallel lane host changed")
    dest = destination(output, index, entry, attempt)
    result = {"entry": index, "attempt": attempt, "cpu": cpu, "run": str(dest.relative_to(output)),
              "campaign_sha256": sha(encoded(campaign)), "started_unix_ns": time.time_ns(),
              "primary": attempt == 0, "science_pass": False, **assignments.fields(assignment)}
    with performance_host.exclusive(lease=lease), performance_host.lane(cpu):
        try:
            figures = run(Path(entry["build"]), dest, entry["cells"], entry["comparison"],
                          campaign=campaign, host_lease=lease,
                          campaign_execution={"entry": index, "attempt": attempt, "cpu": cpu}, compact_report=True,
                          **({"campaign_assignment": assignment} if assignment is not None else {}))
            result["capture"] = "COMPLETE"
            if entry["comparison"] == "reference-aa":
                from report_storage import read_record
                chart = read_record(figures / "chart-data.json")
                threshold = read(dest / "config/e06-measurement-policy.json")["aa_maximum_noise_percent"]
                result["aa"] = aa_check([{"comparison": "reference-aa", "plan_sha256": entry["plan_sha256"],
                                          "run_id": chart["run_id"], "chart": chart}], threshold)
        except CaptureIncomplete as error:
            result.update(capture="INCOMPLETE", error=str(error))
        except BaseException as error:
            result.update(capture="FATAL", error=f"{type(error).__name__}: {error}")
    result["finished_unix_ns"] = time.time_ns()
    write_new(output / "attempts" / f"{index:03}-{attempt:02}.json", result)
    return result


def capture_status(attempts, job_count):
    require(attempts and len(attempts) <= job_count, "missing/extra capture attempts")
    finished = [a.get("returncode") == 0 and a.get("outcome") == "finished" for a in attempts]
    if len(attempts) == job_count and all(finished):
        return "COMPLETE"
    require(all(finished[:-1]) and not finished[-1], "capture interruption is not evidenced by a failed sequence")
    return "INCOMPLETE"


def check_capture(path, row):
    """Classify from sealed attempt evidence, never from the scheduler label alone."""
    if 'interruption_sha256' in row:
        from e06_recovery import verify_capture
        return verify_capture(path,row)
    import main as lifecycle
    from stage_experiment import check_campaign_binding
    lifecycle.integrity(path, readonly=True)
    metadata = read(path / "run.json")
    check_campaign_binding(path, metadata)
    require(metadata.get("campaign_sha256") == row["campaign_sha256"] and
            metadata.get("campaign_execution") == {k: row[k] for k in ("entry", "attempt", "cpu")},
            "retained attempt binding differs")
    require(metadata.get("campaign_assignment_sha256") == row.get("assignment_sha256"),
            "retained attempt assignment differs")
    attempts = [read(p) for p in sorted((path / "raw").glob("*/attempt.json"))]
    require([a["index"] for a in attempts] == list(range(len(attempts))), "attempt sequence indices differ")
    observed = capture_status(attempts, len(read(path / "config/selection.json")["jobs"]))
    require(row["capture"] == observed, "capture status differs from sealed raw; cannot hide complete rejected samples")


def check_collection(root, campaign):
    """Retain and bind every attempt, including failures excluded from admission."""
    policy = validate(campaign)
    require(policy is not None, "parallel collection requires its frozen policy")
    handoffs = handoff.load(root, campaign)
    rows = [read(p) for p in sorted((root / "attempts").glob("*.json"))]
    completed = read(root / "completed.json")["attempts"]
    require(rows and sorted(rows, key=lambda r: (r["entry"], r["attempt"])) ==
            sorted(completed, key=lambda r: (r["entry"], r["attempt"])), "missing or changed collection attempts")
    observed = {}
    for row in rows:
        index, attempt = row["entry"], row["attempt"]
        require(type(index) is int and 0 <= index < len(campaign["entries"]), "invalid collection entry")
        require(type(attempt) is int and 0 <= attempt < policy["maximum_attempts"], "invalid collection attempt")
        require((index, attempt) not in observed, "duplicate collection attempt")
        actual = handoff.check_attempt(root, campaign, row, handoffs)
        require(row["campaign_sha256"] == sha(encoded(actual)),
                "collection campaign/CPU binding changed")
        require(row["run"] == str(destination(root, index, campaign["entries"][index], attempt).relative_to(root)),
                "collection attempt path changed")
        require(row["started_unix_ns"] < row["finished_unix_ns"], "invalid attempt interval")
        start = read(root / "starts" / f"{index:03}-{attempt:02}.json")
        require((start["entry"], start["attempt"], start["cpu"]) == (index, attempt, row["cpu"]),
                "missing or changed worker start")
        handoff.check_attempt(root, campaign, start, handoffs)
        observed[index, attempt] = row
        if attempt:
            previous = observed.get((index, attempt - 1))
            require(previous is not None and retry_needed(policy, previous, attempt - 1), "unplanned retry")
            require(row["started_unix_ns"] >= previous["finished_unix_ns"] + policy["retry_cooldown_seconds"] * 10**9,
                    "retry skipped frozen cooldown")
    selected = select_attempts(rows, len(campaign["entries"]))
    completion = read(root / "completed.json")
    require(completion.get("handoffs", {}) == {g: sha(encoded(r)) for g, r in handoffs.items()},
            "completion handoff ledger changed")
    claims = assignments.load(root, campaign)
    if assignments.dynamic(campaign):
        require(set(claims) == set(assignments.groups(campaign)), "missing group ownership in collection")
        require(completion.get("assignments") == {g: sha(encoded(r)) for g, r in claims.items()},
                "completion assignment ledger changed")
    require(completion.get("selected_attempts") == selected, "attempt selection changed; no best-of retries")
    require(completion.get("runs") == [str(destination(root, i, entry, selected[i]).relative_to(root))
                                      for i, entry in enumerate(campaign["entries"])], "selected run paths changed")
    return selected


def select_attempts(rows, count):
    selected = []
    for index in range(count):
        attempts = sorted((r for r in rows if r["entry"] == index), key=lambda r: r["attempt"])
        require(attempts and [r["attempt"] for r in attempts] == list(range(len(attempts))), "missing primary/attempt history")
        require(all(r["capture"] in ("COMPLETE", "INCOMPLETE") for r in attempts), "invalid capture cannot be retried into admission")
        complete = [r["attempt"] for r in attempts if r["capture"] == "COMPLETE"]
        require(complete, "incomplete entry after bounded attempts; no partial sample splicing")
        selected.append(complete[0])  # Never inspect A/A or latency to choose a run.
    return selected


def _spawn(campaign, output, index, attempt, lease, *, worker_script=None):
    log_path = output / "logs" / f"{index:03}-{attempt:02}.log"
    log_path.parent.mkdir(exist_ok=True)
    value = read(campaign)
    cpu = assignments.cpu(value, index, assignments.for_entry(output, value, index))
    taskset = shutil.which("taskset")
    require(taskset is not None, "taskset is required for parallel workers")
    argv = [taskset, "-c", str(cpu), sys.executable, "-B", str(worker_script or Path(__file__).resolve()), "--worker", "--campaign", str(campaign),
            "--output", str(output), "--index", str(index), "--attempt", str(attempt),
            "--lease", *(str(fd) for fd in lease)]
    with log_path.open("xb") as log:
        return subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, pass_fds=tuple(lease), start_new_session=True)


def _state(output, status, active, pending, results, error=None, cooling=None, total_entries=None):
    value = {"status": status, "updated_unix_ns": time.time_ns(), "science_pass": False,
             "total_entries": total_entries,
             "entries_complete": len({r["entry"] for r in results if r["capture"] == "COMPLETE"}),
             "active": [{k: v for k, v in row.items() if k != "process"} for row in active.values()],
             "pending_primary": sum(len(q) for q in pending.values()),
             "primary_complete": sum(r["attempt"] == 0 and r["capture"] == "COMPLETE" for r in results),
             "attempts_finished": len(results), "aa_rejected": sum(r.get("aa", {}).get("status") == "NOT_ADMITTED" for r in results),
             "primary_aa_passed": sum(r["attempt"] == 0 and r.get("aa", {}).get("status") == "PASS" for r in results),
             "primary_aa_rejected": sum(r["attempt"] == 0 and r.get("aa", {}).get("status") == "NOT_ADMITTED" for r in results),
             "retry_attempts_finished": sum(r["attempt"] > 0 for r in results),
             "cooling": [{"cpu": cpu, "entry": r[0], "next_attempt": r[1],
                          "remaining_seconds": max(0, r[2] - time.monotonic())} for cpu, r in (cooling or {}).items()],
             "results": results, "error": error}
    temporary = output / ".progress.tmp"
    temporary.write_bytes(encoded(value))
    temporary.replace(output / "progress.json")
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
    text = (f"E06 Parallel Collection | {now} Beijing Time\nstatus: {status}\n"
            f"Complete unit {value['entries_complete']}/{total_entries} (First time completely {value['primary_complete']}) ; Activity worker {len(active)}; Prepare to start the first task {value['pending_primary']}.\n"
            f"Initial A/A: Approved {value['primary_aa_passed']}, rejection {value['primary_aa_rejected']}; The supplementary collection is completed {value['retry_attempts_finished']}.\n"
            f"Cooling wait {len(value['cooling'])}; Reason for stoppage: {error or 'none'}.\n"
            "Complete collection does not mean formal acceptance; all initial and supplementary collection results are retained.\n")
    temporary.write_text(text)
    temporary.replace(output / "progress.txt")


def execute(campaign, output, *, resume=False, worker_script=None, maintenance=None, cooldown_seconds=0,
            operator_sha256=None, window=None, audit_cpus=None, audit_observer=None, audit_separate_filesystems=False):
    """Called only after the normal campaign/build preflight and new-directory check."""
    from process_budget import terminate_group
    from e06_work_queue import enabled as shared_work_queue
    policy = validate(campaign)
    require(policy is not None, "parallel execution policy required")
    pooled = shared_work_queue(policy)
    pending = {cpu: deque(indices) for cpu, indices in queues(policy, campaign["entries"]).items()}
    active, retries, results = {}, {}, []
    from e06_recovery import window_deadline
    deadline = window_deadline(campaign,window)
    error = None
    previous_handlers = {}
    original_affinity = os.sched_getaffinity(0)
    pending_signal, spawning, cleaning = None, False, False
    resume_token = None

    def interrupted(signum, frame):
        nonlocal pending_signal
        pending_signal = signum
        if not spawning and not cleaning:
            raise KeyboardInterrupt(f"parallel campaign received signal {signum}")

    try:
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous_handlers[sig] = signal.signal(sig, interrupted)
        # All descendants are reaped before releasing the shared build/perf locks.
        with performance_host.exclusive() as lease:
            handoffs = handoff.load(output, campaign)
            claims = assignments.load(output, campaign)
            if assignments.dynamic(campaign):
                pending = {c: deque(q) for c, q in assignments.queues(campaign, claims).items()}
            elif handoffs:
                dispatched = {**policy, "entry_cpus": [
                    handoff.resolve(output, campaign, i, handoffs)["execution"]["entry_cpus"][i]
                    for i in range(len(campaign["entries"]))]}
                pending = {c: deque(q) for c, q in queues(dispatched, campaign["entries"]).items()}
            if resume:
                from e06_continuation import audit, begin
                checked = audit(output, campaign,window=window,
                                verification_cpus=audit_cpus,on_verified=audit_observer,
                                separate_filesystems=audit_separate_filesystems)
                resume_token = begin(output, checked, controller_sha256=sha(Path(__file__).read_bytes()),
                                     operator_sha256=operator_sha256)
                results = checked['results']
                pending = {cpu: deque(i for i in queue if i in checked['pending_entries'])
                           for cpu, queue in pending.items()}
                for index in sorted({r['entry'] for r in results}):
                    last = max((r for r in results if r['entry'] == index), key=lambda r: r['attempt'])
                    if retry_needed(policy, last, last['attempt']):
                        remaining = max(0, (last['finished_unix_ns'] / 1e9 + policy['retry_cooldown_seconds']) - time.time())
                        cpu = last['cpu']
                        require(cpu not in retries, 'multiple outstanding retries on one lane')
                        retries[cpu] = (index, last['attempt'] + 1, time.monotonic() + remaining)
                print(json.dumps({"status":"CONTINUATION_CAPTURE_READY", "operator_sha256":operator_sha256,
                                  "handoffs":{g:sha(encoded(r)) for g,r in handoffs.items()},
                                  "science_pass":False}), flush=True)
            require(policy["controller_cpu"] in original_affinity, "controller CPU outside allowed affinity")
            os.sched_setaffinity(0, {policy["controller_cpu"]})
            if cooldown_seconds:
                require(type(cooldown_seconds) is int and 0 < cooldown_seconds <= 300, 'invalid continuation cooldown')
                _state(output, 'COOLDOWN_BEFORE_CAPTURE', {}, pending, results, total_entries=len(campaign['entries']))
                print(f'COOLDOWN_BEFORE_CAPTURE seconds={cooldown_seconds}', flush=True)
                time.sleep(cooldown_seconds)
            try:
                while active or retries or any(pending.values()):
                    require(time.time_ns() < deadline, "maintenance window ended; partial data retained")
                    free = shutil.disk_usage(output).free
                    require(free >= policy["minimum_run_free_bytes"], "runtime disk guard; partial data retained")
                    for cpu, row in list(active.items()):
                        code = row["process"].poll()
                        if code is None:
                            continue
                        path = output / "attempts" / f"{row['entry']:03}-{row['attempt']:02}.json"
                        require(code == 0 and path.is_file(), f"worker exited without a complete result: {row}; exit={code}")
                        result = read(path)
                        actual = handoff.resolve(output, campaign, row["entry"], handoffs)
                        require((result.get("entry"), result.get("attempt"), result.get("cpu"), result.get("campaign_sha256")) ==
                                (row["entry"], row["attempt"], cpu, sha(encoded(actual))), "worker result binding drift")
                        handoff.check_attempt(output, campaign, result, handoffs)
                        results.append(result)
                        print(f"entry={row['entry']} attempt={row['attempt']} cpu={cpu} "
                              f"capture={result['capture']} aa={result.get('aa', {}).get('status', 'not-applicable')}", flush=True)
                        del active[cpu]
                        require(result["capture"] != "FATAL", f"worker validation/source failure: {result.get('error')}")
                        if maintenance is not None and hasattr(maintenance, 'observe'):
                            maintenance.observe(output, result)
                        if retry_needed(policy, result, row["attempt"]):
                            retries[cpu] = (row["entry"], row["attempt"] + 1,
                                            time.monotonic() + policy["retry_cooldown_seconds"])
                    preview, transfers = (assignments.offers(campaign, pending, claims, active, retries)
                                          if assignments.dynamic(campaign) else (pending, {}))
                    if maintenance is not None and hasattr(maintenance, 'assess'):
                        drain_for_storage = maintenance.assess(output, policy, active=active,
                                                              pending=preview, retries=retries)
                    else:
                        drain_for_storage = maintenance is not None and maintenance.needed(output, policy)
                    if drain_for_storage and hasattr(maintenance, 'pressure'):
                        maintenance.pressure(active, now=time.time())
                    if drain_for_storage and not active:
                        _state(output, 'STORAGE_PAUSED', {}, pending, results, cooling=retries,
                               total_entries=len(campaign['entries']))
                        maintenance.compact(output, policy, lease)
                        continue
                    considered = set()
                    for cpu in policy["cpus"]:
                        if pooled:
                            # A refused offer has no owner. Re-offer from the
                            # actual pool so a later eligible CPU can take it.
                            current, transfers = assignments.offers(
                                campaign, pending, claims,
                                {**active, **dict.fromkeys(considered)}, retries)
                            offered_queue = current[cpu]
                        else:
                            offered_queue = preview[cpu]
                        considered.add(cpu)
                        if cpu in active:
                            continue
                        retry = retries.get(cpu)
                        if retry is not None and time.monotonic() < retry[2]:
                            continue
                        if retry is None and not offered_queue:
                            continue
                        # A bounded short queue-head task may use an idle lane
                        # while already active tasks finish before compaction.
                        # Unknown forecasts retain the original drain behavior.
                        candidate = retry[0] if retry else offered_queue[0]
                        if drain_for_storage:
                            if not hasattr(maintenance, 'allow_start') or not maintenance.allow_start(
                                    candidate, cpu, active, now=time.time(),
                                    free=shutil.disk_usage(output).free, deadline=deadline/1e9, policy=policy):
                                continue
                        if maintenance is not None and hasattr(maintenance, 'permit_start'):
                            if not maintenance.permit_start(candidate,cpu,active,run=output,policy=policy):
                                continue
                        required = policy["minimum_start_free_bytes"] + (len(active) + 1) * policy["reserve_per_worker_bytes"]
                        if shutil.disk_usage(output).free < required:
                            require(bool(active), "startup disk guard; no worker can start")
                            continue
                        assignment = None
                        if assignments.dynamic(campaign):
                            assignment = assignments.claim(output, campaign, candidate, cpu)
                            claims[assignment["group"]] = assignment
                            if cpu in transfers:
                                donor, moved = transfers[cpu]
                                pending[donor] = deque(i for i in pending[donor] if i not in moved)
                                pending[cpu].extend(moved)
                        queue = pending[cpu]
                        index, attempt = (retry[0], retry[1]) if retry else (queue.popleft(), 0)
                        require(index == candidate, "dispatch candidate changed during group transfer")
                        retries.pop(cpu, None)
                        spawning = True
                        try:
                            selected_campaign = handoff.campaign_path(output, campaign, index, handoffs)
                            if worker_script is None:
                                process = _spawn(selected_campaign, output, index, attempt, lease)
                            else:
                                process = _spawn(selected_campaign, output, index, attempt, lease,
                                                 worker_script=worker_script)
                            row = {"process": process, "pid": process.pid, "cpu": cpu, "entry": index,
                                   "attempt": attempt, "started_unix_ns": time.time_ns(),
                                   "concurrent_entries_at_start": [r["entry"] for r in active.values()],
                                   **assignments.fields(assignment)}
                            active[cpu] = row
                            if drain_for_storage and hasattr(maintenance, 'started'):
                                maintenance.started(cpu)
                        finally:
                            spawning = False
                        if pending_signal is not None:
                            raise KeyboardInterrupt(f"parallel campaign received signal {pending_signal}")
                        write_new(output / "starts" / f"{index:03}-{attempt:02}.json",
                                  {k: v for k, v in row.items() if k != "process"})
                    _state(output, "RUNNING", active, pending, results, cooling=retries, total_entries=len(campaign["entries"]))
                    if active or retries:
                        time.sleep(1)
            finally:
                cleaning = True
                for row in active.values():
                    terminate_group(row["process"])
        selected = select_attempts(results, len(campaign["entries"]))
        require(handoff.load(output, campaign) == handoffs, "handoff ledger changed during capture")
        continuation = {}
        if resume_token is not None:
            from e06_continuation import verify
            continuation['continuations'] = verify(output, campaign)
        write_new(output / "completed.json", {"status": "EXECUTED_NOT_ADMITTED", "science_pass": False, **continuation,
                  **({"handoffs": {g: sha(encoded(r)) for g, r in handoff.load(output, campaign).items()}}
                     if handoffs else {}),
                  **({"assignments": {g: sha(encoded(r)) for g, r in assignments.load(output, campaign).items()}}
                     if assignments.dynamic(campaign) else {}),
                  "runs": [str(destination(output, i, e, selected[i]).relative_to(output))
                           for i, e in enumerate(campaign["entries"])],
                  "selected_attempts": selected, "attempts": results, "retry_selection": policy["retry_selection"]})
        _state(output, "EXECUTED_NOT_ADMITTED", {}, pending, results, total_entries=len(campaign["entries"]))
    except BaseException as failure:
        error = f"{type(failure).__name__}: {failure}"
        failure_record = {"error": error, "science_pass": False,
                          "attempts": results, "restart": "retain all attempts; audit before continuing whole entries"}
        if resume_token is not None:
            from e06_continuation import stop
            stop(output, resume_token, failure_record)
        elif not resume:
            write_new(output / "interrupted.json", failure_record)
        if not resume or resume_token is not None:
            _state(output, "STOPPED_NOT_ADMITTED", {}, pending, results, error, total_entries=len(campaign["entries"]))
        raise
    finally:
        os.sched_setaffinity(0, original_affinity)
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", action="store_true", required=True)
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--index", type=int, required=True)
    parser.add_argument("--attempt", type=int, required=True)
    parser.add_argument("--lease", nargs=2, type=int, required=True)
    args = parser.parse_args()
    result = worker(args.campaign, args.output, args.index, args.attempt, args.lease)
    print(f"capture={result['capture']} entry={args.index} attempt={args.attempt}", flush=True)
