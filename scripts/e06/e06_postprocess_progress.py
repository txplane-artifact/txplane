"""Read-only observation of E06 postprocessing; never opens raw sample content."""
from datetime import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import time
from zoneinfo import ZoneInfo


TERMINAL = {"FAILED", "READY_FOR_FORMAL_REVIEW", "COMPLETE_NOT_ADMITTED"}


def parallel_view(value, state):
    expected = {"VALIDATING_AND_ACCEPTING": "accept", "REPLAYING": "verify", "REPORTING": "report"}.get(state)
    if state == 'FAILED' and value.get('status') == 'FAILED' and value.get('namespace') in {'accept', 'verify', 'report'}:
        expected = value['namespace']
    if not expected or value.get("namespace") != expected:
        return None
    phase = value.get("phase")
    labels = {"validation": "Parallel evidence validation and diagnostic binding", "analysis": "Parallel cost analysis",
              "evidence-analysis": "Coverage, sample statistics, lifecycle, HOST-PATH and failure-boundary analysis",
              "sealing": "Hash and seal referenced files in parallel", "references": "Verify archived references in parallel",
              "figures": "Generate report plots in parallel"}
    if phase not in labels:
        return None
    return {"phase": phase, "step": labels[phase], "completed": value.get("completed"),
            "total": value.get("total"), "unit": None, "parallel_active": value.get("active", []),
            "parallel_workers": value.get("workers"), "checkpoint_reused": value.get("reused", 0),
            "parallel_status": value.get("status"), "storage_policy": value.get("storage_policy"),
            "parallel_error": value.get('error')}


def parse_log(text):
    result = dict(phase="precheck", step="Checking the collection manifest, resumed attempts and interruption evidence before item validation",
                  completed=None, total=None, unit=None)
    patterns = {
        "validating run": ("validation", "Reading and validating semantics", False),
        "capture checked run": ("validation", "Collection checks complete. Binding diagnostic evidence", False),
        "validated run": ("validation", "Unit validation complete", True),
        "analyzing run": ("analysis", "Cost breakdown and residual analysis", False),
        "sealing reference": ("sealing", "Sealing the reference manifest", False),
        "checking reference": ("references", "Checking archived reference integrity", False),
    }
    for line in text.splitlines():
        match = re.match(r"E06 (.+?) (\d+)/(\d+)(?:: ([^;]+))?", line)
        if match and match[1] in patterns:
            phase, step, done = patterns[match[1]]
            result.update(phase=phase, step=step, completed=int(match[2]) - (not done),
                          total=int(match[3]), unit=match[4], last_message=line)
        elif line.startswith("E06 hashing diagnostic once:"):
            result.update(step="Computing the diagnostic summary for this unit", last_message=line)
    return result


def duration(seconds):
    if seconds is None:
        return "unknown"
    minutes, seconds = divmod(max(0, int(seconds)), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m {seconds}s" if hours else f"{minutes}m {seconds}s"


def _tail(path):
    try:
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            stream.seek(max(0, size - 65536))
            return stream.read(65536).decode("utf-8", errors="replace")
    except OSError:
        return ""


def reader_position(pid, evidence_root):
    """Observe descriptor metadata only, so observing never competes for decompression."""
    process = Path('/proc')/str(pid)
    result = {}
    try:
        result['wait_channel'] = (process/'wchan').read_text().strip()
        for descriptor in (process/'fd').iterdir():
            try:
                name = os.readlink(descriptor)
                if not name.startswith(str(evidence_root).rstrip('/') + '/') or not name.endswith('/sequence.json'):
                    continue
                info = (process/'fdinfo'/descriptor.name).read_text()
                position = re.search(r'^pos:\s*(\d+)', info, re.M)
                result.update(current_file=name, file_position=int(position[1]) if position else None,
                              file_bytes=descriptor.stat().st_size)
                break
            except OSError:
                continue
    except OSError:
        pass
    return result


def _activity(service, evidence_root):
    """Read only kernel counters and descriptor names, not large evidence files."""
    result = {}
    group = service.get("ControlGroup")
    if not group or not group.startswith("/") or ".." in Path(group).parts:
        return result
    cgroup = Path("/sys/fs/cgroup") / group.lstrip("/")
    try:
        counters = dict(line.split() for line in (cgroup / "cpu.stat").read_text().splitlines())
        result["cpu_seconds"] = int(counters["usage_usec"]) / 1e6
        result["memory_gib"] = int((cgroup / "memory.current").read_text()) / 2**30
    except (OSError, ValueError, KeyError):
        pass
    try:
        pids = (cgroup / "cgroup.procs").read_text().split()
        for pid in pids:
            process = Path("/proc") / pid
            command = (process / "cmdline").read_bytes().split(b"\0")
            if not any(part.endswith((b"/e06_acceptance.py", b"/e06_archive_operator.py")) for part in command):
                continue
            result["worker_pid"] = int(pid)
            for descriptor in (process / "fd").iterdir():
                try:
                    name = os.readlink(descriptor)
                    if not name.startswith(str(evidence_root).rstrip("/") + "/"):
                        continue
                    info = (process / "fdinfo" / descriptor.name).read_text()
                    position = re.search(r"^pos:\s*(\d+)", info, re.M)
                    result["current_file"] = name
                    result["file_position"] = int(position[1]) if position else None
                    result["file_bytes"] = descriptor.stat().st_size
                    break
                except OSError:
                    continue
            if result.get('current_file'):
                break
    except (OSError, ValueError):
        pass
    return result


def service_status(service_unit):
    if not service_unit:
        return {"ActiveState": "unknown"}
    try:
        response = subprocess.run([
            "systemctl", "--user", "show", service_unit,
            "-p", "ActiveState", "-p", "SubState", "-p", "Result", "-p", "MainPID",
            "-p", "ControlGroup", "-p", "ExecMainStartTimestampMonotonic",
            "-p", "ExecMainExitTimestampMonotonic"], capture_output=True, text=True, timeout=10)
        service = dict(line.split("=", 1) for line in response.stdout.splitlines() if "=" in line)
        if not response.returncode:
            return service
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {"ActiveState": "unknown"}


def observe(output, status, evidence_root, previous=None, *, service_unit=None):
    output = Path(output)
    previous = previous or {}
    stamp = time.time()
    state = status.get("status", "UNKNOWN")
    filename = "verify.log" if state == "REPLAYING" else "accept.log"
    log = output / filename
    data = parse_log(_tail(log))
    service = service_status(service_unit)
    data.update(status=state, service=service, observed_unix=stamp,
                time=datetime.fromtimestamp(stamp, ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d %H:%M:%S"),
                output=str(output), log=str(log), error=status.get("error"), report=status.get("report"))
    try:
        resume = json.loads((output/'validation-resume.json').read_text())
        available, total = resume['available'], resume['total']
        if type(available) is int and type(total) is int and 0 <= available <= total and total > 0:
            data.update(checkpoint_available=available, validation_total=total)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    start = int(service.get("ExecMainStartTimestampMonotonic", "0")) / 1e6
    end = int(service.get("ExecMainExitTimestampMonotonic", "0")) / 1e6
    data["elapsed_seconds"] = max(0, (end if end >= start and end else time.monotonic()) - start) if start else None
    if state == "REPORTING":
        data.update(phase="reporting", step="Generating report, cost tables and plots", completed=None, total=None, unit=None)
    elif state == "WAITING_FOR_COLLECTION":
        data.update(phase="waiting", step="Waiting for the collection service to finish and exit normally", completed=None, total=None, unit=None)
    try:
        progress = json.loads((output / "processing-progress.json").read_text())
        data.update(parallel_view(progress, state) or {})
        if service.get('ActiveState') == 'active':
            for row in data.get('parallel_active', []):
                row.update(reader_position(row['pid'], evidence_root))
    except (OSError, ValueError, TypeError):
        pass
    try:
        data["log_updated"] = log.stat().st_mtime
        data["log_age_seconds"] = max(0, stamp - data["log_updated"])
    except OSError:
        pass
    data.update(_activity(service, evidence_root))
    same_run = (previous.get("output") == str(output) and previous.get("service", {}).get(
        "ExecMainStartTimestampMonotonic") == service.get("ExecMainStartTimestampMonotonic"))
    interval = stamp - previous.get("observed_unix", stamp)
    if same_run and interval > 0 and "cpu_seconds" in data and "cpu_seconds" in previous:
        delta = data["cpu_seconds"] - previous["cpu_seconds"]
        if delta >= 0:
            data.update(cpu_percent=100 * delta / interval, observation_seconds=interval)
    return data


def render(data):
    state = data.get("status", "UNKNOWN")
    service = data.get("service", {})
    active = service.get("ActiveState", "unknown")
    terminal = state in TERMINAL
    if terminal:
        label = {"FAILED": "Postprocessing failed", "READY_FOR_FORMAL_REVIEW": "Report complete, awaiting formal review",
                 "COMPLETE_NOT_ADMITTED": "Report complete with failed checks"}[state]
    elif active == "active":
        label = "Postprocessing running"
    else:
        label = "Postprocessing service stopped" if active in {"inactive", "failed"} else "Service status unknown"
    lines = [f"E06 postprocessing progress | {data['time']} (Beijing time)", "",
             f"Status: {label}; recorded state: {state}",
             f"Service: {active}/{service.get('SubState', 'unknown')}; elapsed since service start: {duration(data.get('elapsed_seconds'))}"]
    if state == 'FAILED' and 'parallel_active' in data and data.get('total'):
        done, total, reused = data['completed'], data['total'], data['checkpoint_reused']
        label = 'Overall item validation' if data.get('phase') == 'validation' else 'Items completed in this phase before stopping'
        lines.append(f'{label}: {done}/{total} ({100*done/total:.1f}%); {done-reused} new, {reused} reused from checkpoints.')
        if data.get('parallel_error'):
            lines.append('Reason for stopping: ' + data['parallel_error'])
    if not terminal:
        lines.append("Current step: " + ("Archive replay / " if state == "REPLAYING" else "") + data["step"])
        done, total = data.get("completed"), data.get("total")
        if done is not None and total:
            if "parallel_active" in data:
                if data.get('phase') == 'validation':
                    lines.append(f"Overall item validation: {done}/{total} ({100*done/total:.1f}%); "
                                 f"{done-data['checkpoint_reused']} new, {data['checkpoint_reused']} reused from checkpoints.")
                else:
                    lines.append(f"Phase completed: {done}/{total} ({100*done/total:.1f}%); {data['checkpoint_reused']} valid checkpoints reused.")
                lines.append(f"Active postprocessing workers: {len(data['parallel_active'])}/{data['parallel_workers']} (limited by memory budget).")
                if data.get('storage_policy') == 'one-heavy-job-per-squashfs-device':
                    lines.append('Reads from the same compressed image are staggered. Separate images can be read in parallel to reduce decompression cache contention.')
                for row in data['parallel_active']:
                    lines.append(f"  PID {row['pid']}: {row['id']}; elapsed: {duration(time.time() - row['started_unix'])}.")
                    if row.get('file_position') is not None and row.get('file_bytes'):
                        lines.append(f"    Reading {row['file_position']/2**20:.1f}/{row['file_bytes']/2**20:.1f} MiB: {row['current_file']}")
                if data.get('parallel_status') == 'COMPLETE':
                    lines.append("Parallel phase complete. Waiting for aggregation or the next phase.")
            else:
                lines.append(f"Phase completed: {done}/{total}; current unit/reference: {data.get('unit') or 'name missing from log'}")
        else:
            if state == 'VALIDATING_AND_ACCEPTING' and 'checkpoint_available' in data:
                done, total = data['checkpoint_available'], data['validation_total']
                lines.append(f"Existing checkpoints: {done}/{total} ({100*done/total:.1f}%); under review, not yet counted in this run.")
                lines.append('Reviewing the global manifest and previous attempts. Item validation will report completed and new items.')
            else:
                lines.append("Item completion counts are unavailable for this phase. Percentage and remaining time are unknown.")
        if "log_age_seconds" in data:
            lines.append(f"Last log update: {duration(data['log_age_seconds'])} ago. The display refreshes every minute independently of unit completion.")
        if "cpu_percent" in data:
            lines.append(f"Process activity: {data['cpu_percent']:.1f}% CPU over {duration(data['observation_seconds'])} (100% ≈ one core); PID {data.get('worker_pid', service.get('MainPID', 'unknown'))}.")
        elif "cpu_seconds" in data:
            lines.append(f"Cumulative service CPU time: {duration(data['cpu_seconds'])}. Interval utilization appears after the next refresh.")
        if "memory_gib" in data:
            lines.append(f"Service memory including the file cache: {data['memory_gib']:.1f} GiB.")
        if data.get("current_file"):
            lines.append("Open evidence file: " + data["current_file"])
            if data.get("file_position") is not None and data.get("file_bytes"):
                lines.append(f"File read position: {data['file_position'] / 2**20:.1f}/{data['file_bytes'] / 2**20:.1f} MiB (current file only).")
        lines.append("Workflow: validate evidence → analyze costs and acceptance → seal archive references → replay independently → generate reports and plots.")
    if data.get("error"):
        lines.append("Error: " + str(data["error"]))
    lines.extend(["", f"Collection complete: {data.get('collection_complete', '?')}/{data.get('collection_total', '?')} units; "
                  f"A/A: {data.get('aa_pass', '?')} passed, {data.get('aa_not_pass', '?')} did not pass; {data.get('retry_attempts_finished', '?')} retry attempts.",
                  "Formal acceptance is separate. The archive references the original results directory and compressed images."])
    if data.get("report"):
        lines.append("Report directory: " + str(data["report"]))
    lines.extend(["Status file: " + str(Path(data["output"]) / "status.json"),
                  "Validation log:" + data["log"]])
    return lines
