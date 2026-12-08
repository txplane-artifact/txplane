"""Bound external steps and reap their process group, including orphan children.

Wall deadlines are supervision, never service-time observations. Callers must
persist the returned outcome even on timeout; incomplete samples are not retries.
"""
import os
import signal
import subprocess
import threading
import time
from pathlib import Path


_INTERRUPTIONS = 0


def interruption_count():
    """Per-process cancellation generation, for callers supervising many steps."""
    return _INTERRUPTIONS


def descendant_handles(parent):
    """Linux pidfds prevent PID reuse while cancelling nested setsid runners."""
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return []
    parents = {}
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            parents[int(path.parent.name)] = int(path.read_text().rsplit(") ", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
    descendants = {parent}
    while True:
        more = {pid for pid, ppid in parents.items() if ppid in descendants} - descendants
        if not more:
            break
        descendants.update(more)
    handles = []
    for pid in descendants - {parent}:
        fd = None
        try:
            # Recheck parent to avoid signalling a reused or reparented PID.
            fd = os.pidfd_open(pid)
            ppid = int(Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[1])
            if ppid == parents[pid]:
                handles.append(fd)
            else:
                os.close(fd)
        except (OSError, ValueError, IndexError):
            if fd is not None and fd not in handles:
                os.close(fd)
            continue
    return handles


def terminate_group(process, grace=2):
    handles = descendant_handles(process.pid)
    def send(sig):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass
        for fd in handles:
            try:
                signal.pidfd_send_signal(fd, sig)
            except ProcessLookupError:
                pass
    send(signal.SIGTERM)
    # The leader may exit before children ignoring TERM. Waiting only for the
    # leader is insufficient; always finish the group after the grace period.
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        process.poll()
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            if not handles:
                break
        time.sleep(min(.02, max(0, deadline-time.monotonic())))
    # A supervised worker can be completing Popen when TERM arrives. Capture
    # its newly registered child before killing the worker; the first snapshot
    # may predate that child's fork. Existing pidfds also cover reparented rows.
    if process.poll() is None:
        handles.extend(descendant_handles(process.pid))
    send(signal.SIGKILL)
    process.wait()
    for fd in handles:
        os.close(fd)


def run(command, *, timeout, cwd, env=None, stdout=None, stderr=None, grace=2, cancelled=None,
        on_start=None):
    selected=os.environ if env is None else env
    if selected.get('TXPLANE_ARTIFACT_POLICY')=='reuse-only' and command:
        compiler=Path(str(command[0])).name
        if compiler in ('make','rustc') or (compiler=='cargo' and any(v in command[1:] for v in
                ('build','b','rustc','test','t','bench','run','r','check','c'))):
            raise ValueError('compiler invocation inside concurrent measurement; prepare verified artifacts first')
    from experiment_timing import stage, command_task
    paths=[p.name for p in (stdout,stderr) if hasattr(p,'name') and isinstance(p.name,str)]
    phase='Compile' if any(str(v) in ('cargo','make','rustc') for v in command[:2]) else 'Execute sub-task'
    with stage(phase,command_task(command),paths=paths) as timing:
        result=_run(command,timeout=timeout,cwd=cwd,env=env,stdout=stdout,stderr=stderr,
                    grace=grace,cancelled=cancelled,on_start=on_start)
        timing['status']=result[2]+': '+str(result[0])
        return result


def _run(command, *, timeout, cwd, env=None, stdout=None, stderr=None, grace=2, cancelled=None,
         on_start=None):
    global _INTERRUPTIONS
    if not isinstance(timeout, (int, float)) or not 0 < timeout < float("inf"):
        raise ValueError("finite positive step timeout required")
    if threading.current_thread() is not threading.main_thread():
        raise ValueError("process supervision requires the main thread for signal handling")
    started = time.monotonic()
    process = None
    pending_signal = None
    cleaning = False
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}

    def interrupt(signum, frame):
        nonlocal pending_signal
        global _INTERRUPTIONS
        pending_signal = signum
        _INTERRUPTIONS += 1
        # Popen can receive a signal after fork but before returning its handle.
        # Defer the exception until assignment completes; do not mask signals in
        # the child or let a second signal interrupt process-group reclamation.
        if process is not None and not cleaning:
            raise KeyboardInterrupt

    outcome = "finished"
    # Only orchestration children receive the lease. Native execution helpers
    # remove launch-only variables before calling us, so their ABI is unchanged.
    launch_environment = os.environ if env is None else env
    descriptors = ()
    if 'TXPLANE_EXPERIMENT_LEASE' in launch_environment:
        from performance_host import inherited_lease
        descriptors = inherited_lease(launch_environment)
    try:
        for sig in previous:
            signal.signal(sig, interrupt)
        try:
            # A caller may have received cancellation while opening its logs.
            # Check after installing our handlers so the handoff has no gap.
            if pending_signal is not None or (cancelled is not None and cancelled()):
                raise KeyboardInterrupt
            process = subprocess.Popen(command, cwd=cwd, env=env, stdout=stdout,
                                       stderr=stderr, start_new_session=True, pass_fds=descriptors)
            if pending_signal is not None:
                raise KeyboardInterrupt
            if on_start is not None:
                on_start(process)
            process.wait(timeout=max(0, timeout - (time.monotonic() - started)))
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            outcome = "interrupted" if isinstance(error, KeyboardInterrupt) else "timeout"
            if outcome == "interrupted" and pending_signal is None:
                _INTERRUPTIONS += 1
            cleaning = True
            if process is not None:
                terminate_group(process, grace)
        except BaseException:
            cleaning = True
            if process is not None:
                terminate_group(process, grace)
            raise
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return process.returncode if process is not None else None, time.monotonic()-started, outcome
