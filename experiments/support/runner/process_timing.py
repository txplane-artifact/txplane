"""Measure a fresh process through exit notification, without timeout polling.

The interval starts immediately before Popen and ends when exit is observed. It
includes process creation and the complete child lifetime, but excludes caller
preparation (hashing, manifest generation, log opening). Callers must report that
preparation separately when reporting end-to-end costs. Exit notification still
has scheduler latency; it is not a kernel-recorded exit timestamp.
"""
from dataclasses import dataclass
import math
import os
import selectors
import subprocess
import threading
import time


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    process_elapsed_ns: int
    wait_method: str
    launch_monotonic_ns: int
    exit_monotonic_ns: int


class _PidfdUnavailable(Exception):
    pass


def _remaining(deadline):
    return None if deadline is None else max(0.0, (deadline - time.monotonic_ns()) / 1e9)


def _pidfd_exit(process, deadline):
    opener = getattr(os, "pidfd_open", None)
    if opener is None:
        raise _PidfdUnavailable
    try:
        descriptor = opener(process.pid)
    except OSError as error:
        # Older kernels, sandbox policy or descriptor exhaustion can make pidfd
        # unavailable. Blocking waitpid in a watcher preserves exit semantics.
        raise _PidfdUnavailable from error
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(descriptor, selectors.EVENT_READ)
            while True:
                if selector.select(_remaining(deadline)):
                    return time.monotonic_ns()
                # A signal may wake a selector before the deadline. An empty
                # event list alone must not turn that wakeup into a timeout.
                if deadline is not None and time.monotonic_ns() >= deadline:
                    return None
    except OSError as error:
        raise _PidfdUnavailable from error
    finally:
        os.close(descriptor)


def run_process(argv, *, cwd=None, env=None, stdout=None, stderr=None, timeout):
    """Run with a deadline and measure launch-to-exit, returning ProcessResult.

    File handles, inherited output and DEVNULL are supported. PIPE is rejected:
    this helper does not drain pipes and must not deadlock a verbose child.
    A timeout kills and reaps the child before raising subprocess.TimeoutExpired.
    The fallback uses blocking waitpid in one thread, never Popen.wait(timeout).
    Like subprocess.run, this API does not promise interruption of Popen itself
    or cleanup of independently launched descendants.
    """
    if stdout == subprocess.PIPE or stderr == subprocess.PIPE:
        raise ValueError("process timing requires file streams or DEVNULL, not PIPE")
    if timeout is not None and (not math.isfinite(timeout) or timeout < 0):
        raise ValueError("timeout must be finite and nonnegative, or None")
    launch = time.monotonic_ns()
    deadline = None if timeout is None else launch + int(timeout * 1e9)
    process = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stdout, stderr=stderr)
    watcher = None
    try:
        method = "pidfd"
        try:
            exited = _pidfd_exit(process, deadline)
        except _PidfdUnavailable:
            method = "blocking-wait-thread"
            finished = threading.Event()
            observed = {}

            def observe():
                try:
                    process.wait()
                    observed["exited"] = time.monotonic_ns()
                except BaseException as error:
                    observed["error"] = error
                finally:
                    finished.set()

            watcher = threading.Thread(target=observe, name="process-exit-wait", daemon=True)
            watcher.start()
            if finished.wait(_remaining(deadline)):
                if "error" in observed:
                    raise observed["error"]
                exited = observed["exited"]
            else:
                exited = None
        if exited is None:
            raise subprocess.TimeoutExpired(argv, timeout)
        returncode = process.wait()
        return ProcessResult(returncode, exited - launch, method, launch, exited)
    finally:
        # Cleanup also covers interrupted waits and errors after process creation.
        # kill() tolerates an already-exited process; wait() reaps without polling.
        if process.returncode is None:
            process.kill()
        process.wait()
        if watcher is not None:
            watcher.join()
