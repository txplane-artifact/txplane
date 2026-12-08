#!/usr/bin/env python3
"""Run the existing summary-policy smoke against the run's frozen inputs."""

import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys


class AdapterInterrupted(KeyboardInterrupt):
    def __init__(self, signum):
        self.signum = signum


def execute(command, inputs):
    """Own the child's separate session, including cancellation and descendants."""
    process = None
    pending_signal = None

    def interrupt(signum, _frame):
        nonlocal pending_signal
        pending_signal = signum
        # A signal during Popen construction must not lose the new child's PID.
        # Defer raising until assignment completes, then tear down its session.
        if process is not None:
            raise AdapterInterrupted(signum)

    previous = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT)}
    for signum in previous:
        signal.signal(signum, interrupt)
    try:
        try:
            process = subprocess.Popen(
                command, cwd=inputs, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
            if pending_signal is not None:
                raise AdapterInterrupted(pending_signal)
            stdout, stderr = process.communicate(timeout=30)
            return stdout, stderr, process.returncode
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            # A second cancellation must not interrupt descendant cleanup/reaping.
            for signum in previous:
                signal.signal(signum, signal.SIG_IGN)
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
            else:
                stdout, stderr = b"", b""
            if isinstance(error, subprocess.TimeoutExpired):
                stderr += b"\nsummary-policy adapter: timeout after 30 seconds\n"
                return stdout, stderr, 124
            signum = getattr(error, "signum", signal.SIGINT)
            stderr += f"\nsummary-policy adapter: interrupted by signal {signum}\n".encode()
            return stdout, stderr, 128 + signum
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def main():
    sample = Path(os.environ["TXPLANE_SAMPLE_DIR"])
    inputs = Path(os.environ["TXPLANE_INPUT_DIR"])
    seed = int(os.environ["TXPLANE_SEED"])
    iteration = int(os.environ["TXPLANE_ITERATION"])
    script = inputs / "vm/scripts/test_e2e_summary_policy.py"
    sample.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, "-B", str(script), "-v"]
    try:
        stdout, stderr, returncode = execute(command, inputs)
    except OSError as error:
        stdout = b""
        stderr = f"summary-policy adapter: {error}\n".encode()
        returncode = 125

    # Exclusive creation protects prior raw even when this adapter is run alone.
    with (sample / "child.stdout.log").open("xb") as stream:
        stream.write(stdout)
    with (sample / "child.stderr.log").open("xb") as stream:
        stream.write(stderr)
    tests = []
    skipped = []
    for line in stderr.decode("utf-8", errors="replace").splitlines():
        match = re.fullmatch(
            r"(test_\w+) \((?:__main__\.)?(SummaryPolicyTests|ExplicitKernelInventoryTests)(?:\.\1)?\) \.\.\. (.+)",
            line,
        )
        if match:
            name = match[2] + "." + match[1]
            tests.append(name)
            if match[3].startswith("skipped"):
                skipped.append(name)
    result = {
        "schema_version": 1,
        "case_id": "E08-SUMMARY-POLICY",
        "run_kind": "fixture-only",
        "fixture_kind": "synthetic",
        "seed": seed,
        "iteration": iteration,
        "terminal_status": "ok" if returncode == 0 else "test-failure",
        "tests": tests,
        "skipped": skipped,
        "returncode": returncode,
    }
    with (sample / "result.json").open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps(result, sort_keys=True))
    return 0 if returncode == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
