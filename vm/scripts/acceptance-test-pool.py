#!/usr/bin/env python3
"""Bounded, isolated libtest processes. Results are always new, never cached."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def workers(value=None):
    if value is not None and str(value) not in ('1', '2', '3', '4'):
        raise ValueError('TXPLANE_TEST_JOBS must be 1 through 4')
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
    from txplane_config import resolve
    overrides = {} if value is None else {'build.parallelism.test_jobs': int(value)}
    return resolve(overrides=overrides)['effective']['build']['parallelism']['test_jobs']


def freeze_executable(messages, target, destination):
    """Consume Cargo's actual executable, never glob for a guessed deps path."""
    found = set()
    for line in Path(messages).read_text().splitlines():
        row = json.loads(line)
        if (row.get('reason') == 'compiler-artifact' and row.get('target', {}).get('name') == target
                and row.get('profile', {}).get('test') and row.get('executable')):
            found.add(Path(row['executable']).resolve())
    if len(found) != 1:
        raise ValueError('expected exactly one Cargo test executable: ' + target)
    source = found.pop()
    if not source.is_file() or not os.access(source, os.X_OK):
        raise ValueError('test executable missing/not executable')
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=False)
    binary = destination / target
    shutil.copy2(source, binary)
    checksum = hashlib.sha256(binary.read_bytes()).hexdigest()
    if checksum != hashlib.sha256(source.read_bytes()).hexdigest():
        raise ValueError('executable changed during delivery')
    binary.chmod(0o555)
    write(destination / 'executable.json', dict(source=str(source), executable=str(binary.resolve()), sha256=checksum))
    return binary.resolve()


def validate_jobs(jobs):
    if not isinstance(jobs, list) or not jobs:
        raise ValueError('empty job inventory')
    seen, outputs = set(), set()
    for job in jobs:
        name = job['id']
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name) or name in seen:
            raise ValueError('invalid/duplicate job id')
        seen.add(name)
        if not job['argv'] or not all(isinstance(a, str) for a in job['argv']):
            raise ValueError('invalid job argv')
        if not Path(job['cwd']).is_absolute() or not Path(job['cwd']).is_dir():
            raise ValueError('job cwd must be an existing absolute path')
        if job.get('expected_tests', 1) != 1:
            raise ValueError('only one exact libtest method per job is supported')
        timeout = job.get('timeout_seconds')
        if timeout is not None and (not isinstance(timeout, (int, float)) or
                                    not math.isfinite(timeout) or timeout <= 0):
            raise ValueError('timeout must be finite and positive')
        for key in ('log', 'evidence'):
            if not job.get(key):
                continue
            path = Path(job[key])
            if not path.is_absolute() or path.exists() or path.is_symlink() or str(path.resolve()) in outputs:
                raise ValueError('existing/duplicate/nonabsolute job output: ' + str(path))
            outputs.add(str(path.resolve()))
        if not job.get('log'):
            raise ValueError('job log required')


def run_jobs(jobs, count, output_dir):
    count = workers(count)
    validate_jobs(jobs)
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=False)
    write(output / 'jobs.json', jobs)
    started = time.monotonic()
    active, results = {}, {}
    pending = iter(jobs)
    cancelled = [0]
    old = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        old[sig] = signal.signal(sig, lambda number, frame: cancelled.__setitem__(0, number))

    def kill_group(process, sig):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass

    def launch(job):
        private = output / job['id']
        private.mkdir()
        (private / 'tmp').mkdir()
        env = os.environ | job.get('env', {}) | {'TMPDIR': str((private / 'tmp').resolve()), 'RUST_TEST_THREADS': '1'}
        env.pop('LD_LIBRARY_PATH', None)
        log = Path(job['log'])
        log.parent.mkdir(parents=True, exist_ok=True)
        record = dict(id=job['id'], argv=job['argv'], cwd=job['cwd'], log=str(log),
                      queued_seconds=time.monotonic()-started, started_ns=time.monotonic_ns())
        stream = log.open('x')
        try:
            process = subprocess.Popen(job['argv'], cwd=job['cwd'], env=env, stdout=stream,
                                       stderr=subprocess.STDOUT, start_new_session=True)
        except OSError as error:
            stream.write(str(error)+'\n'); stream.close()
            record.update(status='FAIL', returncode=127, reason=str(error), ended_ns=time.monotonic_ns())
            results[job['id']] = record
            write(private / 'result.json', record)
            return
        active[job['id']] = [job, process, stream, record, None]

    exhausted = False
    try:
        while active or not exhausted:
            while not cancelled[0] and not exhausted and len(active) < count:
                job = next(pending, None)
                if job is None:
                    exhausted = True
                else:
                    launch(job)
            if cancelled[0]:
                for job in pending:
                    results[job['id']] = dict(id=job['id'], status='NOT_RUN', reason='cancelled')
                exhausted = True
            for name, item in list(active.items()):
                job, process, stream, record, killed = item
                elapsed = (time.monotonic_ns()-record['started_ns'])/1e9
                timeout = job.get('timeout_seconds')
                if killed is None and (cancelled[0] or timeout is not None and elapsed >= timeout):
                    record['reason'] = 'cancelled' if cancelled[0] else 'timeout'
                    kill_group(process, signal.SIGTERM)
                    item[4] = time.monotonic()
                if item[4] is not None and time.monotonic()-item[4] >= 1:
                    kill_group(process, signal.SIGKILL)
                rc = process.poll()
                if rc is None:
                    continue
                # Reap/terminate descendants even when the group leader exited first.
                kill_group(process, signal.SIGKILL)
                process.wait(); stream.close()
                text = Path(job['log']).read_text(errors='replace')
                summaries = [line for line in text.splitlines() if line.startswith('test result:')]
                exact = len(summaries) == 1 and re.match(r'^test result: ok\. 1 passed; 0 failed; 0 ignored;', summaries[0])
                evidence = not job.get('evidence') or Path(job['evidence']).is_file()
                record.update(returncode=rc, ended_ns=time.monotonic_ns(), seconds=elapsed,
                              status='PASS' if rc == 0 and exact and evidence and 'reason' not in record else 'FAIL')
                if record['status']=='FAIL' and 'reason' not in record:
                    record['reason']='nonzero exit, invalid exact-test summary, or missing evidence'
                results[name] = record
                write(output / name / 'result.json', record)
                del active[name]
            if active:
                time.sleep(0.02)
    finally:
        for job, process, stream, record, killed in active.values():
            kill_group(process, signal.SIGKILL); process.wait(); stream.close()
        for sig, handler in old.items():
            signal.signal(sig, handler)
    ordered = [results[j['id']] for j in jobs]
    ok = not cancelled[0] and all(row['status']=='PASS' for row in ordered)
    write(output / 'summary.json', dict(schema=1, status='PASS' if ok else 'FAIL', workers=count,
        wall_seconds=time.monotonic()-started, cancelled_signal=cancelled[0], jobs=ordered))
    return 0 if ok else 128+cancelled[0] if cancelled[0] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jobs-file', type=Path)
    parser.add_argument('--workers', type=int, default=workers())
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--cargo-messages', type=Path)
    parser.add_argument('--target')
    args = parser.parse_args()
    if args.cargo_messages and args.target and args.output_dir and not args.jobs_file:
        print(freeze_executable(args.cargo_messages,args.target,args.output_dir))
        return 0
    if args.jobs_file and args.output_dir and not args.cargo_messages:
        jobs = json.loads(args.jobs_file.read_text())
        timeout = os.environ.get('TXPLANE_TEST_TIMEOUT_SECONDS')
        if timeout is not None:
            for job in jobs:
                job.setdefault('timeout_seconds', float(timeout))
        return run_jobs(jobs,args.workers,args.output_dir)
    parser.error('provide jobs-file/output-dir or cargo-messages/target/output-dir')


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError) as error:
        print('acceptance pool: '+str(error),file=sys.stderr)
        sys.exit(2)
