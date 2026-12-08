"""Cooperative complete-block isolation; never suspend a native measurement.

Background processes drain at their natural completion. Waiting measurement
blocks then exclude background work, while lanes of the same measurement job
may share the window. FIFO conflict admission prevents either class starving.
All waits and holds are retained separately from native performance metrics.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import sys
import time
import uuid

from component_reuse import sha

POLICY = 'txplane.complete-block-windows.v1'
DIRECTORY = 'TXPLANE_INTRA_WINDOW_DIRECTORY'
GROUP = 'TXPLANE_INTRA_WINDOW_GROUP'
SCOPE = 'TXPLANE_INTRA_WINDOW_SCOPE'


def enabled(jobs):
    return any(j.get('measurement_scope') == 'complete-block' for j in jobs)


def setup(env, job, directory, argv):
    env = dict(env)
    env.update({DIRECTORY: str(directory), GROUP: job['id'], SCOPE: job.get('measurement_scope', 'job')})
    if job['phase'] != 'measurement':
        argv = [sys.executable, '-B', str(Path(__file__).resolve()), str(job['timeout_seconds']), '--', *argv]
    return env, argv


@contextmanager
def locked(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    with (directory/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = directory/'state.json'
        state = json.loads(path.read_text()) if path.exists() else dict(policy=POLICY, pending=[], holders={})
        if state['policy'] != POLICY:
            raise ValueError('measurement window policy changed')
        yield state
        tmp = path.with_suffix('.new')
        tmp.write_text(json.dumps(state))
        tmp.replace(path)


def event(directory, value):
    with (Path(directory)/'events.jsonl').open('a') as stream:
        stream.write(json.dumps(value, sort_keys=True)+'\n')


def compatible(a, b):
    return a['role'] == b['role'] and (a['role'] == 'background' or a['group'] == b['group'])


@contextmanager
def window(role='measurement', label=None):
    directory = os.environ.get(DIRECTORY)
    if not directory:
        yield None
        return
    if role == 'measurement' and os.environ.get(SCOPE) != 'complete-block':
        # Other measurement entries keep the existing whole-job admission rule.
        yield None
        return
    if role not in ('background', 'measurement'):
        raise ValueError('unknown measurement window role')
    token = uuid.uuid4().hex
    request = dict(token=token, role=role, group=os.environ[GROUP], label=label, pid=os.getpid(), requested_ns=time.time_ns())
    acquired = False
    try:
        with locked(directory) as state:
            state['pending'].append(request)
        while not acquired:
            with locked(directory) as state:
                if state.get('aborted'):
                    raise ValueError('measurement window cohort aborted: '+state['aborted'])
                index = next(i for i,r in enumerate(state['pending']) if r['token'] == token)
                conflicts = [*state['holders'].values(), *state['pending'][:index]]
                if all(compatible(request,r) for r in conflicts):
                    state['pending'].pop(index)
                    request['started_ns'] = time.time_ns()
                    state['holders'][token] = request
                    event(directory, dict(request, event='START'))
                    acquired = True
            if not acquired:
                time.sleep(.01)
        yield request
    finally:
        with locked(directory) as state:
            state['pending'] = [r for r in state['pending'] if r['token'] != token]
            if token in state['holders']:
                state['holders'].pop(token)
                event(directory, dict(request, event='END', finished_ns=time.time_ns(),
                                      failed=sys.exc_info()[0] is not None))


def abort(directory, reason):
    with locked(directory) as state:
        state['aborted'] = reason


def evidence(directory):
    directory = Path(directory)
    path = directory/'events.jsonl'
    value = dict(path=str(path.resolve()), sha256=sha(path), policy=POLICY)
    verify(value)
    return value


def verify(ref, *, measured=(), background=(), intervals=None):
    if ref['policy'] != POLICY or sha(ref['path']) != ref['sha256']:
        raise ValueError('measurement window evidence changed')
    starts, ends = {}, {}
    for line in Path(ref['path']).read_text().splitlines():
        row = json.loads(line)
        target = starts if row['event'] == 'START' else ends
        if row['token'] in target:
            raise ValueError('duplicate measurement window event')
        target[row['token']] = row
    if starts.keys() != ends.keys() or not starts:
        raise ValueError('unclosed or absent measurement windows')
    rows = []
    for token, row in starts.items():
        end = ends[token]
        if end.get('failed') or any(end[k] != v for k,v in row.items() if k!='event') or not row['requested_ns'] <= row['started_ns'] < end['finished_ns']:
            raise ValueError('failed or inconsistent measurement window')
        if intervals and row['group'] in intervals:
            low,high=intervals[row['group']]
            if not low<=row['requested_ns']<=row['started_ns']<end['finished_ns']<=high:
                raise ValueError('measurement window belongs to a different process attempt')
        rows.append(end)
    for role, groups in (('measurement', measured), ('background', background)):
        if not set(groups) <= {r['group'] for r in rows if r['role'] == role}:
            raise ValueError('missing native window participant')
    ordered = sorted(rows, key=lambda r:r['started_ns'])
    active = []
    for row in ordered:
        active = [r for r in active if r['finished_ns'] > row['started_ns']]
        if any(not compatible(row,r) for r in active):
            raise ValueError('background work overlapped a complete measurement block')
        active.append(row)
    return dict(windows=len(rows), wait_seconds=sum(r['started_ns']-r['requested_ns'] for r in rows)/1e9,
                held_seconds=sum(r['finished_ns']-r['started_ns'] for r in rows)/1e9)


if __name__ == '__main__':
    from process_budget import run
    with window('background', 'native-job'):
        code, elapsed, outcome = run(sys.argv[3:], timeout=float(sys.argv[1]), cwd=Path.cwd(), env=os.environ.copy())
        if outcome != 'finished' or code != 0:
            raise ValueError('background native job failed: '+outcome+' / '+str(code))
