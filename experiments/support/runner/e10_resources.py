"""Read-only synchronous parent/worker pool observations for E10."""
from contextlib import contextmanager
import os
import threading
from pathlib import Path
import time


def cpu_list(text):
    result = set()
    for part in text.split(','):
        first, _, last = part.partition('-')
        result.update(range(int(first), int(last or first) + 1))
    return sorted(result)


def process(pid):
    root = Path('/proc') / str(pid)
    try:
        stat = (root/'stat').read_text().rsplit(')', 1)[1].split()
        status = dict(line.split(':',1) for line in (root/'status').read_text().splitlines() if ':' in line)
        def number(key): return int(status[key].split()[0]) if key in status else None
        pss = None
        try:
            for line in (root/'smaps_rollup').read_text().splitlines():
                if line.startswith('Pss:'): pss = int(line.split()[1]); break
        except (FileNotFoundError, ProcessLookupError, PermissionError): pass
        children = set(); threads = []
        for task in (root/'task').iterdir():
            try:
                children.update(map(int, (task/'children').read_text().split()))
                task_status = dict(line.split(':',1) for line in (task/'status').read_text().splitlines() if ':' in line)
                threads.append(dict(tid=int(task.name), affinity=cpu_list(task_status['Cpus_allowed_list'].strip())))
            except (FileNotFoundError, ProcessLookupError): pass
        return dict(pid=pid, ppid=int(stat[1]), cgroup=(root/'cgroup').read_text().strip().partition('0::')[2], start_ticks=int(stat[19]),
            user_ticks=int(stat[11]), system_ticks=int(stat[12]), rss_kib=number('VmRSS'),
            pss_kib=pss, threads=number('Threads'), affinity=cpu_list(status['Cpus_allowed_list'].strip()),
            children=sorted(children), task_affinities=threads)
    except (FileNotFoundError, ProcessLookupError): return None


def snapshot(parent):
    started = time.monotonic_ns(); rows = []; pending = [parent]; visited = set()
    while pending:
        pid = pending.pop()
        if pid in visited: continue
        visited.add(pid); row = process(pid)
        if row is None: continue
        rows.append(row); pending.extend(row['children'])
    finished = time.monotonic_ns()
    def total(key):
        return sum(r[key] for r in rows) if rows and all(r[key] is not None for r in rows) else None
    return dict(started_ns=started, finished_ns=finished, processes=rows,
                pool_rss_kib=total('rss_kib'), pool_pss_kib=total('pss_kib'))


def record(parent_pid, interval=.05):
    return dict(schema='txplane.e10.pool-resources.v1', parent_pid=parent_pid,
        tick_hz=os.sysconf('SC_CLK_TCK'), sampler_pid=os.getpid(),
        sampler_affinity=sorted(os.sched_getaffinity(0)), interval_seconds=interval,
        samples=[], timing='one sequential procfs sweep per timestamp; sweep duration retained',
        rss_scope='sum of concurrent parent and descendants; shared pages can be counted more than once',
        memory_claim='no PSS conclusion if any live process lacks smaps_rollup')


def monitor(child, timeout, interval=.05, evidence=None):
    """Keep partial observations available to the caller on timeout/interruption."""
    evidence=record(child.pid,interval) if evidence is None else evidence
    deadline = time.monotonic() + timeout
    while child.poll() is None:
        evidence['samples'].append(snapshot(child.pid))
        if time.monotonic() >= deadline: raise TimeoutError('E10 native batch timeout')
        time.sleep(interval)
    return evidence


@contextmanager
def observe_membership(evidence, group):
    """Capture short-lived native children between the regular 50 ms memory sweeps."""
    if group is None:
        yield
        return
    stop = threading.Event()
    rows = []
    seen = set()
    errors = []
    def sample():
        try:
            while not stop.is_set():
                for item in (group/'cgroup.procs').read_text().split():
                    pid = int(item)
                    if pid in seen:
                        continue
                    proc = Path('/proc')/item
                    try:
                        stat = (proc/'stat').read_text().rsplit(')',1)[1].split()
                        affinity = sorted(os.sched_getaffinity(pid))
                        member = (proc/'cgroup').read_text().strip().partition('0::')[2]
                        rows.append(dict(pid=pid, ppid=int(stat[1]),start_ticks=int(stat[19]),comm=(proc/'comm').read_text().strip(),
                                         affinity=affinity,cgroup=member,monotonic_ns=time.monotonic_ns()))
                        seen.add(pid)
                    except (ProcessLookupError, FileNotFoundError):
                        pass
                stop.wait(.001)
        except Exception as error:
            errors.append(repr(error))
    observer = threading.Thread(target=sample, name='e10-cgroup-observer')
    observer.start()
    try:
        yield
    finally:
        stop.set()
        observer.join()
        evidence['membership_observations'] = rows
        evidence['membership_interval_seconds'] = .001
        if errors:
            raise RuntimeError('short batch membership observer failed: '+str(errors))


def verify(record, parent, workers, cpus):
    if record['parent_pid'] != parent: raise ValueError('E10 pool parent identity differs')
    required = {parent, *workers}; seen = set(); peaks = {'rss_kib': [], 'pss_kib': []}
    identities = {}; ticks = {}; incomplete = set()
    for sample in record['samples']:
        if sample['finished_ns'] < sample['started_ns']: raise ValueError('E10 pool clock reversed')
        for row in sample['processes']:
            pid = row['pid']; seen.add(pid)
            if pid in identities and identities[pid] != row['start_ticks']: raise ValueError('E10 PID was reused')
            identities[pid] = row['start_ticks']
            if not set(row['affinity']) <= set(cpus): raise ValueError('E10 worker/coordinator escaped total CPU budget')
            for task in row.get('task_affinities', []):
                if not set(task['affinity']) <= set(cpus): raise ValueError('E10 thread escaped total CPU budget')
            value = row.get('user_ticks',0) + row.get('system_ticks',0)
            if pid in ticks and value < ticks[pid][-1]: raise ValueError('E10 cumulative CPU ticks reversed')
            ticks.setdefault(pid,[]).append(value)
        for field in peaks:
            rows = sample['processes']
            values = [row[field] for row in rows]
            if any(value is not None and (type(value) is not int or value < 0) for value in values):
                raise ValueError('E10 invalid per-process memory observation')
            expected = sum(values) if rows and all(value is not None for value in values) else None
            value = sample['pool_'+field]
            if value != expected:
                raise ValueError('E10 pool memory sum differs from process observations')
            if rows and expected is None: incomplete.add(field)
            if value is not None: peaks[field].append(value)
    membership = record.get('membership_observations', [])
    parents = {r['pid']:r['ppid'] for r in membership}
    if len(parents) != len(membership):
        raise ValueError('duplicate cgroup process identity')
    for row in membership:
        pid = row['pid']
        ancestor = pid
        ancestors = set()
        while ancestor != parent and ancestor in parents and ancestor not in ancestors:
            ancestors.add(ancestor)
            ancestor = parents[ancestor]
        if ancestor != parent or (pid in workers and row['ppid'] != parent):
            raise ValueError('unrelated process in the native cgroup')
        if row['cgroup'] != '/txplane-e10-benchmark' or not row['affinity'] or not set(row['affinity']) <= set(cpus):
            raise ValueError('independent membership observation escaped budget')
        if pid in identities and row['start_ticks'] != identities[pid]:
            raise ValueError('independent membership observed PID reuse')
        identities[pid] = row['start_ticks']
        seen.add(pid)
    if not required <= seen: raise ValueError('E10 pool record missed an execution worker or coordinator')
    return dict(status='PASS', process_ids=sorted(seen),
        peak_sampled_pool_rss_kib=max(peaks['rss_kib'],default=None) if 'rss_kib' not in incomplete else None,
        peak_sampled_pool_pss_kib=max(peaks['pss_kib'],default=None) if 'pss_kib' not in incomplete else None,
        partial_observed_peaks_kib={field:max(values,default=None) for field,values in peaks.items()},
        incomplete_memory_fields=sorted(incomplete),
        maximum_sweep_ns=max((s['finished_ns']-s['started_ns'] for s in record['samples']), default=None),
        observed_cpu_seconds_lower_bound=sum(v[-1]-v[0] for v in ticks.values())/record.get('tick_hz',os.sysconf('SC_CLK_TCK')),
        cpu_scope='observed process lifetime including initialization and warmup; sampled endpoints miss start/end work, not timed-batch utilization',
        limitation=record['rss_scope'], sampler_affinity=record['sampler_affinity'])
