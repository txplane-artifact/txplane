"""Audited continuation at whole-entry boundaries; never resume a raw sequence."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import os
from queue import Queue
import re
import time

import e06_parallel as parallel
import e06_assignments as assignments
import e06_handoff as handoff
from t6_scan import encoded, read, require, sha, write_new

SCHEMA = 'txplane.e06-continuation.v1'
DISK_STOP = 'ValueError: startup disk guard; no worker can start'
STORAGE_STOP = 'ValueError: view changed while packing upper layer'
RECOVERABLE_STOPS = (DISK_STOP, STORAGE_STOP)


def digest(path):
    from storage import sha as file_sha
    return file_sha(path)


def journals(root):
    return sorted((root / 'continuations').glob('*-start.json'))


def stopped_results(root,campaign,stop,*,run_roots=None):
    stopped=read(stop)
    if stopped.get('error') in RECOVERABLE_STOPS: return stopped['attempts'],None
    from e06_recovery import WINDOW_STOPS, recovery_path, verify_recovery
    require(stopped.get('error') in WINDOW_STOPS,'unsupported continuation interruption')
    recovery=verify_recovery(root,campaign,stop,run_roots=run_roots)
    path=recovery_path(stop)
    return stopped['attempts']+recovery['added_results'], {'path':str(path.relative_to(root)),'sha256':digest(path)}


def verify(root, campaign, *, run_roots=None):
    paths = journals(root)
    require(paths, 'interrupted campaign needs a verified continuation journal')
    previous = None
    for number, path in enumerate(paths, 1):
        require(path.name == f'{number:03}-start.json', 'missing continuation history')
        record = read(path)
        require(record.get('schema') == SCHEMA and record.get('campaign_sha256') == sha(encoded(campaign)),
                'continuation campaign changed')
        require(record.get('previous_journal_sha256') == previous, 'continuation chain changed')
        require(record.get('scope') == 'whole-entries-only', 'unsupported continuation scope')
        rows = record.get('prior_results')
        require(isinstance(rows, list) and (rows or
                (assignments.dynamic(campaign) and record.get('assignment_snapshot'))),
                'missing prior continuation results')
        stop_name = 'interrupted.json' if number == 1 else f'continuations/{number-1:03}-stop.json'
        stopped_record = read(root / stop_name)
        expected_rows,recovery=stopped_results(root,campaign,root/stop_name,run_roots=run_roots)
        require(record.get('recovery')==recovery, 'continuation recovery binding differs')
        if recovery is not None:
            require(record.get('window')==read(root/recovery['path'])['window'], 'recovery window differs from execution window')
        if record.get('window') is not None:
            from e06_recovery import window_deadline
            window_deadline(campaign,record['window'],live=False)
            require(record['window']['starts_unix_ns']<=record['started_unix_ns']<record['window']['deadline_unix_ns'],
                    'continuation began outside authorized window')
        elif recovery is not None:
            require(False,'window recovery lacks window binding')
        key = lambda row: (row['entry'], row['attempt'])
        require(sorted(expected_rows, key=key) == sorted(rows, key=key),
                'continuation omitted or changed prior results')
        required_files = {'campaign.json', 'interrupted.json', stop_name}
        if assignments.dynamic(campaign):
            claim_snapshot = record.get('assignment_snapshot')
            assignments.verify_snapshot(root, campaign, claim_snapshot, rows)
            required_files.update(claim_snapshot)
        handoff.verify_snapshot(root, campaign, record.get('handoff_snapshot', {}),
                                before_ns=record['started_unix_ns'], rows=rows)
        required_files.update(record.get('handoff_snapshot', {}))
        if recovery is not None: required_files.add(recovery['path'])
        for row in rows:
            name = f"{row['entry']:03}-{row['attempt']:02}.json"
            require(read(root / 'attempts' / name) == row, 'continuation prior attempt changed')
            required_files.update((f'attempts/{name}', f'starts/{name}', row['run'] + '/checksums.json'))
        require(set(record['retained_files']) == required_files, 'continuation retained inventory is incomplete')
        require(record['pending_entries'] == [i for i in range(len(campaign['entries']))
                                             if not any(r['entry'] == i for r in rows)], 'continuation skipped pending entries')
        require(record['started_unix_ns'] > max((r['finished_unix_ns'] for r in rows),
                default=campaign.get('created_unix_ns', 0)), 'continuation preceded old capture')
        for name, expected in record['retained_files'].items():
            from t6_scan import inside
            target = inside(root, name)
            if run_roots is not None:
                for run_name, run_path in run_roots.items():
                    if name.startswith(run_name + '/'):
                        target = inside(run_path, name[len(run_name) + 1:])
                        break
            require(target.is_file() and digest(target) == expected, f'continuation retained evidence changed: {name}')
        previous = digest(path)
    if (root / 'completed.json').is_file():
        require(not paths[-1].with_name(paths[-1].name.replace('-start.json', '-stop.json')).exists(),
                'last continuation is stopped, not completed')
        require(read(root / 'completed.json').get('continuations') ==
                {p.name: digest(p) for p in paths}, 'completion does not bind continuation history')
    return {p.name: digest(p) for p in paths}


def verify_archive(root, campaign, source_paths, selection):
    rows = read(root / 'completed.json')['attempts']
    mapping = {row['run']: (source_paths[row['entry']] if row['attempt'] == selection[row['entry']] else
                           root / 'unselected' / f"{row['entry']:03}-{row['attempt']:02}") for row in rows}
    return verify(root, campaign, run_roots=mapping)


def _capture_devices(root):
    # Metadata only. Include every source the unchanged integrity checker reads,
    # including unsealed files of an interrupted attempt. OverlayFS xino=off
    # exposes lower-file device identities on this campaign host.
    paths=[root/name for name in ('run.json','prepare.json','stdout.log','stderr.log')]
    for name in ('raw','config','events'):paths.extend((root/name).rglob('*'))
    return {path.stat().st_dev for path in paths if path.is_file()}


def _verify_captures(jobs, *, cpus=None, on_verified=None, separate_filesystems=False):
    """Read every byte through the original checker; bound concurrency, not coverage.

    The caller owns the collection locks. No verification thread may outlive
    this function, including on a checksum failure or controller interruption.
    """
    started=time.monotonic()
    completed=0; seals={}
    def check(job):
        path,row=job
        begin=time.monotonic()
        seal=digest(path/'checksums.json')
        parallel.check_capture(path,row)
        require(digest(path/'checksums.json')==seal,'capture seal changed during verification')
        return path,row,time.monotonic()-begin,seal
    def report(result):
        nonlocal completed
        path,row,seconds,seal=result; completed+=1
        seals[path]=seal
        record={'entry':row['entry'],'attempt':row['attempt'],'completed':completed,'total':len(jobs),
                'verification_seconds':seconds,'elapsed_seconds':time.monotonic()-started,
                'verification_cpus':cpus,'science_pass':False}
        if on_verified is not None:on_verified(record)
        print(f"Continuation verified {completed}/{len(jobs)}: entry={row['entry']} "
              f"attempt={row['attempt']} seconds={seconds:.3f}",flush=True)
    if cpus is None:
        for job in jobs:report(check(job))
        return seals
    assignments=Queue()
    for cpu in cpus:assignments.put(cpu)
    def pin():os.sched_setaffinity(0,{assignments.get_nowait()})
    pool=ThreadPoolExecutor(max_workers=len(cpus),initializer=pin,thread_name_prefix='e06-audit')
    pending={}; source=list(jobs)
    devices={path:(_capture_devices(path) if separate_filesystems else set()) for path,_ in jobs}
    print(f'CONTINUATION_AUDIT_STARTED workers={len(cpus)} jobs={len(jobs)} '
          f'separate_filesystems={int(separate_filesystems)} '
          f'filesystem_groups={len(set().union(*devices.values()))}',flush=True)
    def fill():
        occupied=set().union(*pending.values()) if pending else set()
        while source and len(pending)<len(cpus):
            index=next((i for i,(path,_) in enumerate(source) if not devices[path]&occupied),None)
            if index is None:break
            job=source.pop(index); group=devices[job[0]]
            pending[pool.submit(check,job)]=group;occupied.update(group)
    try:
        fill()
        while pending:
            done,_=wait(pending,return_when=FIRST_COMPLETED)
            # Inspect all completed futures before scheduling any more reads.
            results=[future.result() for future in done]
            for result in results:report(result)
            for future in done:del pending[future]
            fill()
    finally:
        pool.shutdown(wait=True,cancel_futures=True)
    return seals


def audit(root, campaign, *, window=None, verification_cpus=None, on_verified=None, separate_filesystems=False):
    policy = parallel.validate(campaign)
    require(policy is not None and read(root / 'campaign.json') == campaign, 'continuation campaign differs')
    if verification_cpus is not None:
        require(isinstance(verification_cpus,list) and 1<=len(verification_cpus)<=4
                and all(type(cpu) is int for cpu in verification_cpus)
                and len(set(verification_cpus))==len(verification_cpus)
                and set(verification_cpus)<=set(policy['cpus'])
                and set(verification_cpus)<=os.sched_getaffinity(0),'invalid/unallocated verification CPU')
    require(not (root / 'completed.json').exists(), 'collection already completed')
    progress = read(root / 'progress.json')
    require(progress.get('status') == 'STOPPED_NOT_ADMITTED' and progress.get('active') == [],
            'continuation requires a stopped collection without workers')
    prior = journals(root)
    if prior:
        verify(root, campaign)
        stop = root / 'continuations' / prior[-1].name.replace('-start.json', '-stop.json')
    else:
        stop = root / 'interrupted.json'
    interrupted = read(stop)
    expected_rows,recovery=stopped_results(root,campaign,stop)
    if window is not None:
        from e06_recovery import window_deadline
        window_deadline(campaign,window)
    require(recovery is None or window is not None,'window recovery needs active window authorization')
    if recovery is not None:
        require(window==read(root/recovery['path'])['window'], 'recovery window differs from execution window')
    files = sorted((root / 'attempts').glob('*.json'))
    rows = [read(p) for p in files]
    key = lambda row: (row['entry'], row['attempt'])
    claims = assignments.load(root, campaign)
    handoffs = handoff.load(root, campaign)
    require((rows or (assignments.dynamic(campaign) and claims))
            and sorted(expected_rows, key=key) == sorted(rows, key=key)
            and sorted(progress.get('results', []), key=key) == sorted(interrupted['attempts'], key=key),
            'missing or changed stopped attempt history')
    require({p.name for p in files} == {p.name for p in (root / 'starts').glob('*.json')},
            'orphan worker start; do not splice an interrupted capture')
    retained = {'campaign.json': digest(root / 'campaign.json'),
                'interrupted.json': digest(root / 'interrupted.json'),
                str(stop.relative_to(root)): digest(stop)}
    claim_snapshot = assignments.snapshot(root, campaign)
    retained.update(claim_snapshot)
    handoff_snapshot = handoff.snapshot(root, campaign)
    retained.update(handoff_snapshot)
    if recovery is not None: retained[recovery['path']]=recovery['sha256']
    seen = {}; jobs=[]
    for path, row in zip(files, rows):
        i, a = key(row)
        require(type(i) is int and 0 <= i < len(campaign['entries']) and type(a) is int
                and 0 <= a < policy['maximum_attempts'] and (i, a) not in seen, 'invalid/duplicate continuation attempt')
        require(path.name == f'{i:03}-{a:02}.json', 'continuation attempt filename differs')
        actual = handoff.check_attempt(root, campaign, row, handoffs)
        require(row['campaign_sha256'] == sha(encoded(actual)),
                'continuation CPU/campaign changed')
        dest = parallel.destination(root, i, campaign['entries'][i], a)
        require(row['run'] == str(dest.relative_to(root)), 'continuation run path changed')
        require(row['capture'] in ('COMPLETE', 'INCOMPLETE'), 'fatal evidence cannot be continued')
        require(row['started_unix_ns'] < row['finished_unix_ns'], 'invalid continuation interval')
        start = read(root / 'starts' / path.name)
        handoff.check_attempt(root, campaign, start, handoffs)
        require(tuple(start[k] for k in ('entry', 'attempt', 'cpu')) == (i, a, row['cpu']), 'worker start differs')
        if a:
            require((i, a-1) in seen and parallel.retry_needed(policy, seen[i, a-1], a-1), 'unplanned previous retry')
            require(row['started_unix_ns'] >= seen[i, a-1]['finished_unix_ns'] + policy['retry_cooldown_seconds'] * 10**9,
                    'previous retry skipped cooldown')
        jobs.append((dest,row))
        seen[i, a] = row
    seals=_verify_captures(jobs,cpus=verification_cpus,on_verified=on_verified,
                           separate_filesystems=separate_filesystems)
    for path,(dest,row) in zip(files,jobs):
        require(digest(dest/'checksums.json')==seals[dest],'capture seal changed after verification')
        for item in (path, root / 'starts' / path.name, dest / 'checksums.json'):
            retained[str(item.relative_to(root))] = seals[dest] if item==dest/'checksums.json' else digest(item)
    expected_runs = {row['run'] for row in rows}
    actual_runs = {p.name for p in root.iterdir() if re.fullmatch(r'\d{3}-[a-z-]+', p.name) and p.is_dir()}
    actual_runs.update(str(p.relative_to(root)) for p in (root / 'retries').glob('*/attempt-*') if p.is_dir())
    require(actual_runs == expected_runs, 'orphan run directory; preserve it for capture recovery')
    return {'schema': SCHEMA, 'campaign_sha256': sha(encoded(campaign)), 'results': rows,
            **({'assignment_snapshot': claim_snapshot} if assignments.dynamic(campaign) else {}),
            **({'handoff_snapshot': handoff_snapshot} if handoffs else {}),
            'retained_files': retained, 'previous_journal_sha256': digest(prior[-1]) if prior else None,
            **({'window':window} if window is not None else {}),
            **({'recovery':recovery} if recovery is not None else {}),
            'pending_entries': [i for i in range(len(campaign['entries'])) if not any(r['entry'] == i for r in rows)]}


def begin(root, audit, *, controller_sha256, operator_sha256=None):
    for name, expected in audit['retained_files'].items():
        require(digest(root / name) == expected, 'evidence changed after continuation audit')
    number = len(journals(root)) + 1
    path = root / 'continuations' / f'{number:03}-start.json'
    write_new(path, {k: v for k, v in audit.items() if k != 'results'} | {
        'scope': 'whole-entries-only', 'prior_results': audit['results'], 'controller_sha256': controller_sha256,
        'operator_sha256': operator_sha256,
        'started_unix_ns': time.time_ns(), 'science_pass': False})
    return path


def stop(root, token, value):
    write_new(root / 'continuations' / token.name.replace('-start.json', '-stop.json'), value)
