"""Append-only recovery of externally interrupted captures and window authority.

An interruption snapshot is not a successful run seal. Original seals and raw
bytes remain untouched; only a whole new attempt may become selected evidence.
"""
from pathlib import Path
import time

from storage import sha as file_sha
from t6_scan import encoded, read, require, sha, write_new
import e06_assignments as assignments
import e06_handoff as handoff

CAPTURE_RECORD = 'operations/window-interruption.json'
WINDOW_SCHEMA = 'txplane.e06-window-authorization.v1'
WINDOW_STOPS = ('KeyboardInterrupt: parallel campaign received signal 15',
                'ValueError: maintenance window ended; partial data retained')


def window_deadline(campaign, window, *, live=True):
    import e06_parallel
    policy = e06_parallel.validate(campaign)
    require(policy is not None, 'window requires parallel policy')
    if window is None:
        return policy['deadline_unix_ns']-policy['deadline_margin_seconds']*10**9
    require(window.get('schema') == WINDOW_SCHEMA and window.get('campaign_sha256') == sha(encoded(campaign)),
            'window campaign binding differs')
    require(window.get('cpus') == policy['cpus'] and window.get('exclusive_smt') is True,
            'window CPU/SMT authorization differs')
    start, end = window.get('starts_unix_ns'), window.get('deadline_unix_ns')
    require(type(start) is int and type(end) is int and 0 < start < end
            and end > policy['deadline_unix_ns'], 'invalid extended window')
    require(isinstance(window.get('authorization'),str) and window['authorization'].strip()
            and window.get('science_pass') is False, 'missing window authorization')
    deadline = end-policy['deadline_margin_seconds']*10**9
    if live: require(start <= time.time_ns() < deadline, 'authorized window is not active')
    return deadline


def _binding(path, campaign_sha256, binding):
    from stage_experiment import check_campaign_binding
    metadata=read(path/'run.json')
    require(metadata.get('campaign_sha256') == campaign_sha256
            and metadata.get('campaign_execution') == binding, 'interrupted capture binding differs')
    check_campaign_binding(path,metadata)


def _incomplete(path):
    jobs=read(path/'config/selection.json')['jobs']
    directories=sorted(p for p in (path/'raw').iterdir() if p.is_dir())
    require(directories and len(directories)<=len(jobs)
            and [p.name for p in directories]==[f'{i:04}' for i in range(len(directories))],
            'interrupted raw directory sequence differs')
    failed=False
    for index,directory in enumerate(directories):
        attempt=directory/'attempt.json'
        if not attempt.exists():
            require(index==len(directories)-1 and (directory/'request.json').is_file(),
                    'missing non-final capture attempt')
            failed=True; continue
        row=read(attempt)
        require(row.get('index')==index, 'interrupted attempt index differs')
        if row.get('returncode')==0 and row.get('outcome')=='finished': continue
        require(index==len(directories)-1 and row.get('outcome')=='interrupted'
                and row.get('returncode') in (-15,-9,-2), 'not an external capture interruption')
        failed=True
    require(failed or len(directories)<len(jobs), 'complete capture cannot be relabelled incomplete')


def capture_snapshot(path, campaign, start, *, stop_sha256, finished_unix_ns):
    from main import evidence_files
    binding={k:start[k] for k in ('entry','attempt','cpu')}
    _binding(path,sha(encoded(campaign)),binding)
    _incomplete(path)
    files=evidence_files(path)
    old=read(path/'checksums.json')
    require(old.get('schema_version')==1 and all(files.get(k)==v for k,v in old['files'].items()),
            'previously sealed capture changed')
    return {'schema':'txplane.e06-interrupted-capture.v1', 'capture':'INCOMPLETE',
            'campaign_sha256':sha(encoded(campaign)), 'binding':binding,
            'stop_sha256':stop_sha256, 'start':start, 'finished_unix_ns':finished_unix_ns,
            'original_checksums_sha256':file_sha(path/'checksums.json'), 'files':files, 'science_pass':False}


def verify_capture(path,row):
    from main import evidence_files
    record=read(path/CAPTURE_RECORD)
    require(sha(encoded(record))==row.get('interruption_sha256')
            and record.get('schema')=='txplane.e06-interrupted-capture.v1'
            and record.get('capture')==row.get('capture')=='INCOMPLETE', 'interruption snapshot binding differs')
    binding={k:row[k] for k in ('entry','attempt','cpu')}
    require(record['binding']==binding and record['campaign_sha256']==row['campaign_sha256'],
            'interruption identity differs')
    _binding(path,row['campaign_sha256'],binding)
    require(read(path/'run.json').get('campaign_assignment_sha256') == row.get('assignment_sha256'),
            'interrupted assignment digest differs')
    require(file_sha(path/'checksums.json')==record['original_checksums_sha256'], 'original capture seal changed')
    require(evidence_files(path)==record['files'], 'interrupted raw evidence changed')
    old=read(path/'checksums.json')
    require(all(record['files'].get(k)==v for k,v in old['files'].items()), 'interruption hides old content changes')
    _incomplete(path)


def recovery_path(stop):
    return stop.with_name(stop.stem+'-recovery.json')


def _publish(path,value):
    if path.exists(): require(read(path)==value, f'recovery publication differs: {path}')
    else: write_new(path,value)


def prepare(root,campaign,window):
    """Caller holds both collection locks; originals are never rewritten."""
    import e06_parallel as parallel
    from e06_continuation import journals, verify
    window_deadline(campaign,window)
    require(window is not None, 'window recovery needs explicit authorization')
    require(read(root/'campaign.json')==campaign and not (root/'completed.json').exists(), 'wrong/completed recovery campaign')
    prior=journals(root)
    if prior: verify(root,campaign)
    stop=root/'continuations'/prior[-1].name.replace('-start.json','-stop.json') if prior else root/'interrupted.json'
    if recovery_path(stop).exists():
        record=verify_recovery(root,campaign,stop)
        require(record['window']==window,'prepared recovery window differs')
        return record
    stopped=read(stop);progress=read(root/'progress.json')
    require(stopped.get('error') in WINDOW_STOPS, 'not a recoverable window interruption')
    require(progress.get('status')=='STOPPED_NOT_ADMITTED' and progress.get('active')==[]
            and progress.get('results')==stopped['attempts'], 'window recovery requires unchanged stopped progress')
    previous={f"{r['entry']:03}-{r['attempt']:02}.json":r for r in stopped['attempts']}
    starts={p.name:read(p) for p in (root/'starts').glob('*.json')}
    rows={p.name:read(p) for p in (root/'attempts').glob('*.json')}
    require(previous.keys()<=rows.keys()<=starts.keys() and all(rows[k]==v for k,v in previous.items()),
            'stopped attempt history changed')
    added=[];snapshots={};policy=parallel.validate(campaign);stop_digest=file_sha(stop)
    handoffs=handoff.load(root,campaign)
    for name in sorted(starts.keys()-previous.keys()):
        start=starts[name];i,a,cpu=(start[k] for k in ('entry','attempt','cpu'))
        require(type(i) is int and 0<=i<len(campaign['entries']) and type(a) is int
                and 0<=a<policy['maximum_attempts']
                and name==f'{i:03}-{a:02}.json', 'invalid interrupted worker start')
        actual=handoff.check_attempt(root,campaign,start,handoffs)
        assignment=assignments.for_entry(root,actual,i)
        path=parallel.destination(root,i,campaign['entries'][i],a)
        if name in rows:
            row=rows[name]
            require(row['capture']=='INCOMPLETE', 'late complete/fatal result needs independent reconciliation')
            parallel.check_capture(path,row)
        else:
            proof_path=path/CAPTURE_RECORD
            if proof_path.exists():
                proof=read(proof_path)
                require(proof['start']==start and proof['stop_sha256']==stop_digest,'prepared interruption differs')
            else:
                print(f'WINDOW_RECOVERY snapshot entry={i} attempt={a}',flush=True)
                proof=capture_snapshot(path,actual,start,stop_sha256=stop_digest,
                                       finished_unix_ns=progress['updated_unix_ns'])
            row={'entry':i,'attempt':a,'cpu':cpu,'campaign_sha256':sha(encoded(actual)),
                 'run':str(path.relative_to(root)), 'capture':'INCOMPLETE', 'primary':a==0,
                 'started_unix_ns':start['started_unix_ns'], 'finished_unix_ns':proof['finished_unix_ns'],
                 'interruption_sha256':sha(encoded(proof)), 'science_pass':False,
                 **assignments.fields(assignment),
                 'error':'external window interruption; raw retained without resealing; whole-attempt retry required'}
            snapshots[proof_path]=proof
        require({k:row[k] for k in ('entry','attempt','cpu')}=={k:start[k] for k in ('entry','attempt','cpu')}
                and row['campaign_sha256']==sha(encoded(actual)) and row['run']==str(path.relative_to(root))
                and 0<row['started_unix_ns']<row['finished_unix_ns']<=progress['updated_unix_ns'],
                'late/interrupted result binding differs')
        handoff.check_attempt(root,campaign,row,handoffs)
        added.append(row)
    # Check all captures before publishing any new attempt labels.
    for path,proof in snapshots.items(): _publish(path,proof)
    for row in added:
        if 'interruption_sha256' in row: verify_capture(root/row['run'],row)
        _publish(root/'attempts'/f"{row['entry']:03}-{row['attempt']:02}.json",row)
    progress_path=stop.with_name(stop.stem+'-progress.json')
    _publish(progress_path,progress)
    names={str(stop.relative_to(root)), 'campaign.json',str(progress_path.relative_to(root))}
    claim_snapshot=assignments.snapshot(root,campaign)
    names.update(claim_snapshot)
    handoff_snapshot=handoff.snapshot(root,campaign)
    names.update(handoff_snapshot)
    for row in added:
        name=f"{row['entry']:03}-{row['attempt']:02}.json"
        names.update((f'starts/{name}',f'attempts/{name}',row['run']+'/checksums.json'))
        if 'interruption_sha256' in row: names.add(row['run']+'/'+CAPTURE_RECORD)
    record={'schema':'txplane.e06-window-recovery.v1','campaign_sha256':sha(encoded(campaign)),
            **({'assignment_snapshot':claim_snapshot} if assignments.dynamic(campaign) else {}),
            **({'handoff_snapshot':handoff_snapshot} if handoffs else {}),
            'window':window,'stop':str(stop.relative_to(root)), 'added_results':added,
            'retained_files':{name:file_sha(root/name) for name in sorted(names)}, 'science_pass':False}
    _publish(recovery_path(stop),record)
    return verify_recovery(root,campaign,stop)


def verify_recovery(root,campaign,stop,*,run_roots=None):
    from t6_scan import inside
    record=read(recovery_path(stop))
    require(record.get('schema')=='txplane.e06-window-recovery.v1'
            and record.get('campaign_sha256')==sha(encoded(campaign))
            and record.get('stop')==str(stop.relative_to(root)), 'recovery campaign/stop changed')
    window_deadline(campaign,record['window'],live=False)
    stopped=read(stop)
    require(stopped.get('error') in WINDOW_STOPS,'recovery changed original stop')
    prior={(r['entry'],r['attempt']) for r in stopped['attempts']};seen=set()
    progress_path=stop.with_name(stop.stem+'-progress.json')
    progress=read(progress_path)
    require(progress.get('status')=='STOPPED_NOT_ADMITTED' and progress.get('active')==[]
            and progress.get('results')==stopped['attempts'],'recovery stop snapshot changed')
    names={str(stop.relative_to(root)),'campaign.json',str(progress_path.relative_to(root))}
    handoffs=handoff.load(root,campaign)
    handoff.verify_snapshot(root,campaign,record.get('handoff_snapshot',{}),rows=record['added_results'])
    names.update(record.get('handoff_snapshot',{}))
    if assignments.dynamic(campaign):
        assignments.verify_snapshot(root,campaign,record.get('assignment_snapshot'),record['added_results'])
        names.update(record['assignment_snapshot'])
    for row in record['added_results']:
        key=(row['entry'],row['attempt']); name=f'{key[0]:03}-{key[1]:02}.json'
        require(key not in prior and key not in seen and row['capture']=='INCOMPLETE','recovery changed complete/duplicate attempts')
        require(read(root/'attempts'/name)==row,'recovered attempt changed');seen.add(key)
        handoff.check_attempt(root,campaign,row,handoffs)
        handoff.check_attempt(root,campaign,read(root/'starts'/name),handoffs)
        names.update((f'starts/{name}',f'attempts/{name}',row['run']+'/checksums.json'))
        if 'interruption_sha256' in row: names.add(row['run']+'/'+CAPTURE_RECORD)
    require(set(record['retained_files'])==names,'recovery inventory differs')
    for name,digest in record['retained_files'].items():
        target=inside(root,name)
        for run_name,run_path in (run_roots or {}).items():
            if name.startswith(run_name+'/'):
                target=inside(run_path,name[len(run_name)+1:]);break
        require(target.is_file() and file_sha(target)==digest,f'recovery retained evidence changed: {name}')
    return record
