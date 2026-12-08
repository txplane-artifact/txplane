#!/usr/bin/env python3
"""Install a prepared operator only in the cooldown after a new maintenance.

Sampling children must be absent after the coordinator is stopped with SIGSTOP.
All old units, progress and transition records are retained. A migration refusal
does not prevent a scheduler upgrade when the original mounted view is intact.
"""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


def read(path):return json.loads(Path(path).read_text())
def require(ok,message):
    if not ok:raise ValueError(message)
def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def ctl(*args):return subprocess.check_output(['systemctl','--user',*args],text=True).strip()
def save(path,value):
    temporary=path.with_suffix('.tmp');temporary.write_text(json.dumps(value,indent=2)+'\n');temporary.replace(path)


class Cancelled(SystemExit):
    """Deliver service cancellation through the process-resume finally block."""


def cancel(signum,frame):
    raise Cancelled(f'handoff cancelled by signal {signum}')


class Coordinator:
    def __init__(self,pid):
        self.fd=os.pidfd_open(pid)
        self.paused=False
        self.stop_requested=False

    def pause(self):
        self.paused=True
        signal.pidfd_send_signal(self.fd,signal.SIGSTOP)

    def stop(self):
        self.stop_requested=True
        signal.pidfd_send_signal(self.fd,signal.SIGTERM)
        self.resume()

    def resume(self):
        if self.paused:
            try:signal.pidfd_send_signal(self.fd,signal.SIGCONT)
            except ProcessLookupError:pass
            self.paused=False


def startup_snapshot(unit):
    properties=dict(line.split('=',1) for line in ctl('show',unit,'--property=ActiveState,MainPID').splitlines())
    pid=int(properties['MainPID'])
    try:command=Path(f'/proc/{pid}/cmdline').read_bytes() if pid else b''
    except FileNotFoundError:command=b''
    return properties['ActiveState'],pid,command


def wait_started(unit,operator,log,offset,seal,*,timeout=900,request_sha256=None):
    """Type=simple start is asynchronous; require this process's preflight."""
    deadline=time.monotonic()+timeout;pending=b'';matched=False
    request_matched=request_sha256 is None; capture_ready=request_sha256 is None
    while time.monotonic()<deadline:
        active,pid,command=startup_snapshot(unit)
        if active not in ('active','activating') or not pid or not command:
            raise RuntimeError(f'operator startup failed: {active}, pid={pid}')
        require(str(operator/'e06_continue.py').encode() in command,'unexpected new coordinator')
        require(log.stat().st_size>=offset,'operator log truncated during startup')
        with log.open('rb') as stream:
            stream.seek(offset);chunk=stream.read(1024*1024);offset+=len(chunk)
        lines=(pending+chunk).split(b'\n');pending=lines.pop()
        for line in lines:
            try:record=json.loads(line)
            except (ValueError,UnicodeDecodeError):continue
            if isinstance(record,dict) and record.get('status')=='CONTINUATION_PREFLIGHT_PASS' and record.get('operator_sha256')==seal:
                matched=True
            if isinstance(record,dict) and record.get('event')=='GROUP_HANDOFF_REQUEST' and record.get('request_file_sha256')==request_sha256:
                require(record.get('status') in ('APPLIED','SKIPPED_NO_ELIGIBLE_GROUP'), 'handoff application failed')
                request_matched=True
            if isinstance(record,dict) and record.get('status')=='CONTINUATION_CAPTURE_READY' and record.get('operator_sha256')==seal:
                capture_ready=True
        if matched and request_matched and capture_ready and active=='active':return pid
        time.sleep(1)
    raise RuntimeError('operator startup timed out before confirmed preflight')


def ready(progress,pointer,record,*,armed_ns,record_ns,now_ns):
    return (progress.get('status')=='STORAGE_PAUSED' and progress.get('active')==[]
            and armed_ns<record_ns<=now_ns and now_ns-record_ns<60*10**9
            and record.get('result',{}).get('store')==pointer.get('store'))


def resume_command(unit, config, operator, store):
    result = unit.replace(config['prior_operator'], str(operator))
    result = re.sub(r' --store \S+', ' --store '+str(store), result)
    if config.get('handoff_request'):
        path = Path(config['handoff_request'])
        require(digest(path) == config['handoff_request_sha256'], 'handoff request changed')
        require(not any(c.isspace() for c in str(path)), 'unsupported whitespace in handoff request path')
        require('--handoff-request' not in result, 'previous handoff request already attached')
        lines = result.splitlines()
        starts = [i for i, line in enumerate(lines) if line.startswith('ExecStart=')]
        require(len(starts) == 1, 'expected one ExecStart')
        lines[starts[0]] += ' --handoff-request '+str(path)+' --handoff-request-sha256 '+config['handoff_request_sha256']
        result = '\n'.join(lines)+'\n'
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args();c=read(args.config)
    repository=Path(c['repository']);operator=Path(c['operator']);run=Path(c['run'])
    base=args.config.resolve().parent;sys.path.insert(0,str(repository/'experiments/support/runner'))
    sys.path.insert(0,str(operator))
    import e06_image_migrate as migration
    import e06_image_disks as disks
    import e06_compact as compact
    manifest=read(operator/'operator.json')
    require(all(digest(operator/name)==sha for name,sha in manifest['files'].items()),'operator hash differs')
    require(subprocess.check_output(['git','-C',str(repository),'status','--porcelain'],text=True)=='','measurement repository changed')
    require(subprocess.check_output(['git','-C',str(repository),'rev-parse','HEAD'],text=True).strip()==manifest['measurement_commit'],
            'measurement commit changed')
    images=read(c['images_config']);pointer_path=Path(images['logical'])/'current-store.json'
    unit_path=Path(c['unit_path']);watch_path=Path(c['watch_unit_path'])
    old_unit=unit_path.read_text();old_watch=watch_path.read_text()
    require(c['prior_operator'] in old_unit,'unexpected current operator')
    require(c['images_config'] in old_watch,'unexpected image watcher')
    if c.get('handoff_request'):
        import e06_handoff
        request = e06_handoff.read_request(c['handoff_request'], c['handoff_request_sha256'])
        e06_handoff.select_request(run, read(run/'campaign.json'), request)
        resume_command(old_unit, c, operator, Path(read(pointer_path)['store']))
    if args.check:
        print(json.dumps({'state':'HANDOFF_PREFLIGHT_PASS','operator':str(operator),'science_pass':False}));return
    signal.signal(signal.SIGTERM,cancel)
    armed=time.time_ns()
    def state(name,**extra):
        value={'state':name,'time_unix_ns':time.time_ns(),'armed_unix_ns':armed,'operator':str(operator),
               'science_pass':False,**extra}
        save(base/'status.json',value);print(json.dumps(value),flush=True)
    state('WAITING_NEW_MAINTENANCE')
    while time.time_ns()<c['deadline_unix_ns']:
        if c.get('handoff_request') and e06_handoff.select_request(run, read(run/'campaign.json'), request) is None:
            state('NO_ELIGIBLE_UNSTARTED_GROUP', detail='original sampling continues without operator replacement')
            return
        records=sorted((run/'storage-maintenance').glob('*.json'))
        if not records or not ready(read(run/'progress.json'),read(pointer_path),read(records[-1]),
                    armed_ns=armed,record_ns=records[-1].stat().st_mtime_ns,now_ns=time.time_ns()):
            time.sleep(10);continue
        record=records[-1];pid=int(ctl('show',c['unit'],'--property=MainPID','--value'))
        require(pid>0 and c['prior_operator'].encode() in Path(f'/proc/{pid}/cmdline').read_bytes(),
                'coordinator identity changed')
        coordinator=Coordinator(pid)
        stopped=False;launched=False;before=None;placement_safe=True
        try:
            ctl('stop',c['watch_unit'])
            coordinator.pause()
            for _ in range(50):
                if re.search(r'^State:\s+[Tt]',Path(f'/proc/{pid}/status').read_text(),re.M):break
                time.sleep(.02)
            else:raise ValueError('coordinator did not pause')
            children=Path(f'/proc/{pid}/task/{pid}/children').read_text().split()
            cg=ctl('show',c['unit'],'--property=ControlGroup','--value')
            members=set((Path('/sys/fs/cgroup')/cg.lstrip('/')/'cgroup.procs').read_text().split())
            if children or members!={str(pid)} or not ready(read(run/'progress.json'),read(pointer_path),read(record),
                    armed_ns=armed,record_ns=record.stat().st_mtime_ns,now_ns=time.time_ns()):
                continue
            (base/'unit-before.service').write_text(old_unit);(base/'watch-before.service').write_text(old_watch)
            save(base/'progress-before.json',read(run/'progress.json'))
            state('QUIESCENT_HANDOFF',maintenance=str(record),retained_complete=read(run/'progress.json')['entries_complete'])
            # TERM is pending while stopped; CONT delivers it before another
            # iteration can spawn a measurement child.
            coordinator.stop()
            ctl('stop',c['unit']);stopped=True
            require(not read(run/'progress.json').get('active'),'workers appeared during handoff')
            store=Path(read(pointer_path)['store']);before=migration.controls(run)
            selected=[];released=0
            with compact.measurement_lock(repository):
                import fcntl,shutil
                with (Path(images['audit'])/'placement.lock').open('a') as lock:
                    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    origins=disks.layer_origins(images,disks.latest_pivot(images))
                    candidates=[(name,(Path(origin)/'evidence.squashfs').stat().st_size)
                        for name,origin in origins.items() if Path(origin).parent==Path(images['nvme'])]
                    room=shutil.disk_usage(images['ssd']).free-(c['image_reserve_gib']+1)*2**30
                    options=[part for n in range(len(candidates)+1) for part in itertools.combinations(candidates,n)
                             if sum(size for _,size in part)<=room]
                    chosen=(max(options,key=lambda part:sum(size for _,size in part),default=[])
                            if c.get('migrate_images', True) else [])
                    selected=[name for name,_ in chosen]
                    if selected:
                        state('MIGRATING_IMAGES',layers=selected)
                        placement_safe=False
                        try:
                            released=migration.migrate(images,store,selected,minimum_free_bytes=c['image_reserve_gib']*2**30)['released_bytes']
                            placement_safe=True
                        except migration.PreflightRefusal as error:
                            require(disks.is_mount(run) and migration.controls(run)==before,
                                    'migration requires manual recovery; keep original images')
                            placement_safe=True
                            state('MIGRATION_DEFERRED',error=f'{type(error).__name__}: {error}')
                    require(migration.controls(run)==before,'evidence control records changed')
            new_images={**images,'coordinator_token':str(operator/'e06_continue.py'),
                        'helper_sha256':digest(operator/'e06_image_disks.py')}
            save(base/'image-config.json',new_images)
            new_unit=resume_command(old_unit,c,operator,store)
            unit_path.write_text(new_unit)
            new_watch=old_watch.replace(c['images_config'],str(base/'image-config.json'))
            new_watch=re.sub(r'\S+/e06_image_disks.py',str(operator/'e06_image_disks.py'),new_watch)
            watch_path.write_text(new_watch)
            report=Path(c['report']);(base/'report-before.py').write_bytes(report.read_bytes())
            text=report.read_text().replace(repr(Path(c['prior_operator']).name),repr(operator.name))
            text=text.replace("read(STORAGE_BASE/'image-disks-v7/config.json')",'read(Path('+repr(str(base/'image-config.json'))+'))')
            text=text.replace('Reserve 192 GiB for unknown workloads, or at least 128 GiB for known workloads across disks.','Admit queued items in order based on remaining writes of active tasks. Reserve 192 GiB for unknown active workloads.')
            report.write_text(text)
            log=Path(c['operator_log']);offset=log.stat().st_size if log.exists() else 0
            ctl('daemon-reload');state('STARTING_OPERATOR');ctl('start',c['unit'])
            new_pid=wait_started(c['unit'],operator,log,offset,digest(operator/'operator.json'),
                                 request_sha256=c.get('handoff_request_sha256'), timeout=3600)
            launched=True;ctl('start',c['watch_unit'])
            state('DEPLOYED_CAPTURE_READY' if c.get('handoff_request') else 'DEPLOYED_RESUME_VALIDATING',
                  released_bytes=released,requested_layers=selected,
                  maintenance=str(record),retained_complete=read(run/'progress.json')['entries_complete'],main_pid=new_pid)
            return
        finally:
            try:coordinator.resume()
            finally:os.close(coordinator.fd)
            if coordinator.stop_requested and not stopped:
                # Cancellation after TERM must finish the stop and recover the
                # unchanged old placement, even before the normal snapshot.
                ctl('stop',c['unit']);stopped=True
                require(not read(run/'progress.json').get('active'),'workers appeared during cancellation')
                before=migration.controls(run)
            if not stopped:ctl('start',c['watch_unit'])
            elif launched:ctl('start',c['watch_unit'])
            elif not launched and placement_safe and before is not None and disks.is_mount(run):
                # If a deployment operation failed after quiescent stopping,
                # restore the previous operator against the current intact view.
                if migration.controls(run)==before and not (run/'handoffs').exists():
                    ctl('stop',c['unit'])
                    fallback=re.sub(r' --store \S+',' --store '+read(pointer_path)['store'],old_unit)
                    unit_path.write_text(fallback);watch_path.write_text(old_watch)
                    if (base/'report-before.py').exists():Path(c['report']).write_bytes((base/'report-before.py').read_bytes())
                    ctl('daemon-reload');ctl('start',c['unit']);ctl('start',c['watch_unit'])
                    state('PREVIOUS_OPERATOR_RESTARTED')
                else:state('RECOVERY_REQUIRED',reason='control records changed after handoff')
            elif stopped and not launched:
                state('RECOVERY_REQUIRED',reason='placement mutation did not complete; original journals retained')
    state('WINDOW_ENDED_WITHOUT_HANDOFF')


if __name__=='__main__':main()
