"""Append-only wall-clock audit outside native service timers and sealed bundles."""
from contextlib import contextmanager
from datetime import datetime, timezone
from contextvars import ContextVar
from functools import lru_cache
import fcntl
import json
import os
from pathlib import Path
import shlex
import tempfile
import time
import uuid
from time import perf_counter as audit_clock


_ACTIVE = ContextVar("experiment_timing_context", default=None)


@lru_cache(maxsize=1)
def detached_log(tempdir, pid):
    # Forks and independent users each own their audit files in a shared /tmp.
    private = Path(tempfile.mkdtemp(prefix='txplane-experiment-timing-', dir=tempdir))
    return private / f'Experimental duration -{pid}.md'


def destination():
    configured = os.environ.get('TXPLANE_TIMING_LOG')
    if configured:
        return Path(configured).expanduser().absolute()
    from workspace_paths import repository_root
    root = repository_root(__file__)
    if root is None or not (root/'.git').exists():
        # A detached offline oracle has no writable checkout. Never add audit
        # files to its sealed validator input tree.
        return detached_log(tempfile.gettempdir(), os.getpid())
    return root/'experiments/results/timing'/('Experimental duration -'+datetime.now(timezone.utc).strftime('%Y%m%d')+'.md')


def storage(paths, *, recursive=False):
    """No hashing or directory walk in sampling paths; large cache scans are opt-in."""
    rows=[]
    for original in dict.fromkeys(map(str,paths)):
        path=Path(original).absolute()
        try:
            info=path.stat()
            if path.is_dir():
                if not recursive:
                    rows.append(dict(path=str(path),realpath=str(path.resolve()),kind='directory',bytes=None,
                                     allocated_bytes=None,files=None));continue
                stats=[]
                for p in path.rglob('*'):
                    try:
                        if p.is_file() and not p.is_symlink(): stats.append(p.stat())
                    except FileNotFoundError:
                        continue  # A concurrent compiler may replace a temporary file.
                size=sum(s.st_size for s in stats)
                allocated=sum(s.st_blocks*512 for s in {(v.st_dev,v.st_ino):v for v in stats}.values())
                count=len(stats)
            else:
                size,allocated,count=info.st_size,info.st_blocks*512,1
            rows.append(dict(path=str(path),realpath=str(path.resolve()),kind='directory' if path.is_dir() else 'file',
                             bytes=size,allocated_bytes=allocated,files=count))
        except FileNotFoundError:
            rows.append(dict(path=str(path),kind='missing',bytes=None,allocated_bytes=None,files=0))
    return rows


def emit(row, path=None):
    path=Path(path or destination());path.parent.mkdir(parents=True,exist_ok=True)
    row=dict(row,utc=datetime.now(timezone.utc).isoformat(),unix_ns=time.time_ns(),pid=os.getpid(),ppid=os.getppid())
    with path.with_suffix('.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        with path.with_suffix('.jsonl').open('a') as raw:
            raw.write(json.dumps(row,ensure_ascii=False,sort_keys=True)+'\n')
        # Keep recording O(1); refresh the readable projection at most every five
        # seconds, always at the end of an experiment. No profiling I/O in run_next.
        if (not path.exists() or time.time()-path.stat().st_mtime>=5
                or row.get('experiment')==row['id'] and row['event']=='END'):
            render(path)
    return row


def render(path):
    path=Path(path)
    rows=[json.loads(line) for line in path.with_suffix('.jsonl').read_text().splitlines()]
    starts={r['id']:r for r in rows if r['event']=='START'}
    ends={r['id']:r for r in rows if r['event']=='END'}
    now=time.time_ns()
    def elapsed(start):
        return ends[start['id']]['seconds'] if start['id'] in ends else max(0,(now-start['unix_ns'])/1e9)
    def cell(value): return str(value).replace('|','\\|').replace('\n','<br>')
    lines=['# Record of time spent on experimental phases and sub-tasks','',
        'Automatically updated during runtime; in UTC. The percentage is based on the total wall clock time of the corresponding experiment. Experiments that are still ongoing use the time that has already been executed.'
        'The parent-child phase and parallel tasks will overlap, and percentages cannot be directly added together. The time spent on external walls does not replace the time spent on paper services.'
        'Tasks without an END mark are either running or interrupted and not completed. When the associated experiment has ended, the time spent and proportion of unfinished tasks are displayed as unknown.','',
        '| Experiment/Task ID/Parent Task | Stage, Subtask | Start UTC | End of UTC | Time consumption s | Occupying a single experiment | Status / Reuse | Artifact, cache location, and occupancy |',
        '| --- | --- | --- | --- | ---: | ---: | --- | --- |']
    for identifier,start in starts.items():
        end=ends.get(identifier,{})
        root=starts.get(start.get('experiment'),start)
        denominator=elapsed(root)
        unfinished=not end and root['id'] in ends
        seconds=None if unfinished else elapsed(start)
        products='<br>'.join(cell(r['path'])+' → '+cell(r.get('realpath',r['path']))+
            ('; The directory was not recursively counted' if r.get('bytes') is None else f"; {r['bytes']} B / Disk {r['allocated_bytes']} B / {r['files']} file")
            for r in end.get('storage',start.get('storage',[])))
        values=[str(start.get('experiment','—'))+' / '+identifier+' / '+str(start.get('parent','—')),
            start['stage']+': '+start['task'],start['utc'],end.get('utc','In progress / Not completed'),
            f'{seconds:.3f}' if seconds is not None else '—',
            f'{100*seconds/denominator:.2f}%' if seconds is not None and denominator else '—',
            end.get('status','Unfinished: duration unknown' if unfinished else 'RUNNING'),products]
        lines.append('| '+' | '.join(cell(v) if i!=7 else v for i,v in enumerate(values))+' |')
    for row in rows:
        if row['event']=='SNAPSHOT':
            lines.extend(['','Storage inventory '+row['utc']+':', '',
                *['- '+cell(r['path'])+f": {r.get('bytes')} B; disk {r.get('allocated_bytes')} B; {r.get('files')} file"
                  for r in row.get('storage',[])]])
    temporary=path.with_suffix('.md.new')
    temporary.write_text('\n'.join(lines)+'\n');temporary.replace(path)


@contextmanager
def stage(name, task, *, paths=(), parent=None, recursive=False):
    identifier=uuid.uuid4().hex[:16];started=audit_clock()
    context=_ACTIVE.get() or json.loads(os.environ.get('TXPLANE_TIMING_CONTEXT','null'))
    experiment=identifier if context is None else context['experiment']
    row=dict(id=identifier,parent=parent or (context['id'] if context else None),experiment=experiment,
             stage=name,task=str(task))
    path=destination();token=_ACTIVE.set(dict(id=identifier,experiment=experiment))
    previous={key:os.environ.get(key) for key in ('TXPLANE_TIMING_CONTEXT','TXPLANE_TIMING_LOG')}
    # Native launchers strip this launcher-only variable. Child orchestration
    # receives a parent link, not a semantic runtime configuration override.
    os.environ['TXPLANE_TIMING_CONTEXT']=json.dumps(dict(id=identifier,experiment=experiment))
    # Resolve once so orchestration children in another checkout/archive still
    # append to the same experiment and use its total as their denominator.
    os.environ['TXPLANE_TIMING_LOG']=str(path)
    try:
        emit(dict(row,event='START',storage=storage(paths)),path)
        result=dict(status='COMPLETED')
        try:
            yield result
        except BaseException as exc:
            result['status']='INTERRUPTED' if isinstance(exc,(KeyboardInterrupt,SystemExit)) else 'FAILED'
            result['error']=repr(exc)
            raise
        finally:
            emit(dict(row,event='END',seconds=audit_clock()-started,storage=storage(paths,recursive=recursive),**result),path)
    finally:
        _ACTIVE.reset(token)
        for key,value in previous.items():
            if value is None: os.environ.pop(key,None)
            else: os.environ[key]=value


def command_task(command):
    return shlex.join(list(map(str,command)))


def timed(phase):
    """Record pure-Python preparation, verification and archive/report stages too."""
    from functools import wraps
    def decorate(function):
        @wraps(function)
        def wrapped(*args,**kwargs):
            label=function.__module__+'.'+function.__name__
            paths=[p for p in args if isinstance(p,Path)]
            with stage(phase,label,paths=paths):
                return function(*args,**kwargs)
        return wrapped
    return decorate


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory',type=Path,nargs='+')
    parser.add_argument('--refresh',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.refresh:
        with args.refresh.with_suffix('.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            render(args.refresh)
    elif args.inventory:
        emit(dict(id=uuid.uuid4().hex[:16],event='SNAPSHOT',stage='Storage inventory',task='Actual usage of the directory',
                  storage=storage(args.inventory,recursive=True)),args.output)
    else: parser.error('select --refresh or --inventory')
