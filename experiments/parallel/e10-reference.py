#!/usr/bin/env python3
"""Historical automatic-boost minimal reference, supplementary to OPT-012's fixed-model curve."""
import argparse
import csv
import gzip
import io
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'experiments/support/runner'),str(ROOT/'scripts')]
from e10_contract import CORES, require
from e10_host_policy import NAME, controlled, cores_for, phase, verify_phases, verify_sample_host
from e10_native import invoke, physical_cpus, write
from e10_oracle import verify as verify_sample
from e10_provenance import backend_pids, execution_backend_pids, read, sha, verify_pgo
from performance_host import exclusive

BACKENDS=('software-mmu','host-mmu')
owned_output = None


def protocol():
    cells=[]
    for backend in BACKENDS:
        for n in CORES:
            model='threads' if backend=='software-mmu' or n==1 else 'processes'
            cells.append(dict(id=f'minimal-auto-{backend}-n{n:02}',kind='scaling',workload='minimal',
                backend=backend,mode='parallel',model=model,requested_model='auto',cores=n,conflict_rate=0))
    jobs=[]
    for points in [list(CORES[:-1]),[32]]:
        for block in range(7):
            i=block%len(points)
            rotation=points[i:]+points[:i]
            if block%2:rotation.reverse()
            for position,n in enumerate(rotation):
                for backend in BACKENDS[::(-1 if (block+position)%2 else 1)]:
                    jobs.append(dict(ordinal=len(jobs),block=block,cell=f'minimal-auto-{backend}-n{n:02}',count=2000))
    return dict(schema='txplane.e10.minimal-auto-reference.v1',host_policy=NAME,blocks=7,transactions_per_cell=2000,
                cells=cells,jobs=jobs,seed=42,warmup_per_worker=8,window=64,shards=64,
                training='minimal only, same frozen input, 4 physical cores, 3 rounds each of threads and processes',
                statistic='all seven blocks: median, min, max, sample CV, speedup versus actual auto single core')


def pack(file):
    with file.open('rb') as src, file.with_suffix('.json.gz').open('xb') as dst:
        with gzip.GzipFile(fileobj=dst,mode='wb',filename='',mtime=0,compresslevel=3) as zipped:
            shutil.copyfileobj(src,zipped)
    file.unlink()


def raw(path):
    with gzip.open(path,'rt') as data:
        return json.load(data)


def admission(root,out,builds,*,execute):
    frozen=read(out/'minimal.json')
    for backend in BACKENDS:
        for n in [20,32]:
            dest=out/'admission'/f'{backend}-n{n:02}'
            if execute:
                argv=['verify','--input',out/'minimal.json','--output',dest/'result.json','--memory-backend',backend,
                      '--worker-model','auto','--workers',str(n),'--rounds','1','--thermal-state','warm',
                      '--window-size','64','--ledger-shards','64']
                invoke(root,builds[backend]['binary'],argv,dest,list(range(n)),runtime=out/'runtime.json')
                for p in dest.glob('result*.json'):pack(p)
            require(read(dest/'command.json')['binary_sha256']==builds[backend]['sha256'] and
                    read(dest/'exit.json')['returncode']==0,'reference admission binary or native status differs')
            expected_executors=set()
            coordinators=set()
            for label,workers in [('serial',1),('parallel-1',1),(f'parallel-{n}',n)]:
                file=dest/('result.json.round-0.'+label+'.json.gz')
                if label=='serial' and not file.is_file():
                    file=dest/'result.json.gz'
                x=raw(file);s=x['summary'];m=x['manifest']
                require(m['workers']==workers and m['memory_backend']==backend and s['committed']==2000 and s['rejected']==0
                        and s['effects_checked'] and s['effects_match'] and s['receipt_match'] and s['state_match']
                        and x['receipts']==frozen['expected_outcomes'] and x['effects']==frozen['expected_effects']
                        and x['state']==frozen['expected_state'], 'serial/single/multicore full effects or ledger differ')
                coordinators.add(m['coordinator_pid'])
                expected_executors.update(m['worker_pids'] or [m['coordinator_pid']])
                if label!='serial':
                    actual='threads' if backend=='software-mmu' or workers==1 else 'processes'
                    require(m['worker_model_requested']=='auto' and m['worker_model']==actual,
                            'reference admission changed actual worker model')
            actual_pids=backend_pids(dest/'stderr.log',backend)
            require(expected_executors<=actual_pids<=expected_executors|coordinators,
                    'reference admission execution backend evidence differs')


def location(out,job):
    return out/'raw'/f"{job['ordinal']:03}-{job['cell']}"


def sample(out,cell,job,ids,*,root=None,control=None):
    folder=location(out,job)
    cpus=cores_for(protocol(),list(range(32)),cell['cores'])
    if control is not None:
        argv=['run','--input',out/'minimal.json','--output',folder/'result.json','--mode','parallel',
              '--workers',str(cell['cores']),'--worker-model','auto','--memory-backend',cell['backend'],
              '--cpus',','.join(map(str,cpus)),'--thermal-state','warm','--window-size','64','--ledger-shards','64']
        invoke(root,ids[cell['backend']]['binary'],argv,folder,cpus,resources=True,runtime=out/'runtime.json',controller=control)
        pack(folder/'result.json')
        write(folder/'job.json',job)
    require(read(folder/'job.json')==job and read(folder/'exit.json')['returncode']==0 and
            read(folder/'command.json')['binary_sha256']==ids[cell['backend']]['sha256'],'reference sample identity differs')
    value=raw(folder/'result.json.gz');pool=read(folder/'pool.json');proc=read(folder/'process.json')
    execution_backend_pids(folder/'stderr.log',cell['backend'],value['manifest'])
    result=verify_sample(value,read(out/'minimal.json'),cell,job,pool=pool,cpus=cpus,runtime=read(out/'runtime.json'))
    verify_sample_host(protocol(),cell,folder,proc,pool)
    require(proc['pid']==value['manifest']['coordinator_pid'],'reference coordinator differs')
    if control is not None:write(folder/'verification.json',result)
    else:require(read(folder/'verification.json')==result,'raw reference sample differs')
    return dict(block=job['block'],ordinal=job['ordinal'],backend=cell['backend'],cores=cell['cores'],
                requested_model='auto',actual_model=cell['model'],elapsed_ns=result['elapsed_ns'],
                committed=result['committed'],tps=2000e9/result['elapsed_ns'],process=[proc[k] for k in ('boot_id','pid','start_ticks')],
                input_sha256=sha(out/'minimal.json'),binary_sha256=ids[cell['backend']]['sha256'],raw_sha256=sha(folder/'result.json.gz'))


def verify_probe(row,cpus):
    require(row['cpus']==cpus and len(row['workers'])==len(cpus) and
        [r['cpu'] for r in row['workers']]==cpus and all(r['affinity']==[r['cpu']] and r['seconds']>=5 and r['uid']>0 for r in row['workers']),
        'pinned five-second frequency workers differ')
    fields={}
    for cols in csv.reader(row['perf_stat'].splitlines(),delimiter=';'):
        if len(cols)>=3 and cols[2] in ('cycles','task-clock'):
            fields[cols[2]]=(float(cols[0]),cols[1])
    cycles=fields['cycles'][0];ms,unit=fields['task-clock']
    require(cycles>0 and ms>0 and unit in ('msec','ms'),'cycles or task-clock unavailable')
    return cycles/(ms*1e6)


def verified(out,root):
    spec=protocol();require(read(out/'protocol.json')==spec,'historical protocol changed')
    source=read(out/'runtime-source.json');ids=verify_pgo(out/'pgo',source['files'],minimal_reference=True)
    material=ids['training_inputs']['minimal']
    require(material['sha256']==sha(out/'minimal.json') and material['kernel_sha256']==sha(out/'fixture/kernel.elf')
            and material['bpa_sha256']==sha(out/'fixture/guest.bpa'), 'reference input, kernel or guest differs from training')
    lineage=read(out/'identity.json')
    require(lineage['runtime_commit']==source['base_commit'] and lineage['input_sha256']==sha(out/'minimal.json')
            and lineage['runtime_sha256']==sha(out/'runtime.json'), 'reference runtime or input changed')
    observer=out/'observer-source'
    require('experiments/parallel/e10-reference.py' in lineage['observer_files'] and
            lineage['observer_files']=={p.relative_to(observer).as_posix():sha(p) for p in observer.rglob('*.py')},
            'reference observer source inventory changed')
    verify_phases(spec,out);admission(root,out,ids['backends'],execute=False)
    hz={str(n):verify_probe(read(out/'frequency'/f'n{n:02}.json'),cores_for(spec,list(range(32)),n)) for n in CORES}
    by_id={c['id']:c for c in spec['cells']}
    samples=[sample(out,by_id[j['cell']],j,ids['backends']) for j in spec['jobs']]
    require(len({tuple(s['process']) for s in samples})==98,'duplicate native reference process')
    groups={}
    for backend in BACKENDS:
        base=None
        for n in CORES:
            values=[s['tps'] for s in samples if s['backend']==backend and s['cores']==n]
            require(len(values)==7,'incomplete point')
            med=statistics.median(values)
            if base is None:base=med
            groups[f'{backend}/{n}']=dict(backend=backend,cores=n,median=med,minimum=min(values),maximum=max(values),
                cv_percent=100*statistics.stdev(values)/statistics.mean(values),speedup=med/base,efficiency_percent=100*med/(base*n))
    return dict(samples=samples,points=list(groups.values()),frequency_probe_ghz=hz,transactions=196000,status='PASS')


def store_report(out, result, *, verify_only=False):
    # A completed native measurement can be collected again after an offline
    # interruption. Existing results must agree byte for byte with this replay.
    for name in ('points','samples'):
        buffer=io.StringIO(newline='')
        writer=csv.DictWriter(buffer,fieldnames=result[name][0],lineterminator='\n')
        writer.writeheader()
        writer.writerows(result[name])
        path=out/(name+'.csv')
        if path.exists():
            require(path.read_bytes()==buffer.getvalue().encode(),'different stored '+name)
        else:
            require(not verify_only,'missing reference table '+name)
            path.write_bytes(buffer.getvalue().encode())
    if (out/'summary.json').exists():
        require(read(out/'summary.json')==result,'different stored reference summary')
    else:
        require(not verify_only,'missing saved reference summary')
        write(out/'summary.json',result)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['run','collect','verify']);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--paper',type=Path);p.add_argument('--pgo',type=Path);p.add_argument('--runtime-root',type=Path)
    global owned_output
    args=p.parse_args();out=args.output.resolve()
    if args.action in ('collect','verify'):
        report=json.loads(json.dumps(verified(out,out)))
        store_report(out,report,verify_only=args.action=='verify')
        print('Verified 98 reference samples, 196000 transactions')
        return
    require(args.paper and args.pgo and args.runtime_root,'paper, minimal-only PGO and runtime source are required')
    paper=args.paper.resolve();root=args.runtime_root.resolve();src=read(paper/'source.json')
    from e10_contract import frozen_plan, native_plan
    from e10_topology import ADAPTIVE
    formal = read(paper/'protocol.json')
    require(read(paper/'completion.json')['status']=='COMPLETED' and formal.get('profile') == 'paper'
            and formal.get('host_policy') in (NAME, ADAPTIVE) and frozen_plan(formal) == formal,
            'completed isolated E10 formal admission required')
    if formal['host_policy'] == ADAPTIVE:
        require(formal == native_plan('paper'), 'historical reference requires this same formal host')
    from e10_host_access import command
    subprocess.run(command('historical-preflight'), check=True, stdout=subprocess.DEVNULL)
    os.environ['TXPLANE_ACTIVITY_LOCK']=read(paper/'coordination.json')['owner']['activity_lock']
    with exclusive() as lease:
        require([c['cpu'] for c in physical_cpus()]==list(range(32)), 'reference CPU topology differs')
        out.mkdir(parents=True,exist_ok=False)
        owned_output=out
        spec=protocol();write(out/'protocol.json',spec)
        shutil.copyfile(paper/'runtime.json',out/'runtime.json');shutil.copyfile(paper/'inputs/minimal-p0.json',out/'minimal.json')
        shutil.copyfile(paper/'source.json',out/'runtime-source.json')
        fixture=out/'fixture';fixture.mkdir()
        for name in ('kernel.elf','guest.bpa','toolchains.json','manifest.json'):
            shutil.copyfile(paper/'input-production/fixtures/minimal'/name,fixture/name)
        shutil.copytree(args.pgo,out/'pgo',ignore=shutil.ignore_patterns('cargo-instrumented','cargo-pgo','target','__pycache__'))
        ids=verify_pgo(out/'pgo',src['files'],minimal_reference=True)
        require(ids['training_inputs']['minimal']['sha256']==sha(out/'minimal.json'),'minimal-only training and test inputs differ')
        observer=out/'observer-source'
        for directory in ('experiments/support/runner', 'scripts'):
            for path in (ROOT/directory).rglob('*.py'):
                rel=path.relative_to(ROOT)
                if '__pycache__' not in rel.parts:
                    target=observer/rel;target.parent.mkdir(parents=True,exist_ok=True)
                    shutil.copyfile(path,target)
        entry=observer/Path(__file__).resolve().relative_to(ROOT)
        entry.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(__file__,entry)
        source_files={p.relative_to(observer).as_posix():sha(p) for p in sorted(observer.rglob('*.py'))}
        write(out/'identity.json',dict(runtime_commit=src['base_commit'],paper=paper.name,input_sha256=sha(out/'minimal.json'),
            runtime_sha256=sha(out/'runtime.json'),observer_files=source_files))
        admission(root,out,ids['backends'],execute=True)
        by_id={c['id']:c for c in spec['cells']};probed=set();(out/'frequency').mkdir()
        with controlled(out,spec,lease) as control:
            for job in spec['jobs']:
                cell=by_id[job['cell']];stage=phase(cell['cores']);control.select(stage)
                if stage not in probed:
                    for n in CORES:
                        if phase(n)==stage:
                            obs=control.request('frequency',cores=n)
                            verify_probe(obs,cores_for(spec,list(range(32)),n))
                            write(out/'frequency'/f'n{n:02}.json',obs)
                    probed.add(stage)
                sample(out,cell,job,ids['backends'],root=root,control=control)
                print('reference',job['ordinal']+1,'/98',cell['id'],flush=True)
    store_report(out,json.loads(json.dumps(verified(out,root))))
    print('Reference PASS, 98 native processes',flush=True)


if __name__=='__main__':
    try:
        main()
    except BaseException:
        if owned_output is not None:
            write(owned_output/'failure.json',dict(status='INTERRUPTED_OR_FAILED',error=traceback.format_exc()))
        raise
