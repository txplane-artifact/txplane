"""Independent-process paired TRACE replication; deliberately not paper admission.

Two separate cohorts: Kernel binding AB/BA and static/Kernel/Host Latin order.
All four variants run in every block to retain the existing full-matrix oracle;
only the declared cohort enters its paired contrasts.
"""
import argparse,csv,json,os,random,shutil,statistics
from collections import Counter
from pathlib import Path
from e07_security import ROOT,check_build,request,sha
from e07_security_oracle import verify
from e05_comp import command,write
ORDERS=('ABC','BCA','CAB','CBA','ACB','BAC','ABC','BCA','CAB','CBA')
LOCATIONS={'A':'contract-static','B':'kernel-bound','C':'host-reference'}

def interval(values):
    rng=random.Random(0)
    draws=sorted(statistics.mean(rng.choices(values,k=len(values))) for _ in range(10000))
    return statistics.mean(values),draws[249],draws[9749]

def run(build,out):
    build=Path(build).resolve();check_build(build)
    out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    cpu=min(os.sched_getaffinity(0));os.sched_setaffinity(0,{cpu})
    plan=dict(schema='txplane.e07.security-paired.v1',build=str(build),build_sha256=sha(build/'resolved.json'),
              probe='trace',formal_performance_eligible=False,blocks_per_cohort=10,repetitions=3,cpu=cpu,
              note='Historical sealed artifacts; current-source production performance is not measured.',jobs=[])
    for cohort in ('binding','placement'):
        for block in range(10):
            order=(['kernel-unbound','kernel-bound'] if block%2==0 else ['kernel-bound','kernel-unbound'])+['contract-static','host-reference'] if cohort=='binding' else [LOCATIONS[v] for v in ORDERS[block]]+['kernel-unbound']
            plan['jobs'].append(dict(cohort=cohort,block=block,order=order))
    write(out/'plan.json',plan)
    shutil.copyfile(__file__,out/'runner-snapshot.py')
    shutil.copyfile(Path(__file__).with_name('e07_security_oracle.py'),out/'oracle-snapshot.py')
    for job in plan['jobs']:
        directory=out/f"{job['cohort']}-{job['block']:02d}";directory.mkdir()
        write(directory/'build-reference.json',dict(path=str(build),sha256=plan['build_sha256']))
        for variant in job['order']:
            req=request(build,variant,3);write(directory/(variant+'-request.json'),req)
            binary=build/('host-driver' if variant=='host-reference' else 'plain-driver')
            command([binary,'--control-sequence',directory/(variant+'-request.json'),directory/(variant+'.jsonl')],ROOT,directory,timeout=1800)
        result=verify(directory);write(directory/'verification.json',result)
        print(job['cohort'],job['block'],result['status'],flush=True)
        if result['status']!='PASS':raise ValueError('block failed; raw retained')
    summarize(out)

def summarize(out):
    out=Path(out).resolve();plan=json.loads((out/'plan.json').read_text())
    if plan['blocks_per_cohort']!=10 or len(plan['jobs'])!=20 or plan['repetitions']!=3 or plan['probe']!='trace':
        raise ValueError('frozen diagnostic plan changed')
    check_build(Path(plan['build']))
    if sha(Path(plan['build'])/'resolved.json')!=plan['build_sha256']:raise ValueError('build identity changed')
    if {(j['cohort'],j['block']) for j in plan['jobs']}!={(c,b) for c in ('binding','placement') for b in range(10)}:raise ValueError('missing paired block')
    block_rows=[];total=0;digests={};outcomes=Counter()
    for job in plan['jobs']:
        directory=out/f"{job['cohort']}-{job['block']:02d}"
        reference=json.loads((directory/'build-reference.json').read_text())
        if reference!={'path':plan['build'],'sha256':plan['build_sha256']}:raise ValueError('block build differs from plan')
        commands=json.loads((directory/'commands.json').read_text())
        expected_order=((['kernel-unbound','kernel-bound'] if job['block']%2==0 else ['kernel-bound','kernel-unbound'])+['contract-static','host-reference'] if job['cohort']=='binding' else [LOCATIONS[v] for v in ORDERS[job['block']]]+['kernel-unbound'])
        if job['order']!=expected_order or len(commands)!=4:
            raise ValueError('paired execution order or completeness changed')
        for variant,cmd in zip(expected_order,commands):
            if cmd['exit_code']!=0 or cmd['outcome']!='finished' or Path(cmd['argv'][2]).name!=variant+'-request.json':
                raise ValueError('paired command failed or order changed')
        result=verify(directory)
        if result['status']!='PASS':raise ValueError('verification failed')
        if len(result['records'])!=120 or any(r['n']!=3 for r in result['summary'] if r['op']!=64):
            raise ValueError('block sample count differs from plan')
        total+=len(result['records'])
        outcomes.update(r['outcome'] for r in result['records'])
        for p in directory.glob('*.jsonl'):digests[str(p.relative_to(out))]=sha(p)
        summaries={(r['variant'],r['op']):r for r in result['summary']}
        pairs=[('kernel-unbound','kernel-bound')] if job['cohort']=='binding' else [('kernel-bound','host-reference'),('kernel-bound','contract-static')]
        for baseline,candidate in pairs:
            for op in (1,8,18):
                a,b=(summaries[v,op]['median_ns']/1e6 for v in (baseline,candidate))
                block_rows.append(dict(cohort=job['cohort'],block=job['block'],op=op,baseline=baseline,candidate=candidate,baseline_ms=a,candidate_ms=b,delta_ms=b-a,added_percent=100*(b-a)/a))
    fields=list(block_rows[0])
    with (out/'paired-blocks.csv').open('w') as f:
        w=csv.DictWriter(f,fields);w.writeheader();w.writerows(block_rows)
    contrasts=[]
    for cohort,base,candidate in [('binding','kernel-unbound','kernel-bound'),('placement','kernel-bound','host-reference'),('placement','kernel-bound','contract-static')]:
        for op in (1,8,18):
            rows=[r for r in block_rows if r['cohort']==cohort and r['candidate']==candidate and r['op']==op]
            assert len(rows)==10
            mean,low,high=interval([r['delta_ms'] for r in rows])
            contrasts.append(dict(cohort=cohort,op=op,baseline=base,candidate=candidate,blocks=10,mean_delta_ms=mean,ci95_low_ms=low,ci95_high_ms=high,mean_block_percent=statistics.mean(r['added_percent'] for r in rows)))
    with (out/'paired-contrasts.csv').open('w') as f:
        w=csv.DictWriter(f,list(contrasts[0]));w.writeheader();w.writerows(contrasts)
    write(out/'summary.json',dict(status='PASS',checks=total,outcomes=dict(outcomes),science_pass=False,probe='trace',contrasts=contrasts,transcript_sha256=digests))
    return contrasts

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['run','summarize']);p.add_argument('--build');p.add_argument('--output',required=True);a=p.parse_args()
    if a.action=='run':
        if not a.build:p.error('--build required')
        run(a.build,a.output)
    else:summarize(a.output)
