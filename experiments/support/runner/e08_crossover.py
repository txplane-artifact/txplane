#!/usr/bin/env python3
"""Optional E08-BACKEND-CROSSOVER; leaves the A–F acceptance protocol intact."""
import argparse
import csv
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import struct
import subprocess
import sys
import time

from workspace_paths import repository_root
ROOT = repository_root(__file__)
sys.path.insert(0, str(ROOT/'scripts'))
from e01_build import sha
from build_storage import record_source, verify_provenance
from e08_crossover_build import BACKENDS, prepare, verify as verify_build
from performance_host import exclusive, selected_cpu, snapshot, topology, check_snapshot

SCHEMA = 'txplane.e08.crossover-plan.v1'


def write(path, data):
    Path(path).write_text(json.dumps(data, indent=2, sort_keys=True)+'\n')


def plan(profile, fixed_ops=2_000_000):
    if not 512 <= fixed_ops <= 10_000_000 or fixed_ops % 2:
        raise ValueError('fixed memory operations must be even, within [512, 10000000], and visit all 256 pages')
    axes = {'M': [10_000,50_000,100_000,500_000,1_000_000,5_000_000,10_000_000],
            'P': [1,2,4,8,16,32,64,128,256], 'V': [1,2,4,8,16,32]}
    if profile=='quick': axes = {'M':[10_000,1_000_000,10_000_000], 'P':[1,4,16,256], 'V':[1,8,32]}
    points = []
    for axis, values in axes.items():
        for x in values:
            points.append(dict(case_id=f'{axis}-{x}',axis=axis,x=x,memory_ops=x if axis=='M' else fixed_ops,
                               active_pages=x if axis=='P' else 16, mapped_pages=256 if axis=='P' else 16,
                               calls=x if axis=='V' else 1))
    return dict(schema=SCHEMA, study='E08-BACKEND-CROSSOVER', profile=profile,
                fixed_memory_ops=fixed_ops, blocks=3 if profile=='quick' else 12,
                warmup=1, measured=1 if profile=='quick' else 3, seed=193,
                workload='w-backend-crossover-v1', points=points,
                window='TransactionRunner::run_next', interval='pointwise paired-block bootstrap 95%',
                order='per-point AB/BA alternation; randomized point order per block',
                automatic_expansion=False, acceptance='semantic equivalence and completeness, never speedup',
                semantics='M=2*RMW iterations; V=sequential A-to-B calls, not total MMU remaps')


def expected_digest(request, transactions):
    """Closed form in Python, independent of both native producer and RV32 loop."""
    return _expected_digest(request['memory_ops'],request['active_pages'],request['mapped_pages'],request['seed'],transactions)


@lru_cache(maxsize=4096)
def _expected_digest(memory_ops, pages, mapped_pages, seed, transactions):
    # Calls only partition identical work: reuse the oracle computation across
    # both backends and V points, never reuse a previous observed verdict.
    count = memory_ops//2
    inverse = pow(17, -1, pages) if pages>1 else 0
    data = bytearray(mapped_pages*4096)
    for word in range(len(data)//4):
        page, offset = divmod(word, 1024)
        first = offset*pages + ((page-seed)*inverse) % pages
        visits = 1+(count-1-first)//(pages*1024) if page<pages and first<count else 0
        initial = (((word+1)*0x9e3779b9)&0xffffffff) ^ seed
        struct.pack_into('<I', data, word*4, (initial+visits*transactions)&0xffffffff)
    return hashlib.sha256(data).hexdigest()


def request_for(protocol, point, block):
    return {k:point[k] for k in ('case_id','memory_ops','active_pages','mapped_pages','calls')} | dict(
        seed=protocol['seed']+block, warmup=protocol['warmup'], measured=protocol['measured'])


def semantic_rows(raw, request):
    rows = raw['transactions']; expected_count = 1+request['warmup']+request['measured']
    if len(rows)!=expected_count: raise ValueError('missing transactions')
    evidence = []
    for i,row in enumerate(rows):
        role = 'cold' if i==0 else 'warmup' if i<=request['warmup'] else 'measure'
        receipt = row['receipt']; obj = row['object']
        if (row['role']!=role or type(row['service_ns']) is not int or row['service_ns']<=0
            or receipt['status']!='Committed' or receipt['cross_domain_calls']!=request['calls']
            or receipt['changed']!=[101] or receipt['created'] or receipt['deleted'] or receipt['events']
            or receipt['failure'] is not None or not row['full_body_checked']
            or obj['version']!=i+1 or obj['owner']!='account:42' or obj['bytes']!=request['mapped_pages']*4096
            or obj['sha256']!=expected_digest(request,i+1)):
            raise ValueError(f'object/receipt oracle failed: {request["case_id"]}, transaction {i}')
        # Match E01/E09's semantic projection: clock/cache/physical-slot trace
        # is not a transaction effect. Keep raw diagnostics, and independently
        # extract the public return value instead of dropping it with trace.
        normalized={k:receipt[k] for k in ('status','transaction','gas','fee',
            'cross_domain_calls','changed','created','deleted','events','failure')}
        returned='txplane-suite4-result-v1;returned='+struct.pack('<I',request['memory_ops']//2).hex()
        returns=[line for line in receipt.get('trace',[]) if line.startswith('txplane-suite4-result-v1;')]
        if returns!=[returned]: raise ValueError('wrong root return cursor')
        normalized['returned']=returned
        evidence.append({k:row[k] for k in ('object','gas','transaction_sha256')} | {'receipt':normalized})
    return evidence


def interval(values):
    """Resample independent paired blocks, not transactions within a process."""
    rng = random.Random(8108)
    draws = sorted(statistics.median(rng.choices(values,k=len(values))) for _ in range(4000))
    return [draws[100],draws[3899]]


def run(build, out, protocol, cpu):
    info = verify_build(build,ROOT)
    if cpu not in os.sched_getaffinity(0): raise ValueError('CPU outside allowed affinity')
    out.mkdir(parents=True, exist_ok=False)
    record_source(ROOT,out/'source')
    runtime=subprocess.check_output([sys.executable,'-B',str(ROOT/'scripts/configure.py'),
                                     'explain'],cwd=ROOT)
    json.loads(runtime)
    (out/'runtime.json').write_bytes(runtime)
    from runtime_manifest import bind_manifest
    bind_manifest(out/'runtime.json')
    write(out/'plan.json',protocol)
    cache_source=ROOT/'vm/riscv32_vm/src/core/vm_state.rs'
    cache=re.search(r'const DATA_TRANSLATION_CACHE_SLOTS: usize = (\d+);',cache_source.read_text())
    write(out/'environment.json',dict(cpu=cpu,topology=topology(cpu),build=str(build),build_sha256=sha(build/'build.json'),
        software_data_cache=dict(slots_per_read_or_write=int(cache[1]) if cache else None,
            source='vm/riscv32_vm/src/core/vm_state.rs',source_sha256=sha(cache_source))))
    (out/'raw').mkdir(); (out/'requests').mkdir(); (out/'logs').mkdir()
    env = {k:v for k,v in os.environ.items() if not k.startswith('TXPLANE_')}
    env.update(TXPLANE_REPORT_MEMORY_BACKEND='0',TXPLANE_CONFIG_PYTHON=sys.executable,
               TXPLANE_RUNTIME_MANIFEST=str(out/'runtime.json'),TXPLANE_RUNTIME_MANIFEST_SHA256=sha(out/'runtime.json'))
    started = time.monotonic()
    point_indices={p['case_id']:i for i,p in enumerate(protocol['points'])}
    units=[]
    for block in range(protocol['blocks']):
        points=list(protocol['points']);random.Random(protocol['seed']+block).shuffle(points)
        units.extend(dict(block=block,point=point) for point in points)
    from intra_execution import measurement_plan,measure
    schedule=measurement_plan('E08-crossover',units,dict(protocol=protocol,files=info['files'],
        runner=sha(__file__)),cpu,out,strata=[u['point']['case_id'] for u in units])
    environment=json.loads((out/'environment.json').read_text())
    environment['execution_order']='paired blocks distributed across LLCs; attempts.json is logical order, intra records are actual times'
    environment['intra']=schedule;write(out/'environment.json',environment)
    def run_pair(index,unit,cpu):
        block=unit['block'];point=unit['point'];attempts=[]
        name = f'b{block:02}-{point["case_id"]}'
        request = out/'requests'/f'{name}.json'; write(request,request_for(protocol,point,block))
        # AB/BA alternating; a whole process is one independent block-arm.
        order = BACKENDS if (block+point_indices[point['case_id']])%2==0 else BACKENDS[::-1]
        for backend in order:
            raw = out/'raw'/f'{name}-{backend}.json'
            command = ['taskset','-c',str(cpu),str(build/backend),str(build/'kernel.elf'),
                       str(build/'workload.bpa'),str(request),str(raw)]
            before = snapshot(cpu); begin = time.monotonic()
            print(f'RUN {name} {backend}',flush=True)
            with (out/'logs'/f'{name}-{backend}.log').open('w') as log:
                result = subprocess.run(command,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=300)
            attempts.append(dict(cpu=cpu,block=block,case_id=point['case_id'],backend=backend,
                command=command,seconds=time.monotonic()-begin,exit_code=result.returncode,
                host_before=before,host_after=snapshot(cpu)))
            if result.returncode: raise ValueError(f'{name} {backend} failed; retained logs, no automatic retry')
            if (out/'logs'/f'{name}-{backend}.log').stat().st_size:
                raise ValueError(f'{name} {backend} emitted output; retain evidence, reject timing')
        return attempts
    def native_metrics(attempts):
        result={}
        for a in attempts:
            raw=json.loads((out/'raw'/f'b{a["block"]:02}-{a["case_id"]}-{a["backend"]}.json').read_text())
            point=next(p for p in protocol['points'] if p['case_id']==a['case_id'])
            semantic_rows(raw,request_for(protocol,point,a['block']))
            result[a['backend']]=statistics.median(r['service_ns'] for r in raw['transactions'] if r['role']=='measure')
        return result
    attempts=[a for pair in measure(schedule,run_pair,out,metrics=native_metrics) for a in pair]
    write(out/'attempts.json',attempts)
    # Seal raw evidence once; analysis never overwrites it or trusts a previous PASS.
    names = ['plan.json','environment.json','attempts.json','runtime.json','source/source.json','source/source.patch'] + [p.relative_to(out).as_posix()
        for directory in ('requests','raw','logs') for p in sorted((out/directory).iterdir())]
    names += ['intra/E08-crossover/'+n for n in ('plan.json','execution.json')]
    write(out/'checksums.json',{n:sha(out/n) for n in names})
    print(f'Collection finished in {time.monotonic()-started:.1f}s',flush=True)
    return verify(out,build)


def verify(out, build=None):
    protocol = json.loads((out/'plan.json').read_text())
    if protocol!=plan(protocol['profile'],protocol['fixed_memory_ops']):
        raise ValueError('unregistered/modified sampling protocol')
    checksums = json.loads((out/'checksums.json').read_text())
    for name, digest in checksums.items():
        if Path(name).is_absolute() or '..' in Path(name).parts or sha(out/name)!=digest:
            raise ValueError('raw evidence changed: '+name)
    env = json.loads((out/'environment.json').read_text())
    verify_provenance(out/'source')
    build = Path(build or env['build']).resolve(); info = verify_build(build)
    if sha(build/'build.json')!=env['build_sha256']: raise ValueError('build identity changed')
    from intra_execution import read_plan,formal
    schedule=read_plan(out,'E08-crossover')
    if env.get('intra')!=schedule:raise ValueError('crossover schedule binding differs')
    attempts = json.loads((out/'attempts.json').read_text())
    required = {(b,p['case_id'],backend) for b in range(protocol['blocks']) for p in protocol['points'] for backend in BACKENDS}
    if len(attempts)!=len(required) or {(a['block'],a['case_id'],a['backend']) for a in attempts}!=required:
        raise ValueError('incomplete or duplicate block-arm matrix')
    order=[]; point_indices={p['case_id']:i for i,p in enumerate(protocol['points'])}
    for block in range(protocol['blocks']):
        points=list(protocol['points']); random.Random(protocol['seed']+block).shuffle(points)
        for point in points:
            backends=BACKENDS if (block+point_indices[point['case_id']])%2==0 else BACKENDS[::-1]
            order.extend((block,point['case_id'],backend) for backend in backends)
    if [(a['block'],a['case_id'],a['backend']) for a in attempts]!=order:
        raise ValueError('paired sampling order differs from the frozen plan')
    for attempt in attempts:
        if attempt['exit_code']!=0: raise ValueError('failed block-arm')
        host=env['topology']
        if schedule is not None:
            i=next(i for i,u in enumerate(schedule['units']) if u['block']==attempt['block'] and u['point']['case_id']==attempt['case_id'])
            cpu=schedule['cpus'][i]
            if attempt['cpu']!=cpu or attempt['command'][:3]!=['taskset','-c',str(cpu)]:raise ValueError('crossover paired CPU differs')
            host=schedule['host'][str(cpu)]
        for side in ('host_before','host_after'): check_snapshot(host,attempt[side])
    result = []
    expected_files = {'plan.json','environment.json','attempts.json','runtime.json','source/source.json','source/source.patch'}
    for point in protocol['points']:
        ratios = []; soft_times = []; host_times = []; cold_ratios = []
        for block in range(protocol['blocks']):
            name = f'b{block:02}-{point["case_id"]}'
            request = request_for(protocol,point,block); request_name=f'requests/{name}.json'
            expected_files.add(request_name)
            if json.loads((out/request_name).read_text())!=request: raise ValueError('request changed')
            raws = []
            for backend in BACKENDS:
                raw_name=f'raw/{name}-{backend}.json'; expected_files.update((raw_name,f'logs/{name}-{backend}.log'))
                if (out/'logs'/f'{name}-{backend}.log').stat().st_size:
                    raise ValueError('production timing emitted output')
                raw = json.loads((out/raw_name).read_text())
                if (raw['schema']!='txplane.e08.crossover-raw.v1' or raw['case_id']!=point['case_id']
                    or raw['configuration']!=info['backends'][backend]['capabilities']
                    or raw['kernel_sha256']!=info['files']['kernel.elf']
                    or raw['bpa_sha256']!=info['files']['workload.bpa']): raise ValueError('raw build/point mismatch')
                raws.append(raw)
            if semantic_rows(raws[0],request)!=semantic_rows(raws[1],request) or raws[0]['deployment']!=raws[1]['deployment']:
                raise ValueError('backend semantic mismatch, including fees/instruction gas')
            times = [statistics.median(r['service_ns'] for r in raw['transactions'] if r['role']=='measure')/1e6 for raw in raws]
            soft_times.append(times[0]); host_times.append(times[1]); ratios.append(times[1]/times[0])
            cold_ratios.append(raws[1]['transactions'][0]['service_ns']/raws[0]['transactions'][0]['service_ns'])
        result.append(point|dict(software_ms=statistics.median(soft_times),host_ms=statistics.median(host_times),
            ratio=statistics.median(ratios),ratio_ci95=interval(ratios),paired_ratios=ratios,
            cold_ratio=statistics.median(cold_ratios),blocks=protocol['blocks']))
    if schedule is not None:expected_files.update('intra/E08-crossover/'+n for n in ('plan.json','execution.json'))
    if set(checksums)!=expected_files: raise ValueError('missing/unexpected sealed evidence')
    derived = dict(schema='txplane.e08.crossover-summary.v2',profile=protocol['profile'],
        semantic_pass=True,complete=True,
        raw_checksums_sha256=sha(out/'checksums.json'),verifier_sha256=sha(Path(__file__)),
        precision_claim='pointwise intervals; no simultaneous guarantee or p99 claim',points=result)
    if protocol['profile']=='paper':
        derived['formal_sampling_eligible']=formal(schedule)
    (out/'verifier-source.py').write_bytes(Path(__file__).read_bytes())
    write(out/'summary.json',derived)
    with (out/'summary.csv').open('w',newline='') as stream:
        fields=('case_id','axis','x','memory_ops','active_pages','mapped_pages','calls',
                'software_ms','host_ms','ratio','ci95_low','ci95_high','cold_ratio','blocks')
        writer=csv.DictWriter(stream,fieldnames=fields); writer.writeheader()
        for row in result:
            writer.writerow({k:row[k] for k in fields if k in row} | dict(ci95_low=row['ratio_ci95'][0],ci95_high=row['ratio_ci95'][1]))
    return derived


def plot(out):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plot_support = Path(__file__).resolve().parents[1] / 'plot'
    if str(plot_support) not in sys.path:
        sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_e08_crossover_paper
    from plot_e08_e10 import crossover_sampling_note
    data = json.loads((out/'summary.json').read_text()); protocol=json.loads((out/'plan.json').read_text())
    environment=json.loads((out/'environment.json').read_text())
    fig, axes = plt.subplots(1,3,figsize=(15,4.5))
    labels = {'M':'Guest memory operations M (load + store)', 'P':'Active 4 KiB pages P', 'V':'Sequential cross-domain calls V'}
    for axis, panel in zip(('M','P','V'),axes):
        rows=[p for p in data['points'] if p['axis']==axis]
        x=[p['x'] for p in rows]; y=[p['ratio'] for p in rows]
        panel.plot(x,y,'o-',color='#167f8d')
        panel.fill_between(x,[p['ratio_ci95'][0] for p in rows],[p['ratio_ci95'][1] for p in rows],alpha=.18,color='#167f8d')
        panel.axhline(1,color='#555',ls='--'); panel.set_xscale('log',base=10 if axis=='M' else 2)
        cache=environment['software_data_cache']['slots_per_read_or_write']
        if axis=='P' and cache:
            panel.axvline(cache,color='#999',ls=':',label=f'Software cache: {cache} read + {cache} write slots')
            panel.legend(fontsize=8)
        panel.set_xlabel(labels[axis]); panel.set_ylabel('Host / Software warm service latency')
        panel.grid(alpha=.2)
        panel.set_title({'M':'P=16, mapped=16 pages, V=1',
            'P':f'M={protocol["fixed_memory_ops"]:,}, mapped=256 pages, V=1',
            'V':f'M={protocol["fixed_memory_ops"]:,}, P=mapped=16 pages'}[axis],fontsize=10)
    label = crossover_sampling_note(data) or 'Full measurement'
    fig.suptitle(f'E08 backend crossover — {label} · {protocol["blocks"]} paired blocks')
    fig.text(.5,.01,'Values below 1 indicate lower Host latency. Bands show pointwise 95% block-bootstrap intervals. The vertical marker denotes software cache capacity.',ha='center',fontsize=9)
    fig.tight_layout(rect=(0,.045,1,.94))
    for extension in ('png','svg','pdf'): fig.savefig(out/f'backend-crossover.{extension}',dpi=170)
    plt.close(fig)
    if export_e08_crossover_paper(out, run_profile=protocol['profile']) is None:
        raise ValueError(f'E08 crossover paper export requires valid measured points in {out / "summary.csv"}')


def main(argv=None):
    from experiment_profile import protocol_profile, public_profile
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('plan','prepare','run','all','verify','plot'))
    parser.add_argument('--profile',type=public_profile, choices=('quick','full'),default='quick')
    parser.add_argument('--build',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--cpu',type=int)
    parser.add_argument('--fixed-memory-ops',type=int,default=2_000_000)
    args=parser.parse_args(argv)
    args.profile = protocol_profile(args.profile)
    protocol=plan(args.profile,args.fixed_memory_ops)
    if args.action=='plan': print(json.dumps(protocol,indent=2)); return 0
    if args.action in ('prepare','run','all') and args.build is None: parser.error('--build is required')
    if args.action!='prepare' and args.output is None: parser.error('--output is required')
    build=args.build.resolve() if args.build else None; out=args.output.resolve() if args.output else None
    if args.action in ('prepare','run','all'):
        with exclusive():
            if args.action=='prepare' or (args.action=='all' and not build.exists()): prepare(ROOT,build)
            if args.action!='prepare': run(build,out,protocol,selected_cpu() if args.cpu is None else args.cpu)
    elif args.action=='verify': verify(out,build)
    elif args.action=='plot': verify(out,build)
    if args.action in ('run','all','plot'): plot(out)
    return 0


if __name__=='__main__':
    try: raise SystemExit(main())
    except (ValueError,subprocess.CalledProcessError,subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error))
