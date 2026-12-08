#!/usr/bin/env python3
"""Frozen E07-G4 campaign: shared real runner, independent ledger oracle, paired statistics."""
import argparse,csv,gzip,hashlib,json,os,platform,shutil,statistics,subprocess,sys,time,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'experiments/support/runner'))
from performance_host import exclusive,selected_cpu,topology,snapshot
ROUTES={'A':'kernel-builtin','C':'kernel-module','B':'host-reference'}
ORDERS=['ACB','CBA','BAC','BCA','ABC','CAB','ACB','CBA','BAC','BCA'] # spec ABC uses builtin/module/Host; local letters A/C/B
CELLS=[(o,n) for o in (1,2,3) for n in (1,8,64)]+[(0,1)]
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def read_json(p):
    p=Path(p)
    if p.suffix=='.gz':
        with gzip.open(p,'rt') as f:return json.load(f)
    return json.loads(p.read_text())
def write(p,v):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\n')
def run(argv,log,env=None):
    with log.open('w') as f:
        p=subprocess.run([str(a) for a in argv],cwd=ROOT,stdout=f,stderr=subprocess.STDOUT,env=env)
    if p.returncode:raise RuntimeError(f'command failed {p.returncode}: {log}')
def prepare(out, *, lifecycle_acceptance=False):
    out.mkdir(parents=True,exist_ok=False)
    env={**os.environ,'CARGO_NET_OFFLINE':'true','CARGO_PROFILE_RELEASE_LTO':'true','CARGO_PROFILE_RELEASE_CODEGEN_UNITS':'1','CARGO_PROFILE_RELEASE_OPT_LEVEL':'3'}
    commands=[]
    def cmd(argv,label):
        run(argv,out/(label+'.log'),env);commands.append(dict(argv=list(map(str,argv)),log=label+'.log',returncode=0))
    with exclusive():
        cmd(['make','-C','contract-examples/txplane_coin_acceptance','MODULES=modules/basic_probe','all','verify-bpa'],'user')
        shutil.copy2(ROOT/'contract-examples/txplane_coin_acceptance/out/txplane_coin_acceptance.bpa',out/'user.bpa')
        cmd(['make','-C','sdk-and-tools/crates/system-bpa/coin-service','all'],'module')
        shutil.copy2(ROOT/'sdk-and-tools/crates/system-bpa/coin-service/target/coin-function.txar',out/'coin-function.txar')
        for letter,route in ROUTES.items():
            cmd(['make','-C','kernel','FUNCTION_LOCATION='+route,'all','check-layout'],route)
            dest=out/letter;dest.mkdir();shutil.copy2(ROOT/'kernel/kernel.elf',dest/'kernel.elf')
        diagnostic_features='software-mmu-only,workload-measurement' + (',coin-lifecycle-acceptance' if lifecycle_acceptance else '')
        for name,features in [('off','software-mmu-only'),('diagnostic',diagnostic_features)]:
            cmd(['cargo','build','--offline','--locked','--release','-p','txplane-chain','--features',features,'--bin','txplane-contract-runner'],'driver-'+name)
            shutil.copy2(ROOT/'target/release/txplane-contract-runner',out/('driver-'+name))
    files={str(p.relative_to(out)):dict(sha256=sha(p),bytes=p.stat().st_size) for p in out.rglob('*') if p.is_file()}
    source={}
    for name in subprocess.check_output(['git','ls-files','-co','--exclude-standard'],cwd=ROOT,text=True).splitlines():
        p=ROOT/name
        if p.is_file() and (p.suffix in ('.rs','.toml','.lock','.py','.sh','.ld','.json','.mk','.S','.c','.h') or p.name in ('Makefile','makefile')) and (name.startswith(('common/','kernel/','vm/','chain/','sdk-and-tools/','contract-examples/','experiments/support/','scripts/')) or '/' not in name):
            source[name]=sha(p)
    write(out/'manifest.json',dict(schema='txplane.e07.coin-build.v1',head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),dirty=True,
        source_files=source,source_digest=hashlib.sha256(json.dumps(source,sort_keys=True).encode()).hexdigest(),files=files,commands=commands,
        lifecycle_acceptance=lifecycle_acceptance,diagnostic_features=diagnostic_features.split(','),
        default='B',formal_loop='reference-with-step-quiet',backend='software-mmu',probe_off_features=['software-mmu-only'],
        kernel_profile='release-lto opt-level=3 lto=true codegen-units=1',module_profile='release opt-level=3 lto=true codegen-units=1 (experiment override of module size default)',host_profile='release opt-level=3 lto=true codegen-units=1',
        budget=50000000,security='mandatory checks; no optional SECURITY binding; fixed across routes'))
    with tarfile.open(out/'source.tar.gz','w:gz') as archive:
        for name in sorted(source):archive.add(ROOT/name,arcname=name,recursive=False)
    (out/'source.patch').write_bytes(subprocess.check_output(['git','diff','--binary'],cwd=ROOT))
def request(build,letter,op,n,diagnostic=False,quick=False):
    k=build/letter/'kernel.elf';b=build/'user.bpa';m=build/'coin-function.txar'
    return dict(schema='txplane.e07.coin-sequence.v1',bpa=str(b),kernel=str(k),bpa_sha256=sha(b),kernel_sha256=sha(k),
        coin_module=str(m) if letter=='C' else None,coin_module_sha256=sha(m) if letter=='C' else None,
        operation=op,count=n,measured_transactions=1 if quick or diagnostic else 100,warmup_transactions=0 if quick or diagnostic else 2,
        resource_limit=50000000,diagnostic=diagnostic)
def verify(raw):
    op,n=raw['operation'],raw['count'];results=[]
    if not raw['diagnostic']:
        assert not any(raw['probe_compiled'].values()),'formal driver contains observers'
    assert raw['fallback_count']==0
    for row in raw['transactions']:
        rec=row['receipt'];batch=row['batch'];after=row['after']
        if rec['status']!='Committed':
            assert n==64 or op in (10,11),('unexpected business rejection',op,n,rec['failure'])
            assert row['rollback_equal'] is True,('rollback',op,n,batch)
            expected={10:0x434f1002,11:0x434f1001}.get(op,0x434f1003)
            assert ((rec['failure'] or {}).get('error_code')==expected or (n==64 and op in (1,3) and not rec['failure'] and 'object table rejected' in str(rec['trace']))),('unknown rejection',op,n,rec['failure'],rec['trace'][:1])
            results.append(dict(batch=batch,status='Rejected',failure=rec['failure'],raw_status=rec['raw_status'],rollback=True));continue
        input_slots=n if op==1 else 1 if op==2 else n+1 if op==3 else 0
        inputs={10000+batch*128+i for i in range(input_slots)}
        for field in ('changed_objects','created_objects','deleted_objects'):
            assert len(rec[field])==len(set(rec[field])),('duplicate lifecycle id',field)
        assert set(rec['changed_objects'])==inputs|set(rec['created_objects']),('unexpected object write',op,n,rec['changed_objects'])
        assert len(after)==len({x['id'] for x in after})
        assert all(x['type']==0x434f0001 and len(bytes.fromhex(x['data_hex']))==40 for x in after)
        assert all(x['version']==(1 if x['id'] in inputs else 0) for x in after)
        amount=lambda x:int.from_bytes(bytes.fromhex(x['data_hex'])[32:40],'little')
        created=[x for x in after if x['id'] in rec['created_objects']]
        if op==1:
            assert len(after)==n and not rec['created_objects'] and not rec['deleted_objects']
            assert all(amount(x)==1000 and x['owner']=='address:0x'+(43).to_bytes(8,'little').hex()+'00'*24 for x in after),('transfer state',after)
        elif op==2:
            assert len(rec['created_objects'])==n and not rec['deleted_objects'] and len(after)==n+1,(n,after,rec)
            src=[x for x in after if x['id']==10000+batch*128];assert len(src)==1 and amount(src[0])==1000-n
            assert all(amount(x)==1 and x['owner']=='contract:100' for x in created) and sum(amount(x) for x in after)==1000
            assert src[0]['owner']=='account:42'
        elif op==3:
            assert len(rec['deleted_objects'])==n and not rec['created_objects'] and len(after)==1
            assert after[0]['id']==10000+batch*128 and amount(after[0])==1000+n and after[0]['owner']=='account:42'
            assert sorted(rec['deleted_objects'])==[10000+batch*128+i for i in range(1,n+1)]
        else:assert rec['returned_hex']=='37000000',rec['returned_hex']
        assert rec['returned_hex']==(55 if op==0 else n).to_bytes(4,'little').hex()
        results.append(dict(batch=batch,status='Committed',after=after,created=rec['created_objects'],deleted=rec['deleted_objects'],events=rec['events']))
    return results

def campaign(build,out,quick=False):
    manifest=json.loads((build/'manifest.json').read_text())
    for name,item in manifest['files'].items():assert sha(build/name)==item['sha256'],name
    out.mkdir(parents=True,exist_ok=False);cpu=selected_cpu()
    write(out/'sampling.json',dict(schema='txplane.e07.coin-sampling.v1',profile='quick' if quick else 'paper',seed=0,bootstrap_seed=0,bootstrap_samples=10000,
        blocks=1 if quick else 10,orders=ORDERS,steady=1 if quick else 100,warmup=0 if quick else 2,cold=1,cpu=cpu,topology=topology(cpu),
        campaign_script_sha256=sha(__file__),build=str(build),manifest_sha256=sha(build/'manifest.json'),operation_names={'0':'fib10','1':'transfer','2':'split','3':'merge'},
        clock='std::time::Instant; service run_next entry to receipt after commit/fees; outer sequence includes submission and input preparation, excludes JSON/readbacks',
        failure_policy='retain first rejection; no steady population for resource-invalid points; never count rejection as throughput'))
    env={k:v for k,v in os.environ.items() if k!='TXPLANE_PERF_CPU'};env['TXPLANE_MEMORY_BACKEND']='software-mmu'
    index=[];oracle={}
    with exclusive():
        for block,order in enumerate(ORDERS[:1] if quick else ORDERS):
            for letter in order:
                for op,n in CELLS:
                    name=f'b{block:02d}-{letter}-op{op}-n{n}';req=request(build,letter,op,n,quick=quick)
                    reqpath=out/(name+'.request.json');write(reqpath,req)
                    before=snapshot(cpu)
                    run(['taskset','-c',str(cpu),build/'driver-off','--coin-sequence',reqpath,out/(name+'.json')],out/(name+'.log'),env)
                    raw=json.loads((out/(name+'.json')).read_text());oracle[name]=verify(raw)
                    index.append(dict(name=name,block=block,route=letter,operation=op,count=n,raw=name+'.json',sha256=sha(out/(name+'.json')),host_before=before,host_after=snapshot(cpu)))
                    print(name,raw['transactions'][0]['receipt']['status'],flush=True)
                    write(out/'index.json',index)
    write(out/'oracle.json',dict(status='PASS',sequences=len(oracle),transactions=sum(map(len,oracle.values()))))
    # Compare the independently validated business effects, never receipt bytes or Gas.
    for block in range(1 if quick else 10):
        for op,n in CELLS:
            rows=[oracle[f'b{block:02d}-{letter}-op{op}-n{n}'] for letter in ROUTES]
            assert rows[0]==rows[1]==rows[2],('cross-route effect mismatch',block,op,n)
    write(out/'consistency.json',dict(status='PASS',blocks=1 if quick else 10,scope='all committed business states, created/deleted sets, events; rejected error and rollback; Gas reported separately'))

def diagnostic(build,out):
    out.mkdir(parents=True,exist_ok=False);cpu=selected_cpu();env={k:v for k,v in os.environ.items() if k!='TXPLANE_PERF_CPU'};env['TXPLANE_MEMORY_BACKEND']='software-mmu'
    with exclusive():
        for letter in ROUTES:
            for op,n in CELLS+[(10,8),(11,1)]:
                name=f'{letter}-op{op}-n{n}';req=request(build,letter,op,n,diagnostic=True);p=out/(name+'.request.json');write(p,req)
                run(['taskset','-c',str(cpu),build/'driver-diagnostic','--coin-sequence',p,out/(name+'.json')],out/(name+'.log'),env)
                raw=json.loads((out/(name+'.json')).read_text());verify(raw)
                print('diagnostic',name,flush=True)

def plot_latency(summary,out):
    """Render the two transaction metrics from an already computed summary."""
    import numpy as np
    os.environ.setdefault('MPLCONFIGDIR',str(ROOT/'target/matplotlib-cache'))
    import matplotlib;matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    colors={'A':'#2878b5','C':'#e69f00','B':'#389861'}
    from matplotlib import font_manager
    available={f.name for f in font_manager.fontManager.ttflist}
    family=next((name for name in ('Noto Sans CJK SC','Source Han Sans SC','Droid Sans Fallback','AR PL UMing CN') if name in available),None)
    if family is None:raise RuntimeError('Chinese plot titles require a CJK font (e.g. Noto Sans CJK SC)')
    title_font=font_manager.FontProperties(family=['DejaVu Sans',family])
    for metric, label, filename, title in [('median_ns','median','latency','Median transaction duration'),('mean_ns','arithmetic mean','latency-mean','Average time for a complete transaction')]:
        fig,axes=plt.subplots(1,3,figsize=(12,4.1),layout='constrained')
        for op,ax in zip((1,2,3),axes):
            for j,letter in enumerate(('A','B','C')):
                rows=[next(x for x in summary if (x['operation'],x['count'],x['route'])==(op,n,letter)) for n in (1,8,64)]
                ax.bar(np.arange(3)+(j-1)*.24,[(r[metric] or 0)/1e6 for r in rows],.23,label=f'{letter} {ROUTES[letter]}',color=colors[letter])
                for x,r in enumerate(rows):
                    if r[metric] is None:ax.text(x+(j-1)*.24,.02,'R',ha='center',transform=ax.get_xaxis_transform(),color=colors[letter])
            ax.set(title={1:'transfer',2:'split',3:'merge (join)'}[op],xticks=range(3),xticklabels=['1','8','64'],xlabel='Operations per transaction',ylabel=f'Committed transaction {label} (ms)');ax.grid(axis='y',alpha=.2)
        axes[0].legend(fontsize=7);fig.suptitle(title+'\nE07-G4 · software MMU · probe off · R = resource rejection',fontproperties=title_font,fontsize=13)
        for ext in ('png','svg','pdf'):fig.savefig(out/(filename+'.'+ext),dpi=180)
        plt.close(fig)

def paired_block_delta(blocks, *, rng=None, estimator='median'):
    """Frozen G4 whole-block bootstrap, shared by Coin and R05 FUNCTION.

    Supplying the caller's generator preserves the historical stream/order.
    A standalone comparison starts at the preregistered seed zero.
    """
    import math
    import numpy as np
    if len(blocks)!=10 or any(type(v) not in (int,float) or not math.isfinite(v) for v in blocks):
        raise ValueError('G4 requires ten finite independent block differences')
    if estimator not in ('median','mean'):raise ValueError('unknown G4 block estimator')
    rng=np.random.default_rng(0) if rng is None else rng
    values=np.array(blocks)[rng.integers(0,10,(10000,10))]
    boots=(np.median if estimator=='median' else np.mean)(values,axis=1)
    return dict(estimate=(statistics.median if estimator=='median' else statistics.fmean)(blocks),
        ci95=np.quantile(boots,[.025,.975]).tolist(),paired_differences=blocks,
        independent_blocks=10,bootstrap_samples=10000,resampling_unit='independent paired block',estimator=estimator)


def paired_mean_deltas(samples):
    """Mean of paired block-mean differences; percentile bootstrap of whole blocks."""
    import numpy as np
    rng=np.random.default_rng(0);pairs=[]
    for op,n in CELLS:
        for left,right in [('C','A'),('C','B'),('A','B')]:
            blocks=[];counts=[]
            for b in range(10):
                values=[]
                for route in (left,right):
                    v=[s['service_ns'] for s in samples if (s['operation'],s['count'],s['route'],s['block'],s['role'],s['status'])==(op,n,route,b,'measure','Committed')]
                    values.append(v)
                if all(values):
                    counts.extend(map(len,values))
                    blocks.append(statistics.fmean(values[0])-statistics.fmean(values[1]))
            if len(blocks)==10:
                if len(set(counts))!=1:raise ValueError('paired means require equal samples per block and route')
                paired=paired_block_delta(blocks,rng=rng,estimator='mean')
                pairs.append(dict(operation=op,count=n,pair=left+'-'+right,blocks=blocks,
                    samples_per_block=counts[0],mean_delta_ns=statistics.fmean(blocks),
                    ci95_ns=paired['ci95']))
    return pairs


def plot_paired_deltas(pairs,out,metric='median'):
    os.environ.setdefault('MPLCONFIGDIR',str(ROOT/'target/matplotlib-cache'))
    import matplotlib;matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib import font_manager
    from matplotlib.lines import Line2D
    available={f.name for f in font_manager.fontManager.ttflist}
    family=next((name for name in ('Noto Sans CJK SC','Source Han Sans SC','Droid Sans Fallback','AR PL UMing CN') if name in available),None)
    if family is None:raise RuntimeError('Chinese plot titles require a CJK font')
    title_font=font_manager.FontProperties(family=['DejaVu Sans',family])
    titles={'median':'Median paired difference for complete transactions','mean':'Average time for complete transactions, difference between paired blocks'}
    filename='paired-deltas' if metric=='median' else 'paired-mean-deltas'
    fig,ax=plt.subplots(figsize=(11,5.0),layout='constrained')
    primary=[r for r in pairs if r['operation']!=0 and r['pair']!='A-B']
    for i,r in enumerate(primary):
        lo,hi=r['ci95_ns'];v=r[metric+'_delta_ns']
        ax.errorbar(i,v/1e6,yerr=[[max(0,v-lo)/1e6],[max(0,hi-v)/1e6]],fmt='o',markersize=3,capsize=4,elinewidth=1.2,color='#2878b5' if r['pair']=='C-A' else '#389861')
    ax.axhline(0,color='gray',lw=1)
    ax.set(xticks=range(len(primary)),xticklabels=[f"{['fib','transfer','split','merge'][r['operation']]} {r['count']}\n{r['pair']}" for r in primary],ylabel=f'Paired {metric} difference (ms)')
    ax.tick_params(axis='x',labelsize=8)
    ax.legend(handles=[Line2D([],[],color=c,marker='o',linestyle='',label=label) for c,label in [('#2878b5','C - A (module - builtin)'),('#389861','C - B (module - Host)')]],fontsize=8)
    fig.suptitle(titles[metric]+'\nModule minus builtin / Host · 95% block bootstrap CI',fontproperties=title_font,fontsize=13)
    fig.supxlabel('Point: Estimated difference value; Line segment: 95% confidence interval (not the range between the maximum and minimum values))',fontproperties=title_font,fontsize=10)
    for ext in ('png','svg','pdf'):fig.savefig(out/(filename+'.'+ext),dpi=180)
    plt.close(fig)


def report(out):
    import numpy as np
    os.environ.setdefault('MPLCONFIGDIR',str(ROOT/'target/matplotlib-cache'))
    import matplotlib;matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    index=json.loads((out/'index.json').read_text());summary=[];samples=[];group={};rng=np.random.default_rng(0)
    for item in index:
        raw=read_json(out/item['raw']);verify(raw);k=(item['operation'],item['count'],item['route']);group.setdefault(k,[]).append((item,raw))
        for row in raw['transactions']:
            r=row['receipt'];samples.append(dict(block=item['block'],route=item['route'],operation=item['operation'],count=item['count'],batch=row['batch'],role=row['role'],
                status=r['status'],service_ns=row['service_end_ns']-row['service_start_ns'],request_to_commit_ns=row['service_end_ns']-row['request_start_ns'],
                instructions=r['native_instructions'],gas=r['gas_consumed'],kcalls=r['kcalls'],ledger_hcalls=r['hcalls'],
                failure_kind=(r['failure'] or {}).get('kind',''),failure_code=(r['failure'] or {}).get('error_code','')))
    with (out/'samples.csv').open('w') as f:
        w=csv.DictWriter(f,fieldnames=list(samples[0]));w.writeheader();w.writerows(samples)
    for (op,n,letter),runs in group.items():
        steady=[s['service_ns'] for s in samples if (s['operation'],s['count'],s['route'],s['role'],s['status'])==(op,n,letter,'measure','Committed')]
        cold=[r['transactions'][0]['service_end_ns']-r['transactions'][0]['service_start_ns'] for _,r in runs]
        summary.append(dict(operation=op,count=n,route=letter,status='PASS' if steady else 'RESOURCE_REJECTED',blocks=len(runs),steady_samples=len(steady),
            mean_ns=statistics.fmean(steady) if steady else None,median_ns=statistics.median(steady) if steady else None,p95_ns=float(np.quantile(steady,.95)) if steady else None,cold_median_ns=statistics.median(cold),
            genesis_median_ns=statistics.median(r['genesis_ns'] for _,r in runs),deploy_median_ns=statistics.median(r['deploy_end_ns']-r['deploy_start_ns'] for _,r in runs),
            successful_tx_per_s= sum(100 for _,r in runs if len(r['transactions'])==103)/sum((r['measure_end_ns']-r['measure_start_ns'])/1e9 for _,r in runs if r['measure_start_ns']) if steady else None))
    for row in summary:
        valid=[s for s in samples if (s['operation'],s['count'],s['route'],s['role'],s['status'])==(row['operation'],row['count'],row['route'],'measure','Committed')]
        row['gas_median']=statistics.median(s['gas'] for s in valid) if valid else None
        row['instructions_median']=statistics.median(s['instructions'] for s in valid) if valid else None
        row['operation_per_s']=row['successful_tx_per_s']*row['count'] if valid and row['operation']!=0 else None
        runs=group[row['operation'],row['count'],row['route']]
        row['full_sequence_amortized_ns']=statistics.median((r['genesis_ns']+r['sequence_end_ns'])/len(r['transactions']) for _,r in runs) if valid else None
    write(out/'summary.json',summary)
    pairs=[]
    for op,n in CELLS:
        for left,right in [('C','A'),('C','B'),('A','B')]:
            blocks=[]
            for b in range(10):
                values=[]
                for letter in (left,right):
                    v=[s['service_ns'] for s in samples if (s['operation'],s['count'],s['route'],s['block'],s['role'],s['status'])==(op,n,letter,b,'measure','Committed')]
                    values.append(statistics.median(v) if v else None)
                if None not in values:blocks.append(values[0]-values[1])
            if len(blocks)==10:
                paired=paired_block_delta(blocks,rng=rng)
                pairs.append(dict(operation=op,count=n,pair=left+'-'+right,blocks=blocks,median_delta_ns=statistics.median(blocks),ci95_ns=paired['ci95']))
    write(out/'paired-deltas.json',pairs)
    plot_latency(summary,out)
    colors={'A':'#2878b5','C':'#e69f00','B':'#389861'}
    plot_paired_deltas(pairs,out)
    mean_pairs=paired_mean_deltas(samples)
    write(out/'paired-mean-deltas.json',mean_pairs)
    plot_paired_deltas(mean_pairs,out,'mean')
    fig,ax=plt.subplots(figsize=(8,4),layout='constrained')
    for j,letter in enumerate(ROUTES):
        values=[next(r['cold_median_ns'] for r in summary if (r['operation'],r['count'],r['route'])==(op,1,letter))/1e6 for op in (1,2,3,0)]
        ax.bar(np.arange(4)+(j-1)*.24,values,.23,color=colors[letter],label=letter+' '+ROUTES[letter])
    ax.set(xticks=range(4),xticklabels=['transfer 1','split 1','merge 1','Fib(10)'],ylabel='First invocation median (ms, log scale)',title='Cold factory / first invocation · preparation included as actually incurred');ax.set_yscale('log');ax.legend(fontsize=8);ax.grid(axis='y',alpha=.2)
    for ext in ('png','svg','pdf'):fig.savefig(out/('cold-first-call.'+ext),dpi=180)
    plt.close(fig)
    from e07_coin_report import render_report
    render_report(sys.modules[__name__],out,summary,pairs,[(item,raw) for runs in group.values() for item,raw in runs])
    print(json.dumps(summary,indent=2))

def functional(build,out):
    out.mkdir(parents=True,exist_ok=False)
    with exclusive():
        for letter,route in ROUTES.items():
            env={**{k:v for k,v in os.environ.items() if k!='TXPLANE_PERF_CPU'},'COIN_DRIVER':str(build/'driver-off'),'COIN_BPA':str(build/'user.bpa'),
                'COIN_KERNEL':str(build/letter/'kernel.elf'),'COIN_FUNCTION_MODULE':str(build/'coin-function.txar'),
                'COIN_PATH':route,'COIN_SKIP_UNIT':'1','COIN_RESULTS':str(out/letter)}
            run(['bash','scripts/regression/regression-basic-coin.sh','--skip-build'],out/(letter+'.log'),env)
    write(out/'verification.json',dict(status='PASS',routes=3,cases_per_route=13,scope='same frozen probe-off artifacts; ten functions and prior authorization/rollback vectors'))

def verify_saved(out, write_result=True):
    index=json.loads((out/'index.json').read_text());sampling=json.loads((out/'sampling.json').read_text())
    expected={(b,letter,op,n) for b in range(sampling['blocks']) for letter in ROUTES for op,n in CELLS}
    assert {(r['block'],r['route'],r['operation'],r['count']) for r in index}==expected
    assert len(index)==len(expected)
    projected={};committed=rejected=0;drivers=set();users=set();kernels={letter:set() for letter in ROUTES}
    for item in index:
        path=out/item['raw'];assert sha(path)==item['sha256']
        raw=read_json(path);rows=verify(raw)
        assert (raw['operation'],raw['count'])==(item['operation'],item['count'])
        drivers.add(raw['driver_sha256']);users.add(raw['bpa_sha256']);kernels[item['route']].add(raw['kernel_sha256'])
        roles=[t['role'] for t in raw['transactions']]
        assert roles==(['cold']+['warmup']*sampling['warmup']+['measure']*sampling['steady'] if rows[0]['status']=='Committed' else ['cold'])
        for tx in raw['transactions']:
            assert tx['request_start_ns']<=tx['service_start_ns']<tx['service_end_ns']
        if rows[0]['status']=='Committed':
            assert len(rows)==1+sampling['warmup']+sampling['steady']
            committed+=len(rows)
        else:
            assert len(rows)==1;rejected+=1
        projected[item['block'],item['route'],item['operation'],item['count']]=rows
    for b in range(sampling['blocks']):
        for op,n in CELLS:
            assert projected[b,'A',op,n]==projected[b,'C',op,n]==projected[b,'B',op,n],(b,op,n,'cross-route mismatch')
    assert len(drivers)==len(users)==1 and all(len(v)==1 for v in kernels.values())
    result=dict(status='PASS',sequences=len(index),committed=committed,rejected_resource_points=rejected,
        independent_oracle='ledger amounts/owners/UID effects, exact create/delete sets, typed result and full business rollback; no calls to Coin core')
    if write_result:write(out/'verification.json',result)
    return result

def diagnostics_report(directory,quick):
    rows=[];equality=[]
    for letter in ROUTES:
        for op,n in CELLS+[(10,8),(11,1)]:
            path=directory/f'{letter}-op{op}-n{n}.json';raw=read_json(path);verify(raw)
            for tx in raw['transactions']:
                rec=tx['receipt'];observations=[json.loads(t.split(';',1)[1]) for t in rec['trace'] if t.startswith('txplane-workload-observation-v1;')]
                entry=dict(route=letter,operation=op,count=n,batch=tx['batch'],status=rec['status'],gas=rec['gas_consumed'],kcalls=rec['kcalls'])
                if observations:
                    o=observations[0];w=o['host_work'];handlers=w['hcall_handlers'];native=[h for h in handlers if h['id']==0x85000001]
                    entry.update(coin_kcalls=w['coin_kcalls'],native_body_ns=w['coin_native_body_ns'],hcall_handlers=handlers,
                        kernel_steps=o['instruction_mix']['kernel_steps'],user_steps=sum(o['instruction_mix']['user_steps_by_view'].values()),
                        function_calls=len(o['function_invocations']['calls']),observation_error=w['error'])
                    if rec['status']=='Committed':
                        expected=0 if op==0 else n
                        assert sum(x['calls'] for x in native)==(expected if letter=='B' else 0),(letter,op,n,'native call count')
                        assert sum(x['returned_calls'] for x in w['coin_kcalls'])==expected,(letter,op,n,'Coin KCALL count')
                        assert entry['function_calls']==(expected if letter=='C' else 0),(letter,op,n,'module entry count',entry['function_calls'])
                    entry['stage_ns']={}
                    record=next((x for x in raw['diagnostic_stages'] if x['transaction_id']==rec['transaction_id']),None)
                    if record:
                        entry['stage_error']=record['error']
                        for span in record['spans']:
                            name=span['name'];entry['stage_ns'][name]=entry['stage_ns'].get(name,0)+span['end_ns']-span['start_ns']
                rows.append(entry)
            if op<10:
                other=json.loads((quick/f'b00-{letter}-op{op}-n{n}.json').read_text())
                assert verify(raw)==verify(other),(letter,op,n,'probe effects differ')
                for left,right in zip(raw['transactions'],other['transactions']):
                    for field in ('gas_consumed','native_instructions','kcalls','hcalls'):
                        assert left['receipt'][field]==right['receipt'][field],(letter,op,n,field)
                equality.append(dict(route=letter,operation=op,count=n,status='PASS'))
    os.environ.setdefault('MPLCONFIGDIR',str(ROOT/'target/matplotlib-cache'))
    import numpy as np
    import matplotlib;matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig,axes=plt.subplots(1,2,figsize=(13,4.6),layout='constrained')
    valid=[r for r in rows if r['batch']==1 and r['operation'] in (1,2,3) and r['count'] in (1,8)]
    cells=[(op,n) for op in (1,2,3) for n in (1,8)]
    for j,letter in enumerate(ROUTES):
        costs=[sum(x['inclusive_ns'] for x in next(r for r in valid if (r['route'],r['operation'],r['count'])==(letter,op,n))['coin_kcalls'])/1e6 for op,n in cells]
        axes[0].bar(np.arange(6)+(j-1)*.24,costs,.23,label=letter)
    body=[next(r for r in valid if (r['route'],r['operation'],r['count'])==('B',op,n)) for op,n in cells]
    axes[1].plot(range(6),[r['native_body_ns']/1000 for r in body],'o-',label='B native execute')
    axes[1].plot(range(6),[sum(h['handler_ns'] for h in r['hcall_handlers'] if h['id']==0x85000001)/1000 for r in body],'s-',label='B Coin HCALL handler (includes native)')
    for ax in axes:
        ax.set_xticks(range(6),[f"{['fib','transfer','split','merge'][op]} {n}" for op,n in cells]);ax.set_xlabel('Operation / operations per transaction');ax.tick_params(axis='x',labelsize=8);ax.legend();ax.grid(axis='y',alpha=.2)
    axes[0].set(title='Sum of Coin KCALL inclusive spans',ylabel='Accumulated time in one transaction (ms)')
    axes[1].set(title='B native / Coin HCALL handler (nested)',ylabel='Accumulated time in one transaction (us)')
    fig.suptitle('DIAGNOSTIC · batch=1 · one transaction per parameter point\nAccumulated spans, not mean or median · probes on · nested spans are not additive',fontsize=11)
    for ext in ('png','svg','pdf'):fig.savefig(directory/('diagnostic-boundaries.'+ext),dpi=180)
    plt.close(fig)
    write(directory/'diagnostic-summary.json',rows)
    write(directory/'probe-equivalence.json',dict(status='PASS',cells=equality,scope='same-input off/diagnostic business effects, errors, rollback, Gas, VM instructions and ledger counters; Host trace and wall time excluded'))
    return rows

def lifecycle(args,runner):
    """Explicit G4 adapter; leaves the user's existing E07 default case selection intact."""
    if args.dry_run or args.action=='list':
        print(json.dumps(dict(case='E07-SEMANTIC-PLACEMENT-FUNC',routes=ROUTES,cells=CELLS,
            profile=args.profile,default='B',probe_off=True,formal_blocks=10),ensure_ascii=False,indent=2));return 0
    if args.profile not in ('quick','debug','paper'):raise ValueError('unsupported G4 profile')
    identity=args.run_id or ('g4-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime()))
    if not runner.ID.fullmatch(identity):raise ValueError('invalid run id')
    directory=runner.run_path('E07',args.profile,identity);build=directory/'build';raw=directory/'raw'
    if args.action in ('prepare','run','all') and not build.exists():
        directory.mkdir(parents=True,exist_ok=False);prepare(build)
    if args.action=='prepare':print(str(build));return 0
    if args.action in ('run','all'):campaign(build,raw,args.profile!='paper')
    result=verify_saved(raw)
    if args.action in ('all','collect','plot') and args.profile=='paper':report(raw)
    write(directory/'verification.json',result);print(json.dumps(result));return 0

def archive(results,out,build=None,figures=None,quick=None,diagnostic=None,functional_results=None):
    from e07_coin_archive import archive_campaign
    return archive_campaign(sys.modules[__name__],results,out,build,figures,quick,diagnostic,functional_results)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['prepare','quick','run','diagnostic','report','verify','check-diagnostic','functional','reuse','reuse-verify','archive'])
    p.add_argument('--build',type=Path,help='frozen build directory; archive defaults to sampling.json build')
    p.add_argument('--results',type=Path,help='archive input: existing formal result directory')
    p.add_argument('--figures-dir',type=Path,help='archive publication: new directory; default case/figures/<archive-name>')
    p.add_argument('--quick-results',type=Path,help='existing quick results; pair with diagnostic results for archive')
    p.add_argument('--diagnostic-results',type=Path,help='archive optional diagnostic results; pair with quick results')
    p.add_argument('--functional-results',type=Path,help='archive optional functional verification and logs')
    p.add_argument('--cpu',type=int)
    p.add_argument('--lifecycle-acceptance',action='store_true',help='prepare: enable R13 recovery acceptance in diagnostic driver only')
    p.add_argument('--output',type=Path,required=True,help='new output directory; verify/report use an existing result directory')
    a=p.parse_args()
    out=a.output.resolve();build=a.build.resolve() if a.build else None
    if a.cpu is not None:os.environ['TXPLANE_PERF_CPU']=str(a.cpu)
    if a.lifecycle_acceptance and a.action!='prepare':p.error('--lifecycle-acceptance requires prepare')
    if a.action=='prepare':prepare(out,lifecycle_acceptance=a.lifecycle_acceptance)
    elif a.action=='archive':
        if a.results is None:p.error('archive requires --results EXISTING-FORMAL-RESULTS')
        archive(a.results,a.output,build,a.figures_dir,a.quick_results,a.diagnostic_results,a.functional_results)
    elif a.action=='report':verify_saved(out);report(out)
    elif a.action=='functional':functional(build,out)
    elif a.action=='reuse':
        from e07_coin_reuse import campaign as reuse_campaign
        print(json.dumps(reuse_campaign(sys.modules[__name__],build,out),indent=2))
    elif a.action=='reuse-verify':
        from e07_coin_reuse import verify_saved as verify_reuse_saved
        print(json.dumps(verify_reuse_saved(sys.modules[__name__],out)))
    elif a.action=='verify':print(json.dumps(verify_saved(out)))
    elif a.action=='check-diagnostic':diagnostics_report(out,a.quick_results.resolve())
    elif a.action=='diagnostic':diagnostic(build,out)
    else:campaign(build,out,a.action=='quick')
if __name__=='__main__':main()
