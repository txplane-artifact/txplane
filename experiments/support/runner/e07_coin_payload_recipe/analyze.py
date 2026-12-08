"""Rebuild statistics from receipts, audit source/artifact separation, render independent figures."""
import os,sys,json,csv,statistics,copy,hashlib,tarfile,difflib
from pathlib import Path
import numpy as np
import campaign as run
import importlib
importlib.reload(run)
from e07_coin_payload import verify_route_orders,route_order
api=run.api;OUT=run.OUT;ROOT=run.ROOT;WORK=run.WORK;BUILD=run.BUILD;CASE=OUT.parents[1];FIG=CASE/'figures'/OUT.name

def immutable():
    freeze = api.read_json(OUT / 'freeze.json')
    for name, expected in freeze['source_files'].items():
        assert api.sha(ROOT / name) == expected, ('production source changed', name)
    for name, expected in freeze['seals'].items():
        assert api.sha(ROOT / name) == expected, ('default artifact changed', name)
    for name, record in api.read_json(BUILD / 'manifest.json')['files'].items():
        assert api.sha(BUILD / name) == record['sha256'], ('run artifact changed', name)
    return dict(production_source_files=len(freeze['source_files']),
                default_artifacts_verified=len(freeze['seals']), default_artifacts_unchanged=True)


def fresh_verify():
 records=[];effects={};seq=0
 for directory in ('payload-quick','payload-diagnostic','payload-formal'):
  dest=OUT/directory;index=api.read_json(dest/'index.json');expected=72*(10 if directory=='payload-formal' else 1);assert len(index)==expected
  if directory!='payload-diagnostic':verify_route_orders(index,10 if directory=='payload-formal'else 1)
  if directory=='payload-formal':
   sampling=api.read_json(dest/'sampling.json')
   assert sampling['runtime_manifest_sha256']==api.sha(BUILD/'manifest.json')
   assert sampling['campaign_script_sha256']==api.sha(Path(run.__file__))
   assert sampling['order_helper_sha256']==api.sha(ROOT/'experiments/support/runner/e07_coin_payload.py')
   amendment=OUT/'sampling-order-amendment.json'
   if amendment.exists():
    rejected=api.read_json(OUT/'payload-formal-rejected-fixed-order/index.json');assert not({r['sha256']for r in rejected}&{r['sha256']for r in index}),'reused an earlier raw receipt'
    since=api.read_json(amendment)['detected_unix_ns'];assert all(r['host_before']['unix_ns']>=since for r in index)

  keys=set()
  for item in index:
   key=(item.get('block',0),item['route'],item['operation'],item['count'],item['payload_bytes']);assert key not in keys;keys.add(key)
   p=dest/item['raw'];assert api.sha(p)==item['sha256'];raw=api.read_json(p)
   req=api.read_json(dest/(item['name']+'.request.json'));driver=BUILD/('driver-diagnostic' if directory=='payload-diagnostic' else 'driver-off');run.binding(raw,req,item['route'],driver)
   assert raw['diagnostic']==(directory=='payload-diagnostic');assert not raw['payload_fault']
   business=api.verify(raw);ek=(directory,key[0],key[2],key[3],key[4]);seq+=1
   if ek in effects:assert effects[ek]==business
   else:effects[ek]=business
   if raw['diagnostic']:
    run.check_packet(raw,item['route'],item['payload_bytes'])
    off=api.read_json(OUT/'payload-quick'/('b00-'+item['name']+'.json'));assert business==api.verify(off)
    for a,b in zip(raw['transactions'],off['transactions']):
     for field in ('native_instructions','gas_consumed','kcalls'):assert a['receipt'][field]==b['receipt'][field]

   expectedroles=['cold']+(['warmup']*2+['measure']*100 if directory=='payload-formal' else ['measure']);assert [t['role']for t in raw['transactions']]==expectedroles
   if directory=='payload-formal':
    for tx in raw['transactions']:
     records.append(dict(block=item['block'],route=item['route'],operation=item['operation'],count=item['count'],payload_bytes=item['payload_bytes'],batch=tx['batch'],role=tx['role'],service_ns=tx['service_end_ns']-tx['service_start_ns'],instructions=tx['receipt']['native_instructions'],gas=tx['receipt']['gas_consumed']))
  assert keys=={(b,r,op,n,L)for b in range(10 if directory=='payload-formal' else 1)for r in 'ABC'for op,n,L in run.CELLS}
 for L in (0,1024,1640):
  dest=OUT/f'semantic-L{L}'/'reuse-complete';run.reuse.verify_saved(api,dest)
  for item in api.read_json(dest/'index.json'):
   raw=api.read_json(dest/item['raw']);req=api.read_json(dest/(Path(item['raw']).stem+'-request.json'));run.binding(raw,req,item['route'],BUILD/('driver-diagnostic' if item['diagnostic']else'driver-off'));assert raw['payload_bytes']==L
  assert api.read_json(OUT/f'semantic-L{L}'/'trap-negative-verification.json')['rejected_mutations']==216
 dest=OUT/'payload-negative';index=api.read_json(dest/'index.json');assert len(index)==132
 for item in index:
  p=dest/item['raw'];assert api.sha(p)==item['sha256'];raw=api.read_json(p)
  req=api.read_json(dest/(item['name']+'.request.json'));run.binding(raw,req,item['route'],BUILD/'driver-diagnostic')
  assert raw['payload_fault']==item['fault'];run.verify_negative(raw,item['operation'],item['count'])
 run.reuse.verify_saved(api,OUT/'original-reuse/reuse-complete')
 assert api.read_json(OUT/'original-reuse/trap-negative-verification.json')['rejected_mutations']==216
 for directory in ('original-quick','original-formal'):api.verify_saved(OUT/directory,write_result=False)
 if(OUT/'statistics/summary.json').exists():verify_statistics(records)
 return records,dict(sequences=seq,records=len(records))

def stats(records):
 dest=OUT/'statistics';dest.mkdir(exist_ok=False)
 with (dest/'samples.csv').open('w') as f:
  w=csv.DictWriter(f,fieldnames=list(records[0]));w.writeheader();w.writerows(records)
 table=[];pairs=[];growth=[];lookup={}
 for op,n,L in run.CELLS:
  for route in 'ABC':
   group=[r for r in records if (r['operation'],r['count'],r['payload_bytes'],r['route'])==(op,n,L,route)]
   steady=[r for r in group if r['role']=='measure'];assert len(steady)==1000
   vs=[r['service_ns']/1e6 for r in steady];cold=[r['service_ns']/1e6 for r in group if r['role']=='cold'];assert len(cold)==10
   blockmed=[statistics.median(r['service_ns']/1e6 for r in steady if r['block']==b)for b in range(10)]
   blockmean=[statistics.fmean(r['service_ns']/1e6 for r in steady if r['block']==b)for b in range(10)]
   instr=sorted({r['instructions'] for r in steady});assert len(instr)==1
   row=dict(operation=op,count=n,payload_bytes=L,route=route,samples=1000,median_ms=statistics.median(vs),mean_ms=statistics.fmean(vs),p95_ms=float(np.quantile(vs,.95)),cold_median_ms=statistics.median(cold),instructions=instr[0],block_medians=blockmed,block_means=blockmean)
   table.append(row);lookup[op,n,L,route]=row
 def estimate(ds,metric):
  a=np.array(ds);rng=np.random.default_rng(0);sample=a[rng.integers(0,len(ds),(10000,len(ds)))];boots=np.median(sample,axis=1)if metric=='median'else np.mean(sample,axis=1)
  return dict(estimate_ms=statistics.median(ds)if metric=='median'else statistics.fmean(ds),ci95_ms=np.quantile(boots,[.025,.975]).tolist(),blocks=ds)
 for op,n,L in run.CELLS:
  for left,right in [('C','B'),('C','A'),('A','B')]:
   for metric,field in [('median','block_medians'),('mean','block_means')]:
    ds=[a-b for a,b in zip(lookup[op,n,L,left][field],lookup[op,n,L,right][field])];pairs.append(dict(operation=op,count=n,payload_bytes=L,pair=left+'-'+right,metric=metric,**estimate(ds,metric)))
    if L:
     baseline=[a-b for a,b in zip(lookup[op,n,0,left][field],lookup[op,n,0,right][field])]
     growth.append(dict(operation=op,count=n,payload_bytes=L,pair=left+'-'+right,metric=metric,reference_payload_bytes=0,**estimate([a-b for a,b in zip(ds,baseline)],metric)))
 order_sensitivity=[]
 for pair in pairs:
  if pair['pair']!='C-B':continue
  for earlier in 'BC':
   ds=[value for b,value in enumerate(pair['blocks'])if (route_order(b,pair['operation'],pair['count'],pair['payload_bytes']).index('B')<route_order(b,pair['operation'],pair['count'],pair['payload_bytes']).index('C'))==(earlier=='B')]
   order_sensitivity.append(dict(operation=pair['operation'],count=pair['count'],payload_bytes=pair['payload_bytes'],metric=pair['metric'],earlier=earlier,blocks=len(ds),estimate_ms=statistics.median(ds)if pair['metric']=='median'else statistics.fmean(ds)))
 api.write(dest/'order-robustness.json',order_sensitivity)
 api.write(dest/'summary.json',table);api.write(dest/'paired-deltas.json',pairs);api.write(dest/'gap-growth.json',growth)
 return table,pairs,growth

def verify_statistics(records):
 """Independent CSV/NumPy reconstruction; never rewrites published numbers."""
 dest=OUT/'statistics'
 with (dest/'samples.csv').open()as stream:saved=list(csv.DictReader(stream))
 assert len(saved)==len(records)==74160
 for a,b in zip(saved,records):
  assert a.keys()==b.keys()
  for k,value in b.items():assert a[k]==str(value),(k,a[k],value)
 groups={}
 for row in saved:
  key=tuple(int(row[k])for k in('operation','count','payload_bytes'))+(row['route'],)
  groups.setdefault(key,[]).append(row)
 block_values={}
 summary=api.read_json(dest/'summary.json');assert len(summary)==len(groups)==72
 for row in summary:
  key=(row['operation'],row['count'],row['payload_bytes'],row['route']);g=groups[key]
  values=np.array([int(r['service_ns'])/1e6 for r in g if r['role']=='measure']);assert len(values)==1000
  cold=np.array([int(r['service_ns'])/1e6 for r in g if r['role']=='cold']);assert len(cold)==10
  for name,value in [('median_ms',np.median(values)),('mean_ms',np.mean(values)),('p95_ms',np.quantile(values,.95)),('cold_median_ms',np.median(cold))]:assert np.isclose(row[name],value,rtol=0,atol=1e-12),name
  for metric in('median','mean'):
   fn=np.median if metric=='median'else np.mean
   bs=np.array([fn([int(r['service_ns'])/1e6 for r in g if r['role']=='measure'and int(r['block'])==b])for b in range(10)])
   block_values[key+(metric,)]=bs
 for name in('paired-deltas','gap-growth'):
  entries=api.read_json(dest/(name+'.json'));assert len(entries)==(144 if name=='paired-deltas'else 120)
  for row in entries:
   op,n,L,metric=row['operation'],row['count'],row['payload_bytes'],row['metric'];left,right=row['pair'].split('-')
   ds=block_values[op,n,L,left,metric]-block_values[op,n,L,right,metric]
   if name=='gap-growth':ds-=block_values[op,n,0,left,metric]-block_values[op,n,0,right,metric]
   fn=np.median if metric=='median'else np.mean
   assert np.allclose(row['blocks'],ds,rtol=0,atol=1e-12)
   assert np.isclose(row['estimate_ms'],fn(ds),rtol=0,atol=1e-12)
   rng=np.random.default_rng(0);boots=fn(ds[rng.integers(0,10,(10000,10))],axis=1)
   assert np.allclose(row['ci95_ms'],np.quantile(boots,[.025,.975]),rtol=0,atol=1e-12)
 return dict(status='PASS',csv_rows=len(saved),summary_cells=72,paired_and_growth_intervals=264)

def plots(table,pairs):
 os.environ.setdefault('MPLCONFIGDIR',str(ROOT/'target/matplotlib-cache'))
 import matplotlib;matplotlib.use('Agg')
 import matplotlib.pyplot as plt
 from matplotlib.font_manager import FontProperties
 font=FontProperties(family=['DejaVu Sans','Droid Sans Fallback']);assert not(OUT/'checksums.json').exists();FIG.mkdir(parents=True,exist_ok=True)
 colors={'A':'#2878b5','B':'#389861','C':'#e69f00'}
 for metric,title in [('median','Median transaction duration'),('mean','Average time for a complete transaction')]:
  fig,axes=plt.subplots(2,2,figsize=(13,8),layout='constrained')
  for ax,(op,n) in zip(axes.flat,[(2,1),(3,1),(2,8),(3,8)]):
   for j,route in enumerate('ABC'):
    ys=[next(r for r in table if(r['operation'],r['count'],r['payload_bytes'],r['route'])==(op,n,L,route))[metric+'_ms']for L in run.LENGTHS]
    ax.bar(np.arange(6)+(j-1)*.25,ys,.24,color=colors[route],label=route+' '+api.ROUTES[route])
   ax.set(title=('split_with_payload'if op==2 else'join_with_payload')+f' · N={n}',xticks=range(6),xticklabels=run.LENGTHS,xlabel='Payload bytes per call',ylabel='Full transaction (ms)');ax.grid(axis='y',alpha=.2);ax.legend(fontsize=8,loc='upper left');ax.set_ylim(0,1.3*max(r[metric+'_ms']for r in table if(r['operation'],r['count'])==(op,n)))
  fig.suptitle(title+': Independent large-parameter Coin experiment',fontproperties=font,fontsize=15)
  fig.supxlabel('10 blocks × 100 steady-state; probe off; unit: ms/complete transaction, not divided by N; the original performance matrix remains unchanged',fontproperties=font,fontsize=10)
  for ext in ('png','svg','pdf'):fig.savefig(FIG/('payload-'+metric+'.'+ext),dpi=160)
  plt.close(fig)
  fig,axes=plt.subplots(2,2,figsize=(13,8),layout='constrained')
  for ax,(op,n) in zip(axes.flat,[(2,1),(3,1),(2,8),(3,8)]):
   for offset,pair,color in [(-.06,'C-B','#389861'),(.06,'C-A','#2878b5')]:
    rs=[next(r for r in pairs if(r['operation'],r['count'],r['payload_bytes'],r['pair'],r['metric'])==(op,n,L,pair,metric))for L in run.LENGTHS]
    ys=np.array([r['estimate_ms']for r in rs]);ci=np.array([r['ci95_ms']for r in rs]);ax.errorbar(np.arange(6)+offset,ys,yerr=[ys-ci[:,0],ci[:,1]-ys],fmt='o',capsize=4,color=color,label=pair)
   ax.axhline(0,color='gray');ax.set(title=('split'if op==2 else'join')+f' · N={n}',xticks=range(6),xticklabels=run.LENGTHS,xlabel='Payload bytes per call',ylabel='Paired full-transaction difference (ms)');ax.legend();ax.grid(axis='y',alpha=.2)
  fig.suptitle(title+'paired difference',fontproperties=font,fontsize=15)
  fig.supxlabel('Point: Estimated difference value; Line segment: 95% confidence interval of the paired block bootstrap, not the maximum and minimum value range. A positive value indicates that C is slower.',fontproperties=font,fontsize=10)
  for ext in ('png','svg','pdf'):fig.savefig(FIG/('payload-paired-'+metric+'.'+ext),dpi=160)
  plt.close(fig)

def negative_oracle_audit():
 # Attack actual diagnostic evidence; checks must reject plausible wrong-route/length/content.
 dest=OUT/'payload-diagnostic';tested=0
 for route in 'BC':
  raw=api.read_json(dest/f'{route}-op2-n1-L1024.json')
  for mutation in ('packet_length','payload_content')if route=='C'else('packet_length',):
   wrong=copy.deepcopy(raw)
   for tx in wrong['transactions']:
    trace=tx['receipt']['trace'];i=next(i for i,t in enumerate(trace)if t.startswith('txplane-workload-observation-v1;'));o=json.loads(trace[i].split(';',1)[1])
    if route=='B':next(h for h in o['host_work']['hcall_handlers']if h['id']==0x85000001)['input_bytes']-=4
    else:
     c=o['function_invocations']['calls'][0];b=bytearray.fromhex(c['request_hex'])
     if mutation=='packet_length':b.pop()
     else:b[-1]^=1
     c['request_hex']=b.hex()
    trace[i]='txplane-workload-observation-v1;'+json.dumps(o)
   try:run.check_packet(wrong,route,1024)
   except AssertionError:tested+=1
   else:raise AssertionError('payload oracle accepted corrupted diagnostic evidence')
 assert tested==3
 negative_mutations=0
 dest=OUT/'payload-negative'
 for item in api.read_json(dest/'index.json'):
  raw=api.read_json(dest/item['raw'])
  for mutation in ('reason','rollback','ledger'):
   wrong=copy.deepcopy(raw);tx=wrong['transactions'][0]
   if mutation=='reason':tx['receipt']['failure']['error_code']^=1
   elif mutation=='rollback':tx['rollback_equal']=False
   else:
    b=bytearray.fromhex(tx['after'][0]['data_hex']);b[-1]^=1;tx['after'][0]['data_hex']=b.hex()
   try:run.verify_negative(wrong,item['operation'],item['count'])
   except AssertionError:negative_mutations+=1
   else:raise AssertionError('negative oracle accepted a wrong cause or failed rollback')
 assert negative_mutations==396
 return dict(status='PASS',corrupted_payload_evidence_rejected=tested,corrupted_negative_evidence_rejected=negative_mutations)

def main():
 assert not(OUT/'checksums.json').exists(),'already sealed; do not overwrite'
 __import__('module_symbols').ensure()
 # Refine the initial mixed memory/object bucket using the SAME recorded PCs.
 # Preserve the first classification; no VM or timing sample is rerun here.
 profile_summary=OUT/'profile/summary.json'
 if 'kernel_object_grant_memory' in profile_summary.read_text()or'C_module_unclassified' in profile_summary.read_text():
  shutil=__import__('shutil');shutil.copy2(profile_summary,OUT/'profile/summary-initial-mixed.json')
  import importlib.util
  spec=importlib.util.spec_from_file_location('payload_diagnostic_refinement',Path(__file__).with_name('profile.py') if Path(__file__).with_name('profile.py').exists()else Path(__file__).with_name('diagnose.py'))
  diagnostic=importlib.util.module_from_spec(spec);spec.loader.exec_module(diagnostic);diagnostic.analyze()
  api.write(OUT/'profile/classification-refinement.json',dict(status='PASS',same_recorded_PCs=True,initial_sha256=api.sha(OUT/'profile/summary-initial-mixed.json'),refined_sha256=api.sha(profile_summary),reason='Separate gkostd memory checking/copy from object/Grant functions; preserve inline mixed regions.'))
 seals=immutable();records,verification=fresh_verify();table,pairs,growth=stats(records);api.write(OUT/'statistics-verification.json',verify_statistics(records));plots(table,pairs)
 api.write(OUT/'oracle-negative-verification.json',negative_oracle_audit())
 api.write(OUT/'analysis-verification.json',dict(status='PASS',**seals,**verification,statistics_rebuilt_from_receipts=True,all_formal_steady_samples=72000,bootstrap_samples=10000,seed=0))
 print('ANALYSIS PASS',flush=True)
if __name__=='__main__':main()
