"""Full independent Coin+payload regression and predeclared paired campaign."""
import os,sys,json,time,subprocess,copy,struct,contextlib,statistics
from pathlib import Path
ROOT=Path.cwd();OUT=Path(__file__).resolve().parents[1];WORK=ROOT/'target/e07-g4'/OUT.name;BUILD=OUT/'build'
sys.path.insert(0,str(ROOT/'experiments/support/runner'))
import e07_coin as api,e07_coin_reuse as reuse,e07_admission_report as guards
from e07_coin_traps import probe_sites,verify_traps
from performance_host import exclusive,snapshot,topology
from e07_coin_payload import route_order,verify_route_orders
os.environ['TXPLANE_PERF_CPU']='3'
LENGTHS=[0,256,512,1024,1536,1640]
CELLS=[(op,n,L) for op in (2,3) for n in (1,8) for L in LENGTHS]
ENV={k:v for k,v in os.environ.items() if k!='TXPLANE_PERF_CPU'};ENV['TXPLANE_MEMORY_BACKEND']='software-mmu'
BASE_REQUEST=api.request

def binding(raw,req,route,driver):
 guards.verify_artifacts(raw,req,BUILD,route,driver)
 assert raw['payload_bytes']==req.get('payload_bytes')
 assert raw['payload_fault']==req.get('payload_fault',0)

def observation(tx):
 o=[json.loads(t.split(';',1)[1]) for t in tx['receipt']['trace'] if t.startswith('txplane-workload-observation-v1;')];assert len(o)==1
 assert o[0]['host_work']['error'] is None
 return o[0]

def execute(dest,name,route,op,n,L=None,diagnostic=False,steady=1,warm=0,fault=0,driver=None,profile=None):
 req=BASE_REQUEST(BUILD,route,op,n,diagnostic=diagnostic,quick=True)
 req.update(measured_transactions=steady,warmup_transactions=warm)
 if L is not None:req['payload_bytes']=L
 if fault:req['payload_fault']=fault
 p=dest/(name+'.request.json');rawpath=dest/(name+'.json');assert not rawpath.exists()
 api.write(p,req);driver=driver or BUILD/('driver-diagnostic' if diagnostic else 'driver-off')
 env=dict(ENV)
 if profile:env['E07_BC_PROFILE']=profile
 before=snapshot(3)
 api.run(['taskset','-c','3',driver,'--coin-sequence',p,rawpath],dest/(name+'.log'),env)
 raw=api.read_json(rawpath);binding(raw,req,route,driver)
 return raw,dict(name=name,route=route,operation=op,count=n,payload_bytes=L,diagnostic=diagnostic,raw=name+'.json',sha256=api.sha(rawpath),host_before=before,host_after=snapshot(3))

def check_packet(raw,route,L):
 # G4 raw operation has only split or join, with no Bind calls to blur byte totals.
 op,n=raw['operation'],raw['count']
 for tx in raw['transactions']:
  o=observation(tx);native=[h for h in o['host_work']['hcall_handlers'] if h['id']==0x85000001]
  expected_body=(40 if op==2 else 64)+8+L
  if route=='B':
   assert sum(h['calls'] for h in native)==n
   assert sum(h['input_bytes'] for h in native)==n*((296 if op==2 else 408)+L)
  else:assert not native
  calls=o['function_invocations']['calls']
  assert len(calls)==(n if route=='C' else 0)
  for c in calls:
   b=bytes.fromhex(c['request_hex']);assert len(b)==expected_body
   base=40 if op==2 else 64;ext=b[base:]
   assert int.from_bytes(ext[:4],'little')==L
   expected=bytes((i*17+tx['batch']+3)%256 for i in range(L));assert ext[8:]==expected
   assert int.from_bytes(ext[4:8],'little')==sum(expected)%2**32

def payload_campaign(quick):
 dest=OUT/('payload-quick' if quick else 'payload-formal');dest.mkdir(exist_ok=False)
 index=[];effects={}
 api.write(dest/'sampling.json',dict(blocks=1 if quick else 10,steady=1 if quick else 100,warmup=0 if quick else 2,cold=1,cpu=3,topology=topology(3),cells=CELLS,bootstrap_samples=10000,bootstrap_seed=0,all_tails_retained=True,campaign_script_sha256=api.sha(__file__),order_helper_sha256=api.sha(ROOT/'experiments/support/runner/e07_coin_payload.py'),route_order_rule='permutation[(block + stable_cell_index) % 6]; independent traversal rotation',runtime_manifest_sha256=api.sha(BUILD/'manifest.json')))
 with exclusive():
  for block in range(1 if quick else 10):
   cells=CELLS[block%len(CELLS):]+CELLS[:block%len(CELLS)]
   for cellno,(op,n,L) in enumerate(cells):
    order=route_order(block,op,n,L)
    for route in order:
     name=f'b{block:02d}-{route}-op{op}-n{n}-L{L}'
     raw,item=execute(dest,name,route,op,n,L,steady=1 if quick else 100,warm=0 if quick else 2)
     rows=api.verify(raw);assert len(rows)==(2 if quick else 103) and all(r['status']=='Committed' for r in rows)
     key=block,op,n,L
     if key in effects:assert effects[key]==rows
     else:effects[key]=rows
     item['block']=block;index.append(item);api.write(dest/'index.json',index)
    print('PAYLOAD',block,op,n,L,flush=True)
 verify_route_orders(index,1 if quick else 10)
 api.write(dest/'verification.json',dict(status='PASS',sequences=len(index),transactions=sum(2 if quick else 103 for _ in index),steady_transactions=len(index)*(1 if quick else 100),cross_route_equal=True))

def payload_diagnostic():
 dest=OUT/'payload-diagnostic';dest.mkdir(exist_ok=False);index=[]
 with exclusive():
  for op,n,L in CELLS:
   for route in 'ABC':
    name=f'{route}-op{op}-n{n}-L{L}'
    raw,item=execute(dest,name,route,op,n,L,True)
    rows=api.verify(raw);check_packet(raw,route,L)
    off=api.read_json(OUT/'payload-quick'/f'b00-{route}-op{op}-n{n}-L{L}.json')
    assert rows==api.verify(off)
    for a,b in zip(raw['transactions'],off['transactions']):
     for field in ('native_instructions','gas_consumed','kcalls'):assert a['receipt'][field]==b['receipt'][field],field
    index.append(item)
 api.write(dest/'index.json',index);api.write(dest/'verification.json',dict(status='PASS',sequences=len(index),packet_lengths_and_C_payloads_verified=True,probe_equivalence=True))

def composition():
 for L in (0,1024,1640):
  root=OUT/f'semantic-L{L}';root.mkdir(exist_ok=False)
  def req(*args,**kwargs):return dict(BASE_REQUEST(*args,**kwargs),payload_bytes=L)
  api.request=req
  try:reuse.campaign(api,BUILD,root/'reuse-complete')
  finally:api.request=BASE_REQUEST
  api.write(root/'offline-verification.json',reuse.verify_saved(api,root/'reuse-complete'))
  guards.negative_traps(root)

def verify_negative(raw,op,n):
 assert len(raw['transactions'])==1
 tx=raw['transactions'][0];rec=tx['receipt']
 assert rec['status']=='Rejected' and tx['rollback_equal'] is True
 assert not any(rec[k] for k in ('created_objects','deleted_objects','changed_objects','events'))
 assert rec['failure']['kind']=='SemanticError' and rec['failure']['error_code']==0x434f1001,rec['failure']
 # Exact pre-transaction state survives even after n-1 successful mutations.
 assert len(tx['after'])==(1 if op==2 else n+1)
 for i,obj in enumerate(tx['after']):
  assert obj['version']==0 and obj['owner']=='account:42'
  assert obj['data_hex']==(b'E7G4'+bytes(4)+i.to_bytes(4,'little')+bytes(20)+(1000 if op==2 or i==0 else 1).to_bytes(8,'little')).hex()
 o=observation(tx);assert o['host_work']['coin_kcall_incomplete']
 calls={x['id']:x['returned_calls'] for x in o['host_work']['coin_kcalls']}
 assert calls.get(0x434f0104 if op==2 else 0x434f0105,0)==n-1


def negative():
 dest=OUT/'payload-negative';dest.mkdir(exist_ok=False);index=[]
 with exclusive():
  for L in (0,1024,1640):
   for op in (2,3):
    for n in (1,8):
     for fault in (1,2,3,4):
      if L==0 and fault==3:continue
      for route in 'ABC':
       name=f'{route}-op{op}-n{n}-L{L}-f{fault}'
       raw,item=execute(dest,name,route,op,n,L,True,fault=fault)
       verify_negative(raw,op,n)
       item['fault']=fault;index.append(item)
 api.write(dest/'index.json',index);api.write(dest/'verification.json',dict(status='PASS',sequences=len(index),bad_inputs_rejected=True,prior_successes_rolled_back=True))

def phase(name,fn):
 statepath=OUT/'progress.json';state=api.read_json(statepath) if statepath.exists() else dict(completed=[],started_unix_ns=time.time_ns())
 if name in state['completed']:print('ALREADY PASS',name,flush=True);return
 state.update(status='running',phase=name);api.write(statepath,state);print('START',name,flush=True)
 try:
  with (OUT/(name+'.log')).open('w') as log,contextlib.redirect_stdout(log):fn()
 except BaseException as e:
  state.update(status='failed',error=repr(e));api.write(statepath,state);raise
 state['completed'].append(name);state.update(status='running');api.write(statepath,state);print('PASS',name,flush=True)

def units():
 api.run([sys.executable,'-m','unittest','discover','-s','experiments/support/runner/tests','-p','test_e07*.py'],OUT/'python-unit.log')

def main():
 phase('python-unit',units)
 phase('original-quick',lambda:api.campaign(BUILD,OUT/'original-quick',True))
 phase('original-diagnostic',lambda:api.diagnostic(BUILD,OUT/'original-diagnostic'))
 phase('original-probe-equivalence',lambda:api.diagnostics_report(OUT/'original-diagnostic',OUT/'original-quick'))
 phase('original-functional',lambda:api.functional(BUILD,OUT/'original-functional'))
 phase('payload-quick',lambda:payload_campaign(True))
 phase('payload-diagnostic',payload_diagnostic)
 phase('payload-composition',composition)
 phase('payload-negative',negative)
 phase('original-formal',lambda:api.campaign(BUILD,OUT/'original-formal',False))
 phase('original-offline-verify',lambda:api.verify_saved(OUT/'original-formal'))
 phase('payload-formal',lambda:payload_campaign(False))
 state=api.read_json(OUT/'progress.json');state.update(status='campaign-complete',completed_unix_ns=time.time_ns());api.write(OUT/'progress.json',state)
if __name__=='__main__':main()
