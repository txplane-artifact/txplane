"""Independent PC diagnostics. Formal timing artifacts are never rebuilt or replaced."""
import os,sys,json,shutil,subprocess,statistics,collections,bisect,struct
from pathlib import Path
import campaign as run
api=run.api;ROOT=run.ROOT;OUT=run.OUT;WORK=run.WORK;SRC=WORK/'source';BUILD=run.BUILD
import e07_bc_breakdown as bc
from performance_host import exclusive
HERE=Path(__file__).resolve().parent

def build():
 # The ordinary archive recipe adds source tar/patch after the runtime manifest too.
 # These metadata copies do not change any sampled runtime artifact or manifest.
 for source,target in [(WORK/'source-after.tar.gz',BUILD/'source.tar.gz'),(OUT/'experiment.patch',BUILD/'source.patch')]:
  assert not target.exists();shutil.copy2(source,target)
 def footprint(b):
  off=struct.unpack_from('<I',b,28)[0];sz,num=struct.unpack_from('<HH',b,42);loads=[struct.unpack_from('<8I',b,off+i*sz)for i in range(num)];loads=[r for r in loads if r[0]==1];pages=set()
  for _,o,v,p,f,m,flags,a in loads:pages.update(range(v//4096,(v+m+4095)//4096))
  return dict(pt_load_file_bytes=sum(r[4]for r in loads),pt_load_memory_bytes=sum(r[5]for r in loads),pt_load_virtual_pages=len(pages))
 rows=[];txar=(BUILD/'coin-function.txar').read_bytes();prefix=txar.index(b'\x7fELF')
 for route in 'ABC':
  elf=(BUILD/route/'kernel.elf').read_bytes();extra=len(txar)if route=='C'else 0
  rows.append(dict(route=route,kernel_elf_bytes=len(elf),coin_txar_bytes=extra,packaged_guest_artifacts_bytes=len(elf)+extra,**footprint(elf)))
 api.write(BUILD/'footprint.json',dict(rows=rows,module_elf_bytes=len(txar)-prefix,txar_prefix_bytes=prefix,module_pt_load=footprint(txar[prefix:]),common_user_bpa_bytes=(BUILD/'user.bpa').stat().st_size,common_probe_off_host_driver_bytes=(BUILD/'driver-off').stat().st_size,unavailable=['physical resident pages','Host RSS','derived Profile size']))
 api.archive(OUT/'original-formal',OUT/'original-archive',BUILD,OUT.parents[1]/'figures'/(OUT.name+'-original-control'),OUT/'original-quick',OUT/'original-diagnostic',OUT/'original-functional')
 legacy=OUT/'original-reuse';legacy.mkdir(exist_ok=False)
 run.reuse.campaign(api,BUILD,legacy/'reuse-complete');run.reuse.verify_saved(api,legacy/'reuse-complete');run.guards.negative_traps(legacy)
 with exclusive():
  for name in ('vm/riscv32_vm/src/core/mod.rs','vm/riscv32_vm/src/core/workload_observation.rs'):
   p=SRC/name;s=p.read_text()
   if name.endswith('mod.rs'):
    anchor='#[cfg(feature = "workload-measurement")]\npub mod workload_stage;'
    assert anchor in s;s=s.replace(anchor,'#[cfg(feature = "workload-measurement")]\npub mod bc_profile;\n'+anchor)
   else:
    anchor='        let o = self.workload_observation.as_mut().unwrap();\n        if user_view.is_none() {'
    assert anchor in s;s=s.replace(anchor,'        let active = user_view.is_none() && self.workload_observation.as_ref().unwrap().coin_pending.is_some();\n        super::bc_profile::step(self.pc, active);\n'+anchor,1)
   p.write_text(s)
  shutil.copy2(HERE/'bc_profile.rs',SRC/'vm/riscv32_vm/src/core/bc_profile.rs')
  env={**os.environ,'CARGO_NET_OFFLINE':'true','CARGO_PROFILE_RELEASE_LTO':'true','CARGO_PROFILE_RELEASE_CODEGEN_UNITS':'1','CARGO_PROFILE_RELEASE_OPT_LEVEL':'3','CARGO_TARGET_DIR':str(WORK/'host-target')}
  log=WORK/'profile-build.log'
  with log.open('w') as stream:subprocess.run(['cargo','build','--offline','--locked','--release','-p','txplane-chain','--features','software-mmu-only,workload-measurement','--bin','txplane-contract-runner'],cwd=SRC,env=env,stdout=stream,stderr=subprocess.STDOUT,check=True)
  shutil.copy2(WORK/'host-target/release/txplane-contract-runner',OUT/'driver-profile')
 api.write(OUT/'profile-build.json',dict(driver_sha256=api.sha(OUT/'driver-profile'),measurement_only=True,guest_artifacts_reused=True,formal_build_manifest_sha256=api.sha(BUILD/'manifest.json')))

def profiles(path):return [json.loads(s[len('BC_PROFILE '):]) for s in path.read_text().splitlines() if s.startswith('BC_PROFILE ')]

def collect():
 dest=OUT/'profile';dest.mkdir(exist_ok=False);index=[]
 with exclusive():
  for block in range(3):
   for op in (2,3):
    for n in (1,8):
     for L in (0,1024,1640):
      modes=['control','count','timed'];modes=modes[block:]+modes[:block]
      for mode in modes:
       for route in ('BC' if block%2==0 else 'CB'):
        name=f'b{block}-{route}-op{op}-n{n}-L{L}-{mode}'
        driver=BUILD/'driver-diagnostic' if mode=='control' else OUT/'driver-profile'
        raw,item=run.execute(dest,name,route,op,n,L,True,steady=5,warm=2,driver=driver,profile=None if mode=='control' else mode)
        api.verify(raw);run.check_packet(raw,route,L)
        pcs=profiles(dest/(name+'.log'));assert len(pcs)==(0 if mode=='control' else 8*n)
        item.update(mode=mode,block=block,driver_sha256=api.sha(driver));index.append(item);api.write(dest/'index.json',index)
      print('PROFILE',block,op,n,L,flush=True)
 api.write(dest/'sampling.json',dict(blocks=3,steady=5,warmup=2,cold=1,cpu=3,modes=['control','count','timed'],lengths=[0,1024,1640],not_formal_timing=True))

def category(name,module):
 if 'validate_payload' in name:return 'payload_checksum'
 if module:
  if 'objects::' in name or 'CoreObjects' in name:return 'C_object_service_client'
  if 'txplane_coin::' in name:return 'C_coin_business'
  return 'C_module_adapter_and_helpers'
 if 'coin::host::' in name:return 'B_snapshot_plan_bridge'
 if 'coin::dispatch' in name:return 'A_B_dispatch_mixed'
 if 'gkostd::mm::' in name:return 'guest_memory_check_and_copy'
 if any(s in name for s in ('object_table::','grant::','write_epoch::','coin::resolve','coin::establish','coin::KernelObjects')):return 'kernel_object_grant_checks'
 if any(s in name for s in ('function_service','coin::services::','gkostd::module::')):return 'C_module_gate_and_service_dispatch'
 if name in ('memcpy','memmove','memset','memcmp','bcmp') or any(s in name for s in ('slice::fill','ptr::copy','write_bytes')):return 'copy_fill_helpers'
 return 'other_kernel'

def analyze():
 dest=OUT/'profile';maps={}
 for route in 'BC':
  path=BUILD/(route+'-symbols.elf');assert bc.loads(path)==bc.loads(BUILD/route/'kernel.elf'),'symbols do not match image'
  maps[route]=bc.symbols(path)
  assert all(a[1]<=b[0] for a,b in zip(maps[route],maps[route][1:]))
 b=(BUILD/'coin-function.txar').read_bytes();p=OUT/'module-symbols.elf';p.write_bytes(b[b.index(b'\x7fELF'):]);full=OUT/'module-symbols-full.elf'
 if full.exists():assert bc.loads(full)==bc.loads(p)
 module=bc.symbols(full if full.exists()else p)
 module_rx=[(v,v+len(data)//2) for v,m,f,data in bc.loads(p) if f&1]
 exports={s:a for a,z,s in module}
 api.write(dest/'symbols.json',dict(kernel=maps,module=module))
 canonical={};pc_signatures={};cross={};rows=[]
 for item in api.read_json(dest/'index.json'):
  rawpath=dest/item['raw'];assert api.sha(rawpath)==item['sha256'];raw=api.read_json(rawpath)
  req=api.read_json(dest/(item['name']+'.request.json'));driver=BUILD/'driver-diagnostic' if item['mode']=='control' else OUT/'driver-profile';run.binding(raw,req,item['route'],driver)
  business=api.verify(raw);key=(item['block'],item['route'],item['operation'],item['count'],item['payload_bytes'])
  ck=(item['block'],item['operation'],item['count'],item['payload_bytes'])
  if ck in cross:assert cross[ck]==business
  else:cross[ck]=business
  pcs=profiles(dest/(item['name']+'.log'));n=item['count']
  for i,tx in enumerate(raw['transactions']):
   invariant=bc.receipt_signature(tx);tk=key+(tx['batch'],)
   if tk in canonical:assert canonical[tk]==invariant,'observer changed receipt, instructions or memory effects'
   else:canonical[tk]=invariant
   o=run.observation(tx);ranges=list(maps[item['route']]);base=None
   if item['route']=='C':
    entries=o['function_invocations']['calls'];export='tx_coin_split' if item['operation']==2 else 'tx_coin_join'
    bases={c['entry_pc']-exports[export] for c in entries};assert len(bases)==1;base=bases.pop();ranges.extend((a+base,z+base,s)for a,z,s in module)
   ranges.sort();starts=[a for a,z,s in ranges];buckets=collections.defaultdict(lambda:[0,0]);functions=collections.defaultdict(lambda:[0,0])
   transaction_profiles=pcs[i*n:(i+1)*n]
   if item['mode']!='control':
    signature=bc.pc_signature(transaction_profiles)
    if tk in pc_signatures:assert pc_signatures[tk]==signature,'count and timed differ'
    else:pc_signatures[tk]=signature
    for profile in transaction_profiles:
     for pc,steps,ns in profile['pcs']:
      j=bisect.bisect_right(starts,pc)-1;name=ranges[j][2] if j>=0 and pc<ranges[j][1] else '<unclassified>'
      mod=base is not None and any(base+a<=pc<base+z for a,z in module_rx)
      cat=category(name,mod) if name!='<unclassified>' else ('C_module_unclassified' if mod else 'unclassified')
      buckets[cat][0]+=steps;buckets[cat][1]+=ns;functions[name][0]+=steps;functions[name][1]+=ns
   rows.append(dict(**{k:item[k] for k in ('route','operation','count','payload_bytes','mode','block')},batch=tx['batch'],role=tx['role'],instructions=tx['receipt']['native_instructions'],service_ns=tx['service_end_ns']-tx['service_start_ns'],coin_kcall_ns=sum(c['inclusive_ns'] for c in o['host_work']['coin_kcalls']),native_body_ns=o['host_work']['coin_native_body_ns'],native_handler_ns=sum(c['handler_ns'] for c in o['host_work']['hcall_handlers'] if c['id']==0x85000001),buckets=dict(buckets),functions=dict(functions)))
 summary=[]
 for route in 'BC':
  for op in (2,3):
   for n in (1,8):
    for L in (0,1024,1640):
     for mode in ('control','count','timed'):
      rs=[r for r in rows if (r['route'],r['operation'],r['count'],r['payload_bytes'],r['mode'],r['role'])==(route,op,n,L,mode,'measure')];assert len(rs)==15
      cats={c for r in rs for c in r['buckets']}
      summary.append(dict(route=route,operation=op,count=n,payload_bytes=L,mode=mode,samples=len(rs),mean_instructions=statistics.fmean(r['instructions'] for r in rs),mean_service_ns=statistics.fmean(r['service_ns'] for r in rs),mean_kcall_ns=statistics.fmean(r['coin_kcall_ns'] for r in rs),mean_native_body_ns=statistics.fmean(r['native_body_ns'] for r in rs),mean_native_handler_ns=statistics.fmean(r['native_handler_ns'] for r in rs),buckets={c:dict(mean_steps=statistics.fmean(r['buckets'].get(c,[0,0])[0] for r in rs),mean_residence_ns=statistics.fmean(r['buckets'].get(c,[0,0])[1] for r in rs))for c in sorted(cats)}))
 for entry in summary:
  rs=[r for r in rows if all(r[k]==entry[k]for k in('route','operation','count','payload_bytes','mode'))and r['role']=='measure']
  names={name for r in rs for name in r['functions']}
  entry['functions']={name:dict(mean_steps=statistics.fmean(r['functions'].get(name,[0,0])[0]for r in rs),mean_residence_ns=statistics.fmean(r['functions'].get(name,[0,0])[1]for r in rs))for name in sorted(names)}
 api.write(dest/'transactions.json',rows);api.write(dest/'summary.json',summary);api.write(dest/'verification.json',dict(status='PASS',sequences=len(api.read_json(dest/'index.json')),transactions=len(rows),identical_business_gas_instructions_memory=True,identical_count_timed_pc_histograms=True,exact_symbols=True,scope='KCALL-only PC residence; observer-perturbed; native body nested in handler; not additive to formal wall time'))
if __name__=='__main__':
 run.phase('profile-build',build);run.phase('profile-collect',collect);run.phase('profile-analysis',analyze)
