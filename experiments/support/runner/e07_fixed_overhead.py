#!/usr/bin/env python3
"""Counts-only attribution of the fixed B/C difference; sealed guests only."""
import argparse, array, bisect, collections, gzip, hashlib, json, os, re, shutil, struct, subprocess
from pathlib import Path
import e07_coin as api
import e07_bc_breakdown as previous
from performance_host import exclusive, snapshot

ROOT=api.ROOT
SOURCE=previous.SOURCE
OUT=previous.CASE/'evidence/g4-20261021-bc-fixed-overhead'
CELLS=[(0,1)]+previous.CELLS


def read(path):
    return json.loads(gzip.decompress(path.read_bytes()) if path.suffix=='.gz' else path.read_bytes())


def profile_rows(path):
    text=gzip.decompress(path.read_bytes()).decode() if path.suffix=='.gz' else path.read_text()
    return [json.loads(line[14:]) for line in text.splitlines() if line.startswith('FIXED_PROFILE ')]


def validate(raw,profiles):
    api.verify(raw)
    assert len(profiles)==len(raw['transactions']), ('VM/profile count',len(profiles),len(raw['transactions']))
    for tx,p in zip(raw['transactions'],profiles):
        o=previous.observation(tx)
        kernel=sum(pc!=0 for pc in p['pre'])+sum(pc!=0 for pc in p['post'])+sum(n for pc,n in p['coin'])
        assert kernel==o['instruction_mix']['kernel_steps'],('kernel step conservation',kernel,o['instruction_mix']['kernel_steps'])
        assert p['user_steps']==sum(o['instruction_mix']['user_steps_by_view'].values())
        assert kernel+p['user_steps']==tx['receipt']['native_instructions']
        assert bool(p['coin'])==(raw['operation']!=0)


def run_one(name,route,op,n,driver,enabled):
    assert not any((OUT/(name+suffix)).exists() for suffix in ('.json','.json.gz','.log','.log.gz')), 'preserve existing run; choose a new output directory'
    req=api.request(SOURCE/'build',route,op,n,diagnostic=True)
    req.update(measured_transactions=2,warmup_transactions=2)
    rp=OUT/(name+'.request.json');api.write(rp,req)
    result=OUT/(name+'.json');log=OUT/(name+'.log')
    env={k:v for k,v in os.environ.items() if k!='TXPLANE_PERF_CPU'}
    env.update(TXPLANE_MEMORY_BACKEND='software-mmu',E07_FIXED_COUNTS='1' if enabled else '0')
    before=snapshot(3)
    api.run(['taskset','-c','3',driver,'--coin-sequence',rp,result],log,env)
    raw=read(result);api.verify(raw)
    assert raw['driver_sha256']==api.sha(driver)
    if enabled:validate(raw,profile_rows(log))
    entry=dict(name=name,route=route,operation=op,count=n,mode='count' if enabled else 'control',
        driver_sha256=api.sha(driver),raw_sha256=api.sha(result),log_sha256=api.sha(log),host_before=before,host_after=snapshot(3))
    for path in (result,log,rp):
        data=path.read_bytes();compressed=path.with_suffix(path.suffix+'.gz')
        compressed.write_bytes(gzip.compress(data,mtime=0));assert gzip.decompress(compressed.read_bytes())==data;path.unlink()
    return entry


def collect(smoke=False):
    assert 3 in os.sched_getaffinity(0)
    assert not (OUT/'publication.json').exists(), 'published evidence is immutable; choose a new directory'
    if smoke:
        with exclusive():
            r=run_one('smoke-B-fib','B',0,1,OUT/'driver-count',True)
        api.write(OUT/'smoke.json',r);return
    assert not (OUT/'index.json').exists(), 'preserve existing campaign; choose a new directory'
    index=[];business={};signatures={}
    with exclusive():
        for block in range(3):
            for op,n in CELLS:
                for mode in (['control','count'] if block%2==0 else ['count','control']):
                    for route in ('BC' if block%2==0 else 'CB'):
                        name=f'b{block:02d}-{route}-op{op}-n{n}-{mode}'
                        driver=SOURCE/'build/driver-diagnostic' if mode=='control' else OUT/'driver-count'
                        r=run_one(name,route,op,n,driver,mode=='count');r['block']=block;index.append(r)
                        raw=read(OUT/(name+'.json.gz'));key=(block,op,n)
                        effects=api.verify(raw)
                        if key in business:assert business[key]==effects,'cross-route/mode effect mismatch'
                        else:business[key]=effects
                        sig=[previous.receipt_signature(tx) for tx in raw['transactions']];key+=(route,)
                        if key in signatures:assert signatures[key]==sig,'observer changed receipt or steps'
                        else:signatures[key]=sig
                print('complete',block,op,n,flush=True)
                api.write(OUT/'index.json',index)
    api.write(OUT/'collection-verification.json',dict(status='PASS',sequences=len(index),transactions=len(index)*5,
        cross_route_effects=True,control_count_receipts_gas_instruction_mix_memory_ops_equal=True,
        all_profiles_conserve_kernel_and_user_steps=True))


def symbolize(route,pcs):
    elf=OUT/(route+'-limited-symbols.elf')
    assert previous.loads(elf)==previous.loads(SOURCE/'build'/route/'kernel.elf'),'debug PT_LOAD mismatch'
    text=subprocess.check_output(['riscv64-unknown-elf-addr2line','-a','-f','-i','-e',str(elf)],
        input=''.join(hex(p)+'\n' for p in sorted(pcs)),text=True)
    text=subprocess.check_output(['llvm-cxxfilt-14'],input=text,text=True)
    result={};pc=None;buffer=[]
    def finish():
        assert len(buffer)%2==0
        result[pc]=[dict(function=buffer[i],location=buffer[i+1]) for i in range(0,len(buffer),2)]
    for line in text.splitlines():
        if re.fullmatch(r'0x[0-9a-f]+',line):
            if pc is not None:finish()
            pc=int(line,16);buffer=[]
        else:buffer.append(line)
    if pc is not None:finish()
    assert set(result)==pcs
    (OUT/(route+'-source-map.json.gz')).write_bytes(gzip.compress(json.dumps(result,ensure_ascii=False).encode(),mtime=0))
    return result


def source_tag(frames,physical):
    names=[f['function'] for f in frames]
    if any('bound_function_services::begin' in n for n in names):return 'service_binding_epoch'
    if any('bound_function_services' in n or 'service_bindings::' in n for n in names):return 'service_binding_admission'
    if any('loaded_row_metadata_matches_profile' in n for n in names) or 'loaded_row_metadata_matches_profile' in physical:return 'module_descriptor_metadata'
    if any('profile_matches_loaded_modules' in n for n in names) or 'profile_matches_loaded_modules' in physical:return 'module_profile_consistency'
    if any('loaded_module_table_canonical' in n or 'loaded_module_row' in n for n in names):return 'module_directory_validation'
    if any('profile_fits_kernel' in n or 'validate_kernel_module_descriptor' in n for n in names):return 'module_descriptor_admission'
    if any('admitted_kcall_for_dispatch' in n for n in names) or 'admitted_kcall_for_dispatch' in physical:return 'kcall_record_admission'
    if any('bind_for_transaction' in n for n in names) or 'bind_for_transaction' in physical:return 'profile_initialization_and_boundaries'
    return None


def trace_hash(trace):
    a=array.array('I',trace);assert a.itemsize==4
    if __import__('sys').byteorder!='little':a.byteswap()
    return hashlib.sha256(a.tobytes()).hexdigest()


def classify_trace(trace,tags,instructions):
    """Exclusive machine steps; callees inherit their actual call-site phase."""
    stack=[];result=collections.Counter();witness=collections.Counter();calls=collections.Counter()
    for i,pc in enumerate(trace):
        if not pc:stack.clear();continue
        if stack and pc==stack[-1][0]:stack.pop()
        elif stack:
            # Tail calls / assembly can return past intermediate saved frames.
            for j in range(len(stack)-1,-1,-1):
                if stack[j][0]==pc:
                    del stack[j:];break
        direct=tags[pc]
        phase=direct or (stack[-1][1] if stack else 'other_kernel_initialization_and_execution')
        result[phase]+=1;witness[(phase,pc)]+=1
        instruction=instructions[pc];opcode=instruction&127;rd=(instruction>>7)&31
        if opcode in (0x6f,0x67) and rd in (1,5) and i+1<len(trace) and trace[i+1] not in (0,pc+4):
            stack.append((pc+4,phase));calls[(phase,pc)]+=1
    assert sum(result.values())==sum(pc!=0 for pc in trace)
    return dict(result),witness,calls


def analyze():
    index=read(OUT/'index.json');assert len(index)==84
    pcs={r:set() for r in 'BC'}
    for item in index:
        if item['mode']!='count':continue
        for p in profile_rows(OUT/(item['name']+'.log.gz')):
            pcs[item['route']].update(p['pre']);pcs[item['route']].update(p['post'])
    maps={};tags={};instructions={};functions={}
    for route in 'BC':
        pcs[route].discard(0);maps[route]=symbolize(route,pcs[route])
        sym=previous.symbols(OUT/(route+'-limited-symbols.elf'));starts=[s[0] for s in sym]
        tags[route]={};functions[route]={}
        for pc in pcs[route]:
            j=bisect.bisect_right(starts,pc)-1
            name=sym[j][2] if j>=0 and pc<sym[j][1] else '<assembly>'
            functions[route][pc]=name;tags[route][pc]=source_tag(maps[route][pc],name)
        inst={}
        for v,mem,flags,hexdata in previous.loads(SOURCE/'build'/route/'kernel.elf'):
            if flags&1:
                data=bytes.fromhex(hexdata)
                for i in range(0,len(data)-3,4):inst[v+i]=struct.unpack_from('<I',data,i)[0]
        assert pcs[route]<=set(inst),'PC outside sealed executable bytes'
        instructions[route]=inst
    cache={};rows=[];scope_deltas={};effects={};signatures={};proof=[]
    for item in index:
        rawpath=OUT/(item['name']+'.json.gz');payload=gzip.decompress(rawpath.read_bytes())
        assert hashlib.sha256(payload).hexdigest()==item['raw_sha256']
        raw=json.loads(payload);route=item['route'];op=item['operation'];n=item['count'];mode=item['mode']
        assert raw['driver_sha256']==item['driver_sha256']
        assert raw['kernel_sha256']==api.sha(SOURCE/'build'/route/'kernel.elf') and raw['bpa_sha256']==api.sha(SOURCE/'build/user.bpa')
        key=(item['block'],op,n)
        business=api.verify(raw)
        if key in effects:assert effects[key]==business
        else:effects[key]=business
        for tx in raw['transactions']:
            k=key+(route,tx['batch']);sig=previous.receipt_signature(tx)
            if k in signatures:assert signatures[k]==sig
            else:signatures[k]=sig
        if mode=='control':continue
        logpath=OUT/(item['name']+'.log.gz');log=gzip.decompress(logpath.read_bytes())
        assert hashlib.sha256(log).hexdigest()==item['log_sha256']
        profiles=profile_rows(logpath);validate(raw,profiles)
        for tx,p in zip(raw['transactions'],profiles):
            rec=dict(block=item['block'],route=route,operation=op,count=n,batch=tx['batch'],role=tx['role'],
                kernel_steps=previous.observation(tx)['instruction_mix']['kernel_steps'],user_steps=p['user_steps'],
                coin_steps=sum(v for pc,v in p['coin']))
            for scope in ('pre','post'):
                h=trace_hash(p[scope]);k=(route,scope,h)
                if k not in cache:
                    categories,witness,calls=classify_trace(p[scope],tags[route],instructions[route]);cache[k]=categories
                    # Every unique exact trace has a retained PC/source witness.
                    proof.append(dict(route=route,scope=scope,trace_sha256=h,steps=sum(categories.values()),categories=categories,
                        pcs=[dict(category=c,pc=pc,steps=v,function=functions[route][pc]) for (c,pc),v in sorted(witness.items())],
                        calls=[dict(category=c,pc=pc,calls=v) for (c,pc),v in sorted(calls.items())]))
                rec[scope]=cache[k];rec[scope+'_trace_sha256']=h
            assert sum(rec['pre'].values())+sum(rec['post'].values())+rec['coin_steps']==rec['kernel_steps']
            rows.append(rec)
    # All cold, warmup and measured profiles must independently produce the same fixed difference.
    pairs=[];lookup={(r['block'],r['operation'],r['count'],r['batch'],r['route']):r for r in rows}
    for key,b in lookup.items():
        if key[-1]!='B':continue
        c=lookup[key[:-1]+('C',)];delta={}
        for scope in ('pre','post'):
            for cat in set(b[scope])|set(c[scope]):delta[cat]=delta.get(cat,0)+c[scope].get(cat,0)-b[scope].get(cat,0)
        assert sum(delta.values())==3752,('fixed difference',key,delta)
        assert b['user_steps']==c['user_steps']
        pairs.append(dict(block=key[0],operation=key[1],count=key[2],batch=key[3],role=b['role'],
            pre_delta=sum(c['pre'].values())-sum(b['pre'].values()),post_delta=sum(c['post'].values())-sum(b['post'].values()),categories=delta))
    api.write(OUT/'transactions.json',rows);api.write(OUT/'paired-differences.json',pairs)
    (OUT/'pc-witnesses.json.gz').write_bytes(gzip.compress(json.dumps(proof,ensure_ascii=False).encode(),mtime=0))
    api.write(OUT/'verification.json',dict(status='PASS',sequences=len(index),transactions=len(index)*5,count_profiles=len(rows),
        matched_BC_pairs=len(pairs),all_fixed_differences_equal_3752=True,source_debug_PT_LOAD_exact=True,
        exclusive_category_step_conservation=True,guest_receipts_gas_steps_memory_ops_equal=True,exact_unique_scope_traces=len(cache)))
    print('PASS',len(pairs),'B/C pairs;',len(cache),'unique exact scope traces')
    variants={json.dumps(p['categories'],sort_keys=True) for p in pairs}
    print('category variants',len(variants))
    for v in sorted(variants):print(v)


def details():
    rows=read(OUT/'transactions.json');proof=read(OUT/'pc-witnesses.json.gz');result={}
    for route in 'BC':
        row=next(r for r in rows if (r['route'],r['operation'],r['batch'],r['block'])==(route,0,3,0))
        mapping={int(k):v for k,v in read(OUT/(route+'-source-map.json.gz')).items()}
        sym=previous.symbols(OUT/(route+'-limited-symbols.elf'))
        targets={a:n for a,z,n in sym if any(t in n for t in ('bind_for_transaction','profile_matches_loaded_modules','admitted_kcall_for_dispatch'))}
        profile=profile_rows(OUT/f'b00-{route}-op0-n1-count.log.gz')[3]
        inst={}
        for v,mem,flags,h in previous.loads(SOURCE/'build'/route/'kernel.elf'):
            if flags&1:
                data=bytes.fromhex(h)
                for i in range(0,len(data)-3,4):inst[v+i]=struct.unpack_from('<I',data,i)[0]
        events=[];lines=collections.Counter();tail=0;boundary=collections.Counter();pcs=[]
        for scope in ('pre','post'):
            witness=next(p for p in proof if (p['route'],p['scope'],p['trace_sha256'])==(route,scope,row[scope+'_trace_sha256']))
            for p in witness['pcs']:
                frames=mapping[p['pc']]
                source=next((x for x in frames if x['location'].startswith('/txplane/') and 'gkostd::' not in x['function']),frames[-1])
                location=source['location'] if not source['location'].startswith('minikernel.') else '<no DWARF line>'
                lines[(p['category'],source['function'],location)]+=p['steps']
                if p['category']=='service_binding_admission':
                    if any('/l2/service_bindings.rs:' in x['location'] and re.search(r':(153|154|155|156|157|158)(?:\D|$)',x['location']) for x in frames):tail+=p['steps']
                if p['category']=='profile_initialization_and_boundaries' and any(x['location']=='/txplane/kernel/src/execution_profile_v4.rs:153' for x in frames):
                    code=inst[p['pc']];opcode=code&127;rs1=(code>>15)&31
                    kind={3:'load',35:'store',19:'immediate',51:'alu',111:'jal',103:'jalr',55:'lui',99:'branch'}.get(opcode,hex(opcode))
                    boundary[(kind,rs1 if opcode in (3,35) else -1)]+=p['steps'];pcs.append(dict(pc=p['pc'],instruction=code,steps=p['steps']))
            stack=[];trace=profile[scope]
            for i,pc in enumerate(trace):
                if not pc:stack=[];continue
                if stack and pc==stack[-1][0]:stack.pop()
                elif stack:
                    for j in range(len(stack)-1,-1,-1):
                        if stack[j][0]==pc:del stack[j:];break
                if pc in targets:
                    events.append(dict(scope=scope,function=targets[pc],entry_pc=pc,
                        callers=[dict(call_pc=c,return_pc=ret,inline_source=mapping[c]) for ret,c in stack]))
                code=inst[pc]
                if code&127 in (0x6f,0x67) and (code>>7)&31 in (1,5) and i+1<len(trace) and trace[i+1] not in (0,pc+4):stack.append((pc+4,pc))
        result[route]=dict(source_rows=[dict(category=k[0],function=k[1],location=k[2],steps=v) for k,v in sorted(lines.items())],
            service_binding_tail_steps=tail,digest_line_boundary_steps=sum(boundary.values()),
            digest_line_boundary_opcodes=[dict(opcode=k[0],memory_base_register=k[1],steps=v) for k,v in sorted(boundary.items())],
            digest_line_boundary_pcs=pcs,entry_events=events)
        for trace in proof:
            if trace['route']!=route or trace['scope']!='pre':continue
            tail_steps=0;stack_load_steps=0
            for p in trace['pcs']:
                frames=mapping[p['pc']]
                if p['category']=='service_binding_admission' and any('/l2/service_bindings.rs:' in x['location'] and re.search(r':(153|154|155|156|157|158)(?:\D|$)',x['location']) for x in frames):tail_steps+=p['steps']
                if p['category']=='profile_initialization_and_boundaries' and any(x['location']=='/txplane/kernel/src/execution_profile_v4.rs:153' for x in frames):
                    code=inst[p['pc']]
                    if code&127==3 and (code>>15)&31==2:stack_load_steps+=p['steps']
            assert tail_steps==(1199 if route=='C' else 0)
            assert stack_load_steps==(128 if route=='C' else 0)
    assert result['C']['service_binding_tail_steps']==1199
    assert result['C']['digest_line_boundary_steps']-result['B']['digest_line_boundary_steps']==133
    for route in 'BC':
        stackloads=sum(r['steps'] for r in result[route]['digest_line_boundary_opcodes'] if r['opcode']=='load' and r['memory_base_register']==2)
        assert stackloads==(128 if route=='C' else 0)
    api.write(OUT/'source-details.json',result)
    for route,start,end in [('B',0xfc00b6dc,0xfc00b73c),('C',0xfc00b518,0xfc00b57c)]:
        disassembly=subprocess.check_output(['riscv64-unknown-elf-objdump','-d',f'--start-address={start}',f'--stop-address={end}',str(OUT/(route+'-limited-symbols.elf'))],text=True)
        (OUT/(route+'-config-zero-loop.asm.txt')).write_text(disassembly)
    return result


def publish():
    v=read(OUT/'verification.json');assert v['status']=='PASS'
    pairs=read(OUT/'paired-differences.json');variants={json.dumps(p['categories'],sort_keys=True) for p in pairs};assert len(variants)==1
    delta=pairs[0]['categories'];detail=details()
    assert delta['service_binding_admission']+delta['service_binding_epoch']==3060
    assert sum(delta[c] for c in delta if c.startswith('module_'))==418
    assert delta['profile_initialization_and_boundaries']==195
    rows=read(OUT/'transactions.json');base={r:next(x for x in rows if (x['route'],x['operation'],x['batch'],x['block'])==(r,0,3,0)) for r in 'BC'}
    proof=read(OUT/'pc-witnesses.json.gz');physical={}
    for trace in proof:
        hist=collections.Counter()
        for p in trace['pcs']:hist[p['function']]+=p['steps']
        physical[(trace['route'],trace['scope'],trace['trace_sha256'])]=hist
    expected={'minikernel::execution_profile::bind_for_transaction':3352,
              'minikernel::execution_profile::loaded_row_metadata_matches_profile':474,
              'minikernel::execution_profile::profile_matches_loaded_modules':-153,
              'minikernel::execution_profile::admitted_kcall_for_dispatch':79}
    lookup={(r['block'],r['operation'],r['count'],r['batch'],r['route']):r for r in rows}
    for p in pairs:
        k=(p['block'],p['operation'],p['count'],p['batch']);h={}
        for route in 'BC':
            r=lookup[k+(route,)];hist=collections.Counter()
            for scope in ('pre','post'):hist.update(physical[(route,scope,r[scope+'_trace_sha256'])])
            h[route]=hist
        differences={name:h['C'][name]-h['B'][name] for name in set(h['B'])|set(h['C']) if h['C'][name]!=h['B'][name]}
        assert differences==expected,('independent physical symbol delta',k,differences)
    api.write(OUT/'physical-function-differences.json',dict(status='PASS',pairs_checked=len(pairs),differences=expected))
    groups=[('Service binding admission: SIB1 full table/import verification and activation',['service_binding_admission']),
            ('Service binding inter-generation reset',['service_binding_epoch']),('Initial admission for module descriptors',['module_descriptor_admission']),
            ('Module directory specification check',['module_directory_validation']),('Comparison of module descriptors/loaded artifact metadata',['module_descriptor_metadata']),
            ('Module/profile comparison including offsets',['module_profile_consistency']),
            ('Other profile initialization and compiler-generated code',['profile_initialization_and_boundaries']),
            ('Coin Bind provider lookup during input object preparation',['kcall_record_admission']),
            ('Remaining Kernel paths',['other_kernel_initialization_and_execution'])]
    text='''# Why C executes 3,752 more instructions per transaction

Date: 2026-10-21. This independent counting run used the original production code, guest artifacts, performance matrix and figures.

## Findings

The entire difference in dynamic RV32 instructions is accounted for: **3,060 for service bindings, 418 net for module admission and image consistency, 195 for other profile initialization and compiler-generated code, and 79 for the Coin Bind provider lookup**. Other paths have zero net difference. These are guest instruction counts. They do not measure host CPU instructions or the fraction of elapsed time.

Attribution uses matched DWARF inline chains. For example, the 56 module-descriptor checks are inlined into profile initialization but belong to module admission. The absolute B/C counts below come from the measured Fib transaction at batch=3 in block 0. Every one of the 105 pairs had the same differences.

| Category | B instructions | C instructions | C−B |
| --- | ---: | ---: | ---: |
'''
    for label,cats in groups:
        values={r:sum(base[r][scope].get(c,0) for scope in ('pre','post') for c in cats) for r in 'BC'}
        text+=f"| {label} | {values['B']} | {values['C']} | {values['C']-values['B']:+d} |\n"
    text+='''| **Total difference** | | | **+3,752** |

## Measurement and reconciliation

- B and C each ran Fib and transfer/split/merge (N=1 and N=8), with three replicate blocks in both control and count modes. The **84 sequences covered 420 transactions**: one cold call, two warmups and two measured transactions per sequence. The 210 fully counted transactions formed **105 B/C pairs**.
- Count mode adds observer fields to an isolated Host build without a per-instruction clock. In every transaction the pre- and post-USER Kernel PC counts, Coin KCALL PC counts and USER steps sum to the original VM instruction count. Business results, same-route receipts, Gas, instruction classes and memory operations agree with the control.
- Near `instruction_executor.rs:2930`, the hook saves `source_pc = state.pc`, runs the observer and VM counter, and then executes the instruction. Recording that PC avoids an off-by-one shift. Every classified PC falls in executable PT_LOAD bytes of the archived Kernel.
- All 105 pairs, including cold and warmup transactions, have identical total and per-category differences. The net difference is **+3,645** before the first USER entry and **+107** after it, outside Coin KCALL.
- Both limited-debug ELFs match **all PT_LOAD bytes, addresses, lengths and permissions** in the archived B/C Kernels. The run executed the originals. The rebuilt ELFs provided only symbol and DWARF mappings.
- GNU addr2line extracts inline chains and LLVM cxxfilt decodes Rust names. A separate helper inherits its caller's phase at the actual JAL/JALR site. Returns and USER/Coin boundaries restore context. Each executed PC has exactly one category. The cache key includes instruction order because equal PC totals can represent different control flow.
- Full-debug candidate ELFs produced different machine code. A negative test confirms their symbols cannot identify the archived PCs. Limited debug info with `-C strip=none` yielded identical loadable images.

Evidence is in `verification.json`, `paired-differences.json`, `pc-witnesses.json.gz`, `B/C-source-map.json.gz` and `source-details.json`.

A second aggregation used ELF function ranges independently of the DWARF phase labels. It found `bind_for_transaction +3,352`, `loaded_row_metadata_matches_profile +474`, `profile_matches_loaded_modules −153` and `admitted_kcall_for_dispatch +79`. All other functions had zero net difference across the pairs. Those counts describe the same instructions as the table above. See `physical-function-differences.json`.

## Instruction attribution

### 1. Service bindings (+3,060)

The measured call chain was `bind_for_transaction → bound_function_services::begin/admit → service_bindings::matches/visit`.

- **12 instructions** invalidate the previous binding and advance the transaction generation.
- **3,048 instructions** validate the SIB1 header, module directory, import ownership, ABI, service slots, ordering and zero-filled tail, and activate the binding.
- This Coin FUNCTION declares nine object service imports. SIB1 has room for eight modules and 128 imports. Checking the unused slots for zero padding, including loop and return overhead, accounts for **1,199** of those 3,048 instructions.
- B uses a native CoreService/Host provider. Its build omits C's FUNCTION admission branch. C performs this work on every transaction, including transactions with a warm Host artifact cache.

See `begin` and `admit` in `kernel/src/bound_function_services.rs`, and `matches`, `visit` and `zero_import_tail` in `kernel/kernel_abi/src/l2/service_bindings.rs`.

### 2. Module admission and consistency (+418 net)

- `profile_fits_kernel/validate_kernel_module_descriptor` checks the new Coin module descriptor during profile admission (**+56**).
- `loaded_module_table_canonical` checks the module directory (**+41**).
- `loaded_row_metadata_matches_profile` adds **158** instructions on each of three calls (**+474**).
- Over those same calls, the body of `profile_matches_loaded_modules` executes 51 fewer instructions per call (**−153**). The three comparisons therefore add **321** net, bringing the total to **418**.

The three full-image checks occur during transaction profile binding, at the root CALL_ENTER boundary and at the final TX_EFFECT_SEAL boundary. All three are distinct runtime calls. The last two validate security boundaries. See `kernel/src/execution_profile_v4.rs:141`, `:174`, `:569` and `:589`, and `entry_events` in `source-details.json` for the call sites and inline chains.

### 3. Initialization and compiler-generated code (+195)

Of the 195 additional instructions, **133** appear in the configuration import and zeroing loop, including **128 additional stack loads**.

```text
C: 0xfc00b540  lw a5,196(sp)    # Same PC executed 128 times
B: The corresponding loop compares directly with s8, avoiding these 128 stack loads.
```

Both variants zero the same 128 words in the 512-byte prefix of `ENTRY_SECURITY_CONFIG_ARENA`. DWARF attributes some generated instructions to `execution_profile_v4.rs:153`, but disassembly and target symbols place the loop at configuration import and zeroing. **These 133 instructions do not compute SHA-256.** `complete_profile_digest` returns the supplied digest fields.

The remaining **62** are the net difference in profile read/return wrappers and other compiler-generated boundaries. Machine-code attribution cannot assign a distinct business action to each instruction the compiler moves or merges. See `kernel/src/entry_abi.rs:146`, `B-config-zero-loop.asm.txt`, `C-config-zero-loop.asm.txt` and the PCs, opcodes and execution counts in `source-details.json`.

### 4. Bind provider lookup during input object preparation (+79)

`object_table::materialize_from_input` looks up the admitted Coin Bind provider before preparing input objects. B returns CoreService. C returns Function and reads the FUNCTION ABI. The caller needs only the provider type, but the general lookup decodes the ABI, adding **79 instructions**. Fib takes this path even when it makes no Coin call. This lookup originates in the Kernel. See `kernel/src/object_table.rs:300` and `kernel/src/execution_profile_v4.rs:319`, `:338`.

## Proposed optimizations

| Area | Evidence | Change to investigate | Constraints |
| --- | --- | --- | --- |
| Service binding matcher | 3,048 instructions, including 1,199 for tail checks and loop overhead | Try small-block or row-wise comparisons to reduce repeated range calculations and iterator state. Inspect compiled instruction counts. | Verify the complete header, every used entry, all padding, ownership, ordering and ABI. Preserve the SIB1 wire format and the 12-instruction generation reset. Avoid allocating a full-size carrier on the Kernel stack. |
| Configuration import stack reloads | 128 additional executions of `lw ...,196(sp)` | Try a separate import/zeroing helper or split active-prefix copying from tail zeroing. Compare register allocation. | Preserve all 512 prefix bytes, the zeroing result and gkostd access boundaries. The 128 observed reloads do not predict a net instruction or time saving. |
| Bind provider type | The general query decodes the FUNCTION ABI, adding 79 instructions | Return the already verified provider type to this caller without constructing a full Function ABI result. | Bind the result to the admitted profile and transaction generation. Unverified flags and expired tokens cannot authorize access. |
| Repeated module consistency checks | 321 net instructions across three checks | Consider reusing an exact validation result only after authenticating the complete image and carrier and establishing immutability within the transaction. | Retain each boundary's validity and invalidation checks. A module_id, short fingerprint or reported Host cache hit cannot replace authentication. |

All 3,752 instructions occur outside the Coin KCALL. This evidence does not identify split/join arithmetic as a bottleneck. The 3,048 service-binding instructions implement a security boundary, so the count alone does not measure removable work.

Any future implementation needs its own artifacts. Verify reuse, View/Grant permissions, both active-abort rollback cases and rejection of invalid metadata and expired bindings before comparing performance under the original probe-off protocol. Guest instruction changes may change Gas. Check charging and settlement separately. The observation build and its control must agree on Gas. Measure elapsed time independently of the instruction breakdown.

## Reproduction and integrity

Apply `observer.patch` only to the isolated Host source copy. Retain `driver-count`, the frozen requests, losslessly compressed raw data and logs, source and symbol mappings and checksum manifests. To replay, copy the published directory to a new location. Run `python3 experiments/support/runner/e07_fixed_overhead.py analyze --output NEW_DIRECTORY` followed by `publish --output NEW_DIRECTORY` with the same script. `setup.json` and the rebuild scripts record how to build the observer and matching debug artifacts. `collect` rejects an existing run directory.

Acceptance evidence is in `collection-verification.json`, `verification.json`, `symbol-verification.json`, `tests.log`, `prior-evidence-verification.json`, `production-source-verification.json` and `checksums.json`. The original performance matrix and previous B/C breakdown remain available.

`exploratory/` contains the preliminary direct line grouping. Candidates under `rejected-symbols/` are excluded from final attribution. The final inputs are the top-level `B/C-limited-symbols.elf` and `B/C-source-map.json.gz`.
'''
    (OUT/'fixed-overhead-attribution.md').write_text(text)
    api.write(OUT/'summary.json',dict(fixed_delta=3752,service_binding=3060,module_admission_and_consistency=418,
        profile_initialization_and_boundaries=195,bind_provider_query=79,unexplained_delta=0,
        source_categories=delta,pre_delta=3645,post_delta=107,matched_pairs=len(pairs)))
    v.update(independent_physical_symbol_deltas_verified=True,all_tail_loop_and_stack_reload_witnesses_verified=True)
    api.write(OUT/'verification.json',v)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['smoke','collect','analyze','publish'])
    parser.add_argument('--output',type=Path,default=OUT)
    args=parser.parse_args();OUT=args.output.resolve()
    if args.action=='analyze':analyze()
    elif args.action=='publish':publish()
    else:collect(args.action=='smoke')
