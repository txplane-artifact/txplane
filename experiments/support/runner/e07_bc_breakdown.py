#!/usr/bin/env python3
"""Independent B/C diagnostic sidecar; never edits or regenerates G4 formal data."""
import argparse, collections, gzip, hashlib, json, os, shutil, statistics, subprocess
from pathlib import Path
import e07_coin as api
from performance_host import exclusive, snapshot, topology

ROOT = api.ROOT
CASE = ROOT / 'experiments/e07-conditional-sharing/cases/semantic-placement-func'
SOURCE = CASE / 'evidence/g4-20261021-full-regression'
OUT = CASE / 'evidence/g4-20261021-bc-breakdown'
CELLS = [(op, n) for op in (1, 2, 3) for n in (1, 8)]


def raw_path(name):
    path=OUT/(name+'.json')
    return path if path.exists() else OUT/(name+'.json.gz')


def raw_bytes(name):
    path=raw_path(name)
    return gzip.decompress(path.read_bytes()) if path.suffix=='.gz' else path.read_bytes()


def log_text(name):
    path=OUT/(name+'.log')
    return path.read_text() if path.exists() else gzip.decompress((OUT/(name+'.log.gz')).read_bytes()).decode()


def observation(tx):
    rows = [json.loads(s.split(';', 1)[1]) for s in tx['receipt']['trace']
            if s.startswith('txplane-workload-observation-v1;')]
    assert len(rows) == 1
    assert rows[0]['host_work']['error'] is None
    return rows[0]


def receipt_signature(tx):
    rec=tx['receipt'];o=observation(tx)
    stable_receipt={k:v for k,v in rec.items() if k not in ('canonical_receipt_hex','trace','cache')}
    cache_counts={k:v for k,v in rec['cache'].items() if not k.endswith('_ns')}
    return stable_receipt,cache_counts,o['instruction_mix'],o['host_work']['memory_ops']


def pc_signature(profiles):
    histogram=collections.Counter()
    for profile in profiles:
        assert profile['steps']>0 and sum(row[1] for row in profile['pcs'])==profile['steps'], 'incomplete PC histogram'
        assert sum(row[2] for row in profile['pcs'])<=profile['inclusive_ns'], 'residence time exceeds containing span'
        for pc,steps,ns in profile['pcs']:
            assert steps>0 and ns>=0
            histogram[pc]+=steps
    return dict(histogram)


def collect(blocks,overlay_root=None):
    setup = api.read_json(OUT / 'setup.json')
    overlay = (overlay_root or Path(setup['overlay_root'])) / 'target/release/txplane-contract-runner'
    shutil.copy2(overlay, OUT / 'driver-profile')
    cpu = 3
    assert cpu in os.sched_getaffinity(0)
    api.write(OUT / 'sampling.json', dict(blocks=blocks, cpu=cpu, topology=topology(cpu),
        modes=['control', 'count', 'timed'], measured_per_sequence=5, warmup=2,
        control='sealed diagnostic driver; profile driver uses sealed guest artifacts',
        wall_scope='diagnostic instruction residence, excludes most added observer bookkeeping; not formal wall decomposition'))
    rows = []
    with exclusive():
        for block in range(blocks):
            for op, n in CELLS:
                for mode in (['control','count','timed'][block % 3:] + ['control','count','timed'][:block % 3]):
                    for route in ('BC' if block % 2 == 0 else 'CB'):
                        name = f'b{block:02d}-{route}-op{op}-n{n}-{mode}'
                        req = api.request(SOURCE/'build', route, op, n, diagnostic=True)
                        req.update(measured_transactions=5, warmup_transactions=2)
                        request = OUT/(name+'.request.json')
                        api.write(request, req)
                        driver = SOURCE/'build/driver-diagnostic' if mode == 'control' else OUT/'driver-profile'
                        env = {k:v for k,v in os.environ.items() if k not in ('TXPLANE_PERF_CPU','E07_BC_PROFILE')}
                        env.update(TXPLANE_MEMORY_BACKEND='software-mmu', E07_BC_PROFILE=mode)
                        before = snapshot(cpu)
                        result = OUT/(name+'.json')
                        api.run(['taskset','-c',str(cpu),driver,'--coin-sequence',request,result], OUT/(name+'.log'),env)
                        raw = api.read_json(result)
                        api.verify(raw)
                        profiles = [json.loads(s[len('BC_PROFILE '):]) for s in (OUT/(name+'.log')).read_text().splitlines() if s.startswith('BC_PROFILE ')]
                        assert len(profiles) == (0 if mode == 'control' else len(raw['transactions'])*n)
                        for tx in raw['transactions']:
                            o = observation(tx)
                            assert not o['host_work']['coin_kcall_incomplete']
                            assert sum(x['returned_calls'] for x in o['host_work']['coin_kcalls']) == n
                            assert len(o['function_invocations']['calls']) == (n if route == 'C' else 0)
                        rows.append(dict(name=name, block=block, route=route, operation=op, count=n, mode=mode,
                            driver_sha256=api.sha(driver), raw_sha256=api.sha(result), host_before=before, host_after=snapshot(cpu)))
                print(f'block={block} op={op} n={n} complete', flush=True)
    api.write(OUT/'index.json', rows)


def loads(path):
    import struct
    b=path.read_bytes(); off=struct.unpack_from('<I',b,28)[0]; size,n=struct.unpack_from('<HH',b,42)
    return [(v,mem,flags,b[o:o+z].hex()) for typ,o,v,_,z,mem,flags,_ in
        (struct.unpack_from('<8I',b,off+i*size) for i in range(n)) if typ==1]


def symbols(path):
    lines=subprocess.check_output(['readelf','-sW',str(path)],text=True).splitlines()
    rows=[]
    for line in lines:
        f=line.split()
        if len(f)>=8 and f[3]=='FUNC' and f[6] not in ('UND','ABS') and int(f[2])>0:
            rows.append((int(f[1],16),int(f[2]),f[7]))
    names=subprocess.check_output(['llvm-cxxfilt-14'],input='\n'.join(r[2] for r in rows)+'\n',text=True).splitlines()
    return sorted(set((a,a+n,s) for (a,n,_),s in zip(rows,names)))


def category(name, module=False):
    if module: return 'module_business_and_sdk'
    if 'coin::host::' in name: return 'B_snapshot_plan_bridge'
    if 'coin::dispatch' in name: return 'B_dispatch_and_inlined_bridge_mixed'
    if name in ('memcpy','memmove','memset','bcmp','memcmp'): return 'copy_and_fill_helpers'
    if name in ('function_service_call_typed_rust','function_service_enter_v2','function_service_gate_v2'):
        return 'C_service_gate_checks'
    if 'coin::services::bound_entries::' in name or 'coin::services::Invocation' in name:
        return 'C_service_adapter_checks_and_copy'
    if 'gkostd::module::' in name: return 'module_entry_assembly'
    if 'softtrap::' in name or 'kcall::' in name or 'execution_profile::' in name or 'coin::services::' in name:
        return 'kernel_dispatch_and_other_checks_mixed'
    if any(s in name for s in ('coin::','object_table::','grant::','write_epoch::','gkostd::mm::','minikernel::hcall::memory::')):
        return 'shared_object_core_and_memory'
    return 'other_kernel_helpers'


def analyze():
    import bisect
    paths={'B':ROOT/'kernel/target/riscv32im-unknown-none-elf/release-lto/deps/minikernel-de4c801c6ee68d8e',
           'C':ROOT/'kernel/target/riscv32im-unknown-none-elf/release-lto/deps/minikernel-738a18e02fa1700f'}
    maps={}
    for route,path in paths.items():
        retained=OUT/(route+'-kernel-symbols.elf')
        if retained.exists():path=retained
        assert loads(path)==loads(SOURCE/'build'/route/'kernel.elf'), 'symbols mismatch'
        if path.resolve()!=retained.resolve():shutil.copy2(path,retained)
        maps[route]=symbols(path)
        assert all(a[1]<=b[0] for a,b in zip(maps[route],maps[route][1:])), 'overlapping Kernel symbols'
    txar=(SOURCE/'build/coin-function.txar').read_bytes(); offset=txar.index(b'\x7fELF')
    module=OUT/'coin-module.elf'; module.write_bytes(txar[offset:])
    ms=symbols(module)
    module_rx=[(v,v+len(data)//2) for v,mem,flags,data in loads(module) if flags&1]
    # Module exports are relative to the loaded image. Verify each actual entry below.
    api.write(OUT/'symbol-ranges.json',dict(kernel=maps,module=ms,txar_elf_offset=offset))
    index=api.read_json(OUT/'index.json'); allrows=[]; canonical={}; cross_route={}; counters={}; names=collections.defaultdict(lambda:[0,0])
    for entry in index:
        payload=raw_bytes(entry['name']);raw=json.loads(payload)
        assert hashlib.sha256(payload).hexdigest()==entry['raw_sha256']
        assert raw['driver_sha256']==entry['driver_sha256']
        assert raw['kernel_sha256']==api.sha(SOURCE/'build'/entry['route']/'kernel.elf')
        assert raw['bpa_sha256']==api.sha(SOURCE/'build/user.bpa')
        assert raw['diagnostic'] is True and raw['backend']=='software-mmu'
        key=(entry['block'],entry['route'],entry['operation'],entry['count'])
        business=api.verify(raw)
        if key in canonical: assert canonical[key]==business, 'observer changed business'
        else:canonical[key]=business
        cross_key=(entry['block'],entry['operation'],entry['count'])
        if cross_key in cross_route:assert cross_route[cross_key]==business, 'B/C effects differ'
        else:cross_route[cross_key]=business
        pcs=[json.loads(s[len('BC_PROFILE '):]) for s in log_text(entry['name']).splitlines() if s.startswith('BC_PROFILE ')]
        for i,tx in enumerate(raw['transactions']):
            rec=tx['receipt']; o=observation(tx); n=entry['count']; route=entry['route']; buckets=collections.defaultdict(lambda:[0,0])
            invariants=receipt_signature(tx)
            ikey=key+(tx['batch'],)
            if ikey in counters:assert counters[ikey]==invariants, 'observer changed receipt/Gas/instructions/memory operations'
            else:counters[ikey]=invariants
            ranges=list(maps[route])
            if route=='C':
                exported={s:a for a,b,s in ms}
                calls=o['function_invocations']['calls']; export={1:'tx_coin_transfer',2:'tx_coin_split',3:'tx_coin_join'}[entry['operation']]
                bases={c['entry_pc']-exported[export] for c in calls}; assert len(bases)==1
                base=bases.pop(); ranges.extend((a+base,b+base,s) for a,b,s in ms)
                for c in calls: assert c['entry_pc']==base+exported[export]
            ranges.sort(); starts=[a for a,b,s in ranges]
            for p in pcs[i*n:(i+1)*n]:
                assert sum(x[1] for x in p['pcs'])==p['steps']
                for pc,steps,ns in p['pcs']:
                    j=bisect.bisect_right(starts,pc)-1
                    name=ranges[j][2] if j>=0 and pc<ranges[j][1] else '<unclassified>'
                    is_module=route=='C' and any(base+a<=pc<base+b for a,b in module_rx)
                    if is_module and name=='<unclassified>':name='<module RX without function symbol>'
                    cat=category(name,is_module) if name!='<unclassified>' else 'unclassified'
                    buckets[cat][0]+=steps;buckets[cat][1]+=ns
                    if tx['role']=='measure' and entry['mode']=='timed':names[(route,entry['operation'],n,name)][0]+=steps;names[(route,entry['operation'],n,name)][1]+=ns
            if entry['mode']!='control':
                pk=key+(tx['batch'],'pc')
                signature=pc_signature(pcs[i*n:(i+1)*n])
                if pk in counters:assert counters[pk]==signature, 'timed and count PC histograms differ'
                else:counters[pk]=signature
            allrows.append(dict(**{k:entry[k] for k in ('block','route','operation','count','mode')},batch=tx['batch'],role=tx['role'],
                service_ns=tx['service_end_ns']-tx['service_start_ns'],coin_kcall_ns=sum(x['inclusive_ns'] for x in o['host_work']['coin_kcalls']),
                native_body_ns=o['host_work']['coin_native_body_ns'],buckets=dict(buckets), instructions=rec['native_instructions']))
    summary=[]
    for op,n in CELLS:
        for route in 'BC':
            for mode in ('control','count','timed'):
                rows=[r for r in allrows if (r['operation'],r['count'],r['route'],r['mode'],r['role'])==(op,n,route,mode,'measure')]
                cats=sorted({c for r in rows for c in r['buckets']})
                summary.append(dict(operation=op,count=n,route=route,mode=mode,samples=len(rows),
                    mean_service_ns=statistics.fmean(r['service_ns'] for r in rows),mean_kcall_ns=statistics.fmean(r['coin_kcall_ns'] for r in rows),
                    mean_native_body_ns=statistics.fmean(r['native_body_ns'] for r in rows),
                    buckets={c:dict(mean_steps=statistics.fmean(r['buckets'].get(c,[0,0])[0] for r in rows),
                                    mean_residence_ns=statistics.fmean(r['buckets'].get(c,[0,0])[1] for r in rows)) for c in cats}))
    api.write(OUT/'transactions.json',allrows);api.write(OUT/'summary.json',summary)
    api.write(OUT/'symbol-totals.json',[dict(route=k[0],operation=k[1],count=k[2],symbol=k[3],steps=v[0],residence_ns=v[1]) for k,v in sorted(names.items())])
    api.write(OUT/'verification.json',dict(status='PASS',sequences=len(index),transactions=len(allrows),
        identical_stable_receipt_fields_gas_instructions_memory_ops=True,
        excluded_receipt_fields={'trace':'diagnostic wall time','canonical_receipt_hex':'serializes diagnostic trace and wall times','cache':'timing fields excluded; cache hit/miss counts compared'},identical_count_timed_pc_histograms=True,identical_cross_route_business_effects=True,
        same_load_bytes_for_symbols=True,original_matrix_unchanged=True,
        limitations=['residence times include original diagnostics and clock/cache effects; not formal exclusive time',
                    'inlined checks, copies and object mutations remain mixed in emitted functions',
                    'module instructions include business, SDK and ABI; not pure business arithmetic']))


def publish():
    summary=api.read_json(OUT/'summary.json'); txs=api.read_json(OUT/'transactions.json')
    formal=api.read_json(SOURCE/'summary.json'); sampling=api.read_json(OUT/'sampling.json')
    get=lambda route,op,n,mode:next(r for r in summary if (r['route'],r['operation'],r['count'],r['mode'])==(route,op,n,mode))
    names={1:'transfer',2:'split',3:'merge'}
    assert len(api.read_json(OUT/'index.json'))==sampling['blocks']*len(CELLS)*3*2
    assert all(r['samples']==sampling['blocks']*5 for r in summary)
    fib={r['route']:r for r in formal if r['operation']==0}
    fixed=fib['C']['instructions_median']-fib['B']['instructions_median']
    decompositions=[]
    text=f'''# B/C path-independent sub-measurement

Date: 2026-10-21. Original matrix: `g4-20261021-full-regression`. This directory is an independent diagnostic supplement. No additional samples will be added to the original performance matrix, and the original data will not be recalculated.

## Methods and boundaries

- B/C × transfer/split/merge × N=1/8 × {sampling['blocks']} One repeated block; 1 cold call per sequence, 2 warm-ups, 5 measurements. Fixed CPU usage at 3, using existing shared activity locks. B/C and observation modes are alternated. External processes are not isolated.
- The control mode uses the archived diagnostic Host executor; the count/timed mode uses the isolated Host observation copies built from the archived source code. All three modes use the same archived Kernel, USER BPA, and Coin TXAR.
- The production source code and customer products remain unchanged. The observed patches only affect the PC count and clock reading on the Host side; they do not modify the internal memory, registers, Gas, or control flow of the customer artifacts; `observer.patch`, `observer.rs`, `rebuild-observer.py` Both the executor and the artifact are retained.
- For each Coin KCALL, record a dynamic PC histogram from Kernel entry until USER resumes, using the sealed Kernel and its **All PT_LOAD bytes and layouts are equal**Classify the signed ELF. The module loading base address of C is calculated by subtracting the corresponding export offset in TXAR from the actual entry PC, and then verify each call accordingly.
- The number of steps is equal to the number of times the instruction body is executed. Each PC is only counted once, and callers do not include the callee multiple times. These counts do not represent CPU cycles, and the actual time taken is not calculated based on a fixed ratio of ns/instruction.
- The number of steps only refers to RV32 object instructions. The native operations of B are executed on the Host, and the instructions of the host machine are not counted in these figures. Therefore, the decomposition of instructions cannot directly serve as a breakdown of the total CPU workload.
- The timed residence time is the wall clock time between adjacent observation points, excluding most of the newly added histogram records. It still includes the original diagnostic probes and timing/cache disturbances. Log serialization and output also significantly prolong the KCALL/service time.**The μs in this table cannot be broken down as a percentage of the additional time consumed by the original image.**
- Compiler inlining limits attribution. The module bucket includes business logic, SDK and ABI. The adapter bucket includes permission and argument checks, copying and inlined object operations. The dispatch bucket includes dispatch and inlined bridging. Each is a mixed category.

## verification

For more details, please refer to [verification.json](verification.json). For the three modes, the business is checked item by item: oracle, all receipt fields except the diagnostic time field, Gas, all VM instruction categories, and memory operations. The canonical receipt includes time-stamped traces, so there is no requirement for consistent encoded bytes. The cache’s time-consuming fields are excluded, but the hit/miss counts are still compared. The count and timed values for each KCALL PC histogram are completely consistent. Both hot and warm states are also verified. Only the measure row is included in the following table.

## Decomposition of the total extra instructions

| scene | The original matrix C−B contains all trading instructions | New measurement of C−B instruction within Coin KCALL | KCALL difference operator |
| --- | ---: | ---: | ---: |
'''
    for op,n in CELLS:
        f={r['route']:r for r in formal if (r['operation'],r['count'])==(op,n)}
        b=get('B',op,n,'timed');c=get('C',op,n,'timed')
        delta=sum(v['mean_steps'] for v in c['buckets'].values())-sum(v['mean_steps'] for v in b['buckets'].values())
        full=f['C']['instructions_median']-f['B']['instructions_median']
        assert full-delta==fixed, 'KCALL-outside difference does not match Fib control'
        decompositions.append(dict(operation=op,count=n,formal_total_delta=full,coin_kcall_delta=delta,outside_delta=full-delta))
        # Same measured instruction totals as the formal campaign, for every sample.
        for route in 'BC':
            assert all(r['instructions']==f[route]['instructions_median'] for r in txs if (r['operation'],r['count'],r['route'])==(op,n,route))
        text+=f"| {names[op]} {n} | {full:.0f} | {delta:.0f} | {full-delta:.0f} |\n"
    api.write(OUT/'instruction-decomposition.json',dict(fib_fixed_delta=fixed,cells=decompositions))
    text+=f'''
Fib does not call Coin, and the original matrix C−B remains **{fib['C']['instructions_median']-fib['B']['instructions_median']:.0f} line**Additional instructions are consistent with the differences in KCALL shown in the table above. This indicates that there is a fixed cost associated with each transaction, which cannot be included in the checks for object services during split/join operations. This fixed cost has not been further separated into initialization/admission/distribution. The preparation of module/services by C is a candidate source supported by the source code, but it is not a conclusion based on individual PCs.

### Single call internal: additional items and offset items

Below, using N=1 as an example, we demonstrate how the net difference is calculated; it does not represent the time consumption percentage. The entry assembly only represents the parts that can be located individually. The module distribution also includes inline code that falls within the hybrid bucket. The object service adapter also involves not just pure permission checks.

| Sub-item (Instruction Body)) | transfer | split | merge |
| --- | ---: | ---: | ---: |
'''
    groups=[('C module business + SDK/ABI',['module_business_and_sdk'],'C'),
            ('C Object Service Entry Check/Distribution',['C_service_gate_checks'],'C'),
            ('C Object Service Adapter (combination of inspection/ replication/inline operations))',['C_service_adapter_checks_and_copy'],'C'),
            ('An assembly of module entries that can be located independently',['module_entry_assembly'],'C'),
            ('Subtract B distribution/inline bridging and explicit bridging',['B_dispatch_and_inlined_bridge_mixed','B_snapshot_plan_bridge'],'minus_B'),
            ('Copy/fill the C−B net difference of the helper',['copy_and_fill_helpers'],'delta'),
            ('The net difference of C−B for the remaining distribution, object core, and helper artifacts',['kernel_dispatch_and_other_checks_mixed','shared_object_core_and_memory','other_kernel_helpers','unclassified'],'delta')]
    net={op:0 for op in (1,2,3)}
    for label,cats,kind in groups:
        vals=[]
        for op in (1,2,3):
            a={route:get(route,op,1,'timed') for route in 'BC'}
            sums={route:sum(a[route]['buckets'].get(cat,{}).get('mean_steps',0) for cat in cats) for route in 'BC'}
            value=sums['C'] if kind=='C' else -sums['B'] if kind=='minus_B' else sums['C']-sums['B']
            vals.append(value);net[op]+=value
        text+='| '+label+' | '+' | '.join(f'{v:+.0f}' for v in vals)+' |\n'
    text+='| **Net difference within a single Coin KCALL** | '+' | '.join(f'**{net[op]:+.0f}**' for op in (1,2,3))+' |\n'
    for op in (1,2,3):
        a={route:get(route,op,1,'timed') for route in 'BC'}
        assert net[op]==sum(v['mean_steps'] for v in a['C']['buckets'].values())-sum(v['mean_steps'] for v in a['B']['buckets'].values())
    text+='''
These offset items indicate that while C does incur costs for its multiple interfaces, B’s plans for bridging, distribution, and replication also involve costs. Therefore, C’s new artifacts cannot be simply added together to calculate the net difference between C and B.

### Dynamic evidence of shared object core

The following lists the objects/permissions that can be located individually in split 1, along with the number of dynamic instructions for each call. These occur in the actual execution paths of both routes, further supporting the fact that B did not gain an advantage by omitting these core steps. This is not a complete proof of all semantics.

| function | B steps | C steps |
| --- | ---: | ---: |
'''
    totals=api.read_json(OUT/'symbol-totals.json')
    for symbol in ['minikernel::coin::resolve_access','minikernel::coin::establish_owner_loan_depth',
                   'minikernel::grant::return_object_for_frame','minikernel::object_table::create_object_inner']:
        vals=[]
        for route in 'BC':
            match=[r for r in totals if (r['route'],r['operation'],r['count'],r['symbol'])==(route,2,1,symbol)]
            assert len(match)==1
            vals.append(match[0]['steps']/get(route,2,1,'timed')['samples'])
        text+='| '+symbol+' | '+' | '.join(f'{v:.0f}' for v in vals)+' |\n'
    text+='''
## The dynamic instructions and diagnostic residence time for each Coin operation

To avoid misunderstanding the 8 calls as a single operation, all of them are divided by N.`steps / μs` These are the average dynamic instruction count and the average diagnostic observation window time. The unit of μs does not represent the actual probe-off duration. Each bucket represents the range of emitted PC values, and the mixing boundary is retained in the name.

'''
    for op,n in CELLS:
        text+=f"### {names[op]} {n}\n\n| PC range category | B: steps / μs | C: steps / μs |\n| --- | ---: | ---: |\n"
        b=get('B',op,n,'timed');c=get('C',op,n,'timed')
        for cat in sorted(set(b['buckets'])|set(c['buckets'])):
            def cell(r):
                v=r['buckets'].get(cat,dict(mean_steps=0,mean_residence_ns=0))
                return f"{v['mean_steps']/n:.0f} / {v['mean_residence_ns']/n/1000:.2f}"
            text+=f"| {cat} | {cell(b)} | {cell(c)} |\n"
        text+='\n'
    text+='''### B Native business span

Below is the average time for native execute in control mode N=1, in μs. This includes native input processing, Coin semantics, and plan generation/encoding. It excludes Kernel snapshots, plan verification, and object application. This differs from the “module business + SDK/ABI” PC bucket boundary of C; it cannot be directly subtracted.

| operation | B native execute μs |
| --- | ---: |
'''
    for op in (1,2,3):text+=f"| {names[op]} | {get('B',op,1,'control')['mean_native_body_ns']/1000:.3f} |\n"
    text+='''
## Observation overhead comparison

The following table shows the average transaction duration in milliseconds for independent diagnostics. The difference between control/count/timed includes observation, serialization, log output, and runtime disturbances. This information is used to highlight the invasiveness of the measurement process. It cannot be used to compare the three business implementations, nor should it be used to adjust the original formal samples.

| scene | path | control | count | timed |
| --- | --- | ---: | ---: | ---: |
'''
    for op,n in CELLS:
        for route in 'BC':
            values=[get(route,op,n,m)['mean_service_ns']/1e6 for m in ('control','count','timed')]
            text+=f"| {names[op]} {n} | {route} | "+' | '.join(f'{v:.3f}' for v in values)+' |\n'
    text+='''
## Optimization suggestions (not implemented in this round))

1. **First, locate the KCALL external fixation cost.** The Fib has provided a comparison without Coin calls. Next, we need to observe the process of Profile initialization, FUNCTION admission, and service binding separately. If there are any duplicate scans or repetitions, we should prioritize using the same results when the artifact identity has been verified. The Grant, View, ownership, and handle inter-generation checks for the current transaction cannot be cached or omitted.
2. **Check the service entrance and adapter of C.** Split/join each involves 4 object service calls; the entry points in the table and adapter instructions directly prove the cost involved. The goal is to reduce the replication of fixed result structures, the reading of duplicate states, and the range calculations that can be statically proven. It is necessary to maintain the semantics and order of dynamic address, permission, and handle verification; it is not recommended to directly remove security checks.
3. **Analyze the SDK/ABI instructions in the module separately.** The module PC count includes request decoding, object result processing, business arithmetic, and return encoding. However, it cannot be used to determine that arithmetic is the bottleneck. First, distinguish between replication/encoding and arithmetic based on the transmitted code or isomorphic fine-grained observations, and then decide on the optimal optimization location.
4. **The operations on common objects also need to be kept in comparison.** Both B and C execute actual object lifecycle and permission operations; the differences in replication, filling, and the core PC of the object are also affected by inline and call layout. It is not advisable to mistake B’s inline planning code for the object cost shared by all paths, nor should C’s total inspection costs be considered as C’s net additional costs.
5. **The official revenue must be verified separately.** Any future optimization must first pass the acceptance checks for original reuse/permissions, and then be measured according to the original probe-off protocol. The current observation time does not support accurately breaking down the C−B millisecond difference between original images into three percentages.

## Reproducible evidence

- `sampling.json`, `index.json`: CPU, sequence, artifact hash, and host snapshot; each sequence’s request/raw/log should be retained.
- `symbol-ranges.json`, `B-kernel-symbols.elf`, `C-kernel-symbols.elf`, `coin-module.elf`: The symbol of the same artifact corresponds to the actual entrance.
- `transactions.json`, `summary.json`, `symbol-totals.json`: Transaction summary, bucket statistics, and symbol statistics.
- `instruction-decomposition.json`: Compare the original transaction difference, the measured KCALL difference, and the Fib fixed reference value for each unit.
- `negative-verification.json`: On the memory copy of the original record, reject errors related to Gas, object collections, return values, instructions/memory operations, and errors related to the total number of steps.
- `production-source-verification.json`, `original-archive-verification.json`: Review the integrity of the source code and original archives during runtime/construction.
- `observer.patch`, `observer.rs`, `setup.json`, `support-fixtures.tar.gz`, `rebuild-observer.py`: Input for the reconstruction of isolated observation copies; the original object and the formal executor reference the sealed archive.
- `checksums.json`: This supplement is a list of evidence verification items. The first time it was due to lack of registration `TXPLANE_` The attempt to set the environment variables was rejected `preflight-rejected/` Retained, no transaction samples generated; valid observations are recorded independently `E07_BC_PROFILE`, Only control the Host observation.

When reanalying, copy the current directory to a new location to avoid updating already published files. Run the process in the root directory of the repository `python3 experiments/support/runner/e07_bc_breakdown.py analyze --output new directory`, Then run the same script `Publish --output new directory`. The original JSON/log files can be saved in lossless gzip format; the analyzer will verify the original SHA-256 after decompression. The reconstruction observer executor can run the artifacts in this directory `rebuild-observer.py`, Reconstruction will not change the customer’s artifacts.
'''
    (OUT/'component-measurement-report.md').write_text(text)
    verification=api.read_json(OUT/'verification.json')
    verification.update(matches_formal_instruction_totals=True,fib_fixed_delta=fixed,
        outside_delta_equals_fib_in_all_cells=True,complete_planned_blocks=True)
    api.write(OUT/'verification.json',verification)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['collect','analyze','publish']);parser.add_argument('--blocks',type=int,default=10)
    parser.add_argument('--output',type=Path,default=OUT);parser.add_argument('--overlay-root',type=Path)
    args=parser.parse_args()
    OUT=args.output.resolve()
    if args.action=='collect':collect(args.blocks,args.overlay_root)
    elif args.action=='analyze':analyze()
    else:publish()
