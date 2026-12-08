"""Reuse ENG-002 lifecycle cases with explicit models and retained native differential raw."""
import importlib.util
from copy import deepcopy
from pathlib import Path

from e10_contract import require
from e10_native import invoke,write
from e10_provenance import read,sha,backend_pids


def legacy(root,name):
    spec=importlib.util.spec_from_file_location('e10_'+name.replace('-','_'),Path(root)/'experiments/parallel'/f'{name}.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def cases(root):
    regular=legacy(root,'acceptance');processes=legacy(root,'process-acceptance')
    return ['minimal',*sorted(set(regular.CASES)|set(processes.CASES))]


def execute(root,directory,builds,inputs,cpus,*,runtime,controller):
    directory=Path(directory);directory.mkdir(exist_ok=False)
    schedule=[]
    for case in cases(root):
        for backend in ('software-mmu','host-mmu'):
            for model in ('threads','processes'):
                for thermal in ('cold','warm'):
                    rounds=6 if case=='object-update' and thermal=='warm' else 1
                    item=dict(case=case,backend=backend,model=model,thermal=thermal,rounds=rounds,
                              path=f'{case}-{backend}-{model}-{thermal}')
                    schedule.append(item)
    write(directory/'schedule.json',schedule)
    for item in schedule:
        out=directory/item['path'];input_path=inputs[item['case']]
        argv=['verify','--input',input_path,'--output',out/'result.json','--workers','4',
              '--memory-backend',item['backend'],'--worker-model',item['model'],
              '--thermal-state',item['thermal'],'--rounds',str(item['rounds'])]
        invoke(root,builds[item['backend']]['binary'],argv,out,cpus[:4],runtime=runtime,controller=controller)
        pids={pid for file in out.glob('result.json.round-*.parallel-*.json')
              for pid in read(file)['manifest']['worker_pids']}
        write(out/'reaped.json',{str(pid):not Path(f'/proc/{pid}').exists() for pid in sorted(pids)})
        write(out/'input.json.sha256',dict(sha256=sha(input_path)))
        print('E10 semantics',item['path'],flush=True)
    return verify(root,directory,builds,inputs,runtime=read(runtime))


def verify(root,directory,builds,inputs,*,runtime):
    directory=Path(directory);schedule=read(directory/'schedule.json');processes=legacy(root,'process-acceptance')
    expected={(c,b,m,t) for c in cases(root) for b in ('software-mmu','host-mmu')
              for m in ('threads','processes') for t in ('cold','warm')}
    seen=set();rows=[];counts=0
    for item in schedule:
        key=(item['case'],item['backend'],item['model'],item['thermal'])
        require(key in expected and key not in seen,'semantic coverage missing/duplicated');seen.add(key)
        folder=directory/item['path'];frozen=read(inputs[item['case']]);count=len(frozen['ordered_transactions'])
        require(count>=12,'semantic input too small')
        require(read(folder/'input.json.sha256')['sha256']==sha(inputs[item['case']]) and
                read(folder/'exit.json')['returncode']==0 and
                read(folder/'command.json')['binary_sha256']==builds[item['backend']]['sha256'],
                'semantic source/attempt/input identity differs')
        require(serial_runtime(read(folder/'result.json'))==runtime_identity(runtime),
                'semantic serial runtime/cache differs')
        rounds=6 if item['case']=='object-update' and item['thermal']=='warm' else 1
        require(item['rounds']==rounds,'semantic soak population changed')
        serial=read(folder/'result.json');pids=backend_pids(folder/'stderr.log',item['backend'])
        require(serial['receipts']==frozen['expected_outcomes'] and serial['effects']==frozen['expected_effects'] and
                serial['state']==frozen['expected_state'],'serial reference differs from frozen input')
        for repeat in range(rounds):
            for workers in (1,4):
                path=folder/f'result.json.round-{repeat}.parallel-{workers}.json';raw=read(path)
                s,m=raw['summary'],raw['manifest']
                require(s['status']=='PASS' and s['effects_checked'] and s['transactions']==count and
                        raw['receipts']==serial['receipts'] and raw['effects']==serial['effects'] and
                        raw['state']==serial['state'],'per-transaction receipt/effect/ledger differs')
                require(m['worker_model_requested']==m['worker_model']==item['model'] and
                        m['memory_backend']==item['backend'] and m['workers']==workers,
                        'semantic native backend/model differs')
                require(serial_runtime(raw)==runtime_identity(runtime),'semantic worker runtime/cache differs')
                if item['case'] in ('minimal','foundation-callback','fib10','scan-read','rw-no-write'):
                    require(s['committed']==count and s['rejected']==0,'intended successful semantic workload rejected')
                if item['case']=='foundation':foundation_outcomes(frozen,raw)
                if item['case']=='minimal':require(s['minimal_oracle_passed'] is True,'minimal semantic oracle failed')
                if item['model']=='processes':
                    # Existing semantic/lifecycle oracle additionally checks
                    # charged rollback, CREATE IDs, binding, delete and worker reaping.
                    processes.check_run(path,item['case'],workers,count,pids,reaped=read(folder/'reaped.json'))
                else:
                    require(not m['worker_pids'],'thread model spawned VM processes')
                    # Exercise the same workload predicates without pretending
                    # thread IDs are process IDs; check process-independent facts.
                    if item['case'] in ('create-failure','callback-failure','transfer-failure'):
                        require(all(o['status']=='rejected' and o['fee_amount'] is not None and
                            not o['changed_objects'] and not o['created_objects'] and not o['deleted_objects']
                            for o in raw['outcomes']),'thread rollback or fee settlement failed')
                counts+=count
        resources=read(folder/'result.json.resources.json')
        require(len(resources)==rounds,'native lifetime observation count differs')
        for observed in resources:
            verify_empty_host_cache(observed, item['backend'])
        if rounds>=6:
            base=resources[rounds//2]
            for observed in resources[rounds//2:]:
                require(all(observed[k]==base[k] for k in ('fds','threads','host_memfd_maps')),
                        'native repeated execution leaked resources')
            require(resources[-1]['rss_kib']<=base['rss_kib']+16384,'sustained native RSS growth')
        rows.append(dict(case=item['case'],backend=item['backend'],model=item['model'],thermal=item['thermal'],
                         serial_sha256=sha(folder/'result.json'),rounds=rounds,status='PASS'))
    require(seen==expected,'semantic matrix incomplete')
    return dict(status='PASS',conditions=len(rows),parallel_transactions=counts,rows=rows,
        scope='existing real workload lifecycle matrix; scheduler/child-fault directed tests are an additional required gate')


def verify_empty_host_cache(sample, backend):
    """Independently account for every retained, bounded empty reservation.

    The native implementation caches at most four execution windows and one
    canonical window. Their geometries can change with thread teardown order;
    active resources or ownership outside these caches must still be zero.
    """
    keys = ('reserved_bytes', 'windows', 'stores', 'pages', 'aliases')
    fields = ('host_resources', 'host_empty_cache', 'host_empty_cache_detail')
    require(all(key in sample for key in fields), 'native Host resource observation missing')
    host, cached, detail = (sample[key] for key in fields)
    require(backend in ('software-mmu', 'host-mmu'), 'unknown resource backend')
    if backend == 'software-mmu':
        require(host is cached is detail is None, 'software-only executable reported Host resources')
        return

    def usage(value):
        require(isinstance(value, dict) and set(value) == set(keys) and
                all(type(value[key]) is int and 0 <= value[key] < 2**64 for key in keys),
                'invalid native Host resource counters')
        return value

    host, cached = usage(host), usage(cached)
    require(host == cached and all(host[key] == 0 for key in keys[2:]),
            'native Host resources remain outside empty caches')
    require(isinstance(detail, dict) and set(detail) == {'execution', 'canonical'},
            'native Host cache decomposition missing or changed')
    parts = []
    for kind, limit in (('execution', 4), ('canonical', 1)):
        part = usage(detail[kind]); windows = part['windows']; size = part['reserved_bytes']
        require(windows <= limit and all(part[key] == 0 for key in keys[2:]) and
                windows * 3 * 4096 <= size <= windows * (2**32 + 2 * 4096) and size % 4096 == 0,
                'native Host empty cache exceeds its count/geometry bound')
        parts.append(part)
    require(all(sum(part[key] for part in parts) == cached[key] for key in keys),
            'native Host cache decomposition differs from ownership')


def runtime_identity(runtime):
    # Rust serializes an absent Option<usize> as null. Normalize only this
    # documented optional field; retain every explicit scheduler/cache value.
    chain=deepcopy(runtime['effective']['chain'])
    chain['scheduler'].setdefault('control_cpu',None)
    return dict(chain=chain,execution_identity=runtime['execution_identity'])


def serial_runtime(raw):return raw['manifest']['runtime_configuration']


def foundation_outcomes(frozen,raw):
    """Scenario 4 checks v0 before writing; a repeated object must roll back.

    Decode the frozen TXPL inputs, never derive the expected status from the
    executor's serial receipt or its expected_status field.
    """
    cfg=frozen['manifest']['config']
    require(cfg['workload']=='foundation' and cfg['version_mode']=='ordered-version',
            'foundation predicate requires the registered scenario')
    outcomes=raw['outcomes'];transactions=frozen['ordered_transactions']
    require(len(outcomes)==len(transactions),'foundation outcome population differs')
    seen=set();committed=0
    events=[s.encode().hex() for s in ('A-before','B-enter','B-after-chain','A-after')]
    for seq,(encoded,row) in enumerate(zip(transactions,outcomes)):
        data=bytes.fromhex(encoded);cursor=0
        def take(n):
            nonlocal cursor
            require(cursor+n<=len(data),'foundation transaction truncated')
            value=data[cursor:cursor+n];cursor+=n;return value
        def number(n):return int.from_bytes(take(n),'big')
        require(take(6)==b'TXPL\x00\x08','foundation wire schema differs')
        require(number(8)==100+seq and number(8)==0xA11CE and number(8)==50_000_000,
                'foundation transaction identity differs')
        require(number(1)==1,'foundation Gas missing')
        gas=number(8);number(4);number(8)
        require(number(1)==1,'foundation must invoke')
        number(8);take(number(4)*8)
        args=take(number(4))
        require(args==b'root_a\0call_worker_rw\0'+(4).to_bytes(4,'little'),
                'foundation scenario is not the checkpoint writer')
        require(number(4)==1,'foundation requires one object input')
        obj=number(8);version=number(8);access=number(1)
        require(cursor==len(data) and access==2 and obj in frozen['initial_state']['objects'],
                'foundation input access differs')
        repeated=obj in seen
        require(version==int(repeated),'foundation input version evolution differs')
        require(row['seq']==seq and row['gas_object_id']==gas and
                row['fee_amount'] is not None and row['fee_amount']>0,
                'foundation transaction/fee identity differs')
        if repeated:
            require(row['status']=='rejected' and row['reject_reason']=='InvalidEffect' and
                    'kind: UserPanic, error_code: 45058' in (row['failure'] or '') and
                    not any(row[k] for k in ('changed_objects','created_objects','deleted_objects','events')),
                    'repeated foundation object did not reject with rollback')
        else:
            require(row['status']=='committed' and row['failure'] is None and row['reject_reason'] is None and
                    row['changed_objects']==[obj] and not row['created_objects'] and not row['deleted_objects'] and
                    row['events']==events,'fresh foundation object did not publish the expected write/events')
            seen.add(obj);committed+=1
    require(raw['summary']['committed']==committed and raw['summary']['rejected']==len(outcomes)-committed,
            'foundation success/rejection counts differ from input-derived oracle')
    return dict(committed=committed,rejected=len(outcomes)-committed)
