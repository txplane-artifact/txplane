"""Offline per-transaction E10 differential, CPU, model and input verification."""
import hashlib
import json
from pathlib import Path
from e10_contract import require
from e10_equivalence import runtime_identity
from e10_resources import verify as verify_resources


def conflicts(plans):
    categories = ('business','gas','binding','allocator'); counts = {k:0 for k in (*categories,'any')}
    index = {kind:{} for kind in categories}; edges = {kind:set() for kind in categories}
    for ordinal, plan in enumerate(plans):
        for kind in categories:
            for resource, mode in plan[kind]:
                require(mode in ('Read','Write'), 'invalid resource access')
                readers, writers = index[kind].setdefault(resource,(set(),set()))
                edges[kind].update((before,ordinal) for before in writers | (readers if mode=='Write' else set()))
            for resource, mode in plan[kind]:
                readers, writers = index[kind][resource]
                (writers if mode=='Write' else readers).add(ordinal)
    for kind in categories: counts[kind] = len(edges[kind])
    counts['any'] = len(set().union(*edges.values()))
    pairs = len(plans)*(len(plans)-1)//2
    return dict(pairs=pairs,counts=counts,rates={k:v/pairs if pairs else 0. for k,v in counts.items()})


def verify(raw, frozen, cell, job, *, pool=None, cpus=None, runtime=None):
    m, s = raw['manifest'], raw['summary']; n = job['count']; cfg = frozen['manifest']['config']
    require(len(frozen['ordered_transactions'])==n==cfg['count'], 'frozen input count differs')
    require(cfg['workload']==cell['workload'] and cfg['conflict_rate']==cell['conflict_rate'] and
        cfg['hot_objects']==4 and cfg['shared_gas'] is False and cfg['version_mode']=='ordered-version',
        'input business protocol changed')
    require(cell['workload']!='object-update' or cfg['object_bytes']==4096, 'object-update body differs')
    calculated = conflicts(frozen['manifest']['plans'])
    require(calculated==frozen['manifest']['conflicts']==m['conflicts'], 'resource conflicts were not independently reproduced')
    require(m['input_sha256']==frozen['manifest']['input_sha256'] and m['config']==cfg, 'executed input identity differs')
    require(m['mode']==cell['mode'] and m['memory_backend']==cell['backend'] and
        m['workers']==cell['cores'] and m['worker_model']==cell['model'] and
        m['worker_model_requested']==cell.get('requested_model',cell['model']) and m['diagnostic_build'] is False,
        'actual backend/model differs or auto/fallback was used')
    require(m['control_cpu'] is None and m['background_candidate_threads']==0, 'unbudgeted coordinator/core')
    require(m['window']==64 and m['shards']==64 and m['thermal_state']=='warm' and
            m['warmup_transactions_per_worker']==min(n,8),'scheduler/warmup recipe differs')
    if cpus is not None:require(m['worker_cpus']==cpus,'native worker affinity request differs')
    require(runtime is not None and m['runtime_configuration']==runtime_identity(runtime),
            'native runtime/cache configuration differs')
    budget=m['cache_budget'];child_count=cell['cores'] if cell['model']=='processes' else 0
    require(budget['execution_core_count']==cell['cores'] and budget['additional_child_cache_count']==child_count and
            budget['per_execution_core']==runtime['effective']['chain']['cache'] and
            budget['child_object_backing_mib']==budget['per_execution_core']['object_backing_mib'] and
            budget['child_domain_template_entries']==budget['per_execution_core']['domain_template_entries'],
            'per-worker or total process cache budget hidden/changed')
    if cell['backend']=='host-mmu':
        host=m['host_resource_limits']
        require(host['process_count_including_coordinator']==1+child_count and
                host['material_cache']==runtime['effective']['vm']['host_mmu']['material_cache'] and
                host['per_process']==dict(reserved_bytes=1<<40,windows=4096,stores=1024,pages=262144,aliases=524288) and
                host['empty_execution_windows_per_process']==4 and host['empty_canonical_windows_per_process']==1,
                'compiled Host mapping/material budget differs from frozen production ceilings')
    require(raw['receipts']==frozen['expected_outcomes'] and raw['state']==frozen['expected_state'],
        'per-transaction serial receipt or final ledger differs')
    if s['effects_checked']: require(raw['effects']==frozen['expected_effects'], 'per-transaction effects differ')
    require(len(raw['outcomes'])==len(raw['timings'])==len(raw['receipts'])==n, 'missing transaction')
    require(all(v['status']=='committed' for v in raw['outcomes']), 'failed transaction in throughput batch')
    require([r['seq'] for r in raw['outcomes']]==list(range(n)) and
            [r['gas_object_id'] for r in raw['outcomes']]==frozen['initial_state']['gas'],
            'transaction order or independent Gas identity differs')
    require(all(r['failure'] is None and r['reject_reason'] is None and
            0 < r['gas_consumed'] <= 50000000 and r['gas_used']==r['gas_consumed']==r['fee_amount']
            for r in raw['outcomes']), 'missing real execution or incorrect fee settlement')
    require(s['transactions']==s['committed']==n and s['rejected']==0 and s['elapsed_ns']>0, 'success numerator differs')
    require(s['receipt_match'] and s['state_match'] and s['effects_match'] and s['status']=='PASS', 'native result disagrees')
    require(abs(s['success_tps']-n*1e9/s['elapsed_ns']) <= max(1.,s['success_tps'])*1e-12, 'TPS denominator differs')
    if cell['workload']=='minimal':
        require(s['minimal_oracle_passed'] is True and frozen['initial_state']['objects']==[], 'minimal business oracle absent')
        require(all(not r[k] for r in raw['outcomes'] for k in ('changed_objects','created_objects','deleted_objects','events')),
            'minimal has business effects')
    pids = m['worker_pids']; parent = m['coordinator_pid']
    if cell['model']=='processes':
        require(len(pids)==len(set(pids))==cell['cores'] and parent not in pids, 'process workers missing/aliased')
    else: require(not pids, 'threads unexpectedly spawned execution processes')
    resource = verify_resources(pool,parent,pids,cpus) if pool is not None else None
    return dict(status='PASS', block=job['block'], cell=cell['id'], committed=n, rejected=0,
                elapsed_ns=s['elapsed_ns'], actual_conflicts=calculated, resources=resource,
                effects_verified=bool(s['effects_checked']),cache_budget=budget,
                host_resource_limits=m.get('host_resource_limits'),
                excluded_timing={key:s[key] for key in ('initialization_ns','input_verification_ns',
                    'verification_export_ns','final_snapshot_ns')},
                semantic_sha256=hashlib.sha256(json.dumps([raw['receipts'],raw['state']],sort_keys=True).encode()).hexdigest())
