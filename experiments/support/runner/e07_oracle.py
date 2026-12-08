"""Independent G1 consumer: decode receipts and compare exact recovery contracts."""
from collections import defaultdict
from pathlib import Path

from domain_oracle import canonical_receipt, deployment_receipt
from e05_experiment import read, require
from real_build import sha


def integer(value, minimum=0):
    return type(value) is int and value >= minimum


def expected_result(workload, pages):
    if workload == 'minimal':
        return 7
    if workload == 'fib10':
        a,b=0,1
        for _ in range(10):
            a,b=b,a+b
        return a
    return sum(0xa7000000 ^ (page*0x10001) ^ pages for page in range(pages)) & 0xffffffff


def compiled(variant):
    result=dict(schema='txplane.e07-build-info.v1',reference_paths=variant not in ('clean','baseline-clean'))
    if result['reference_paths']:
        policy,probe=variant.split('-')
        result.update(cleanup_policy={'full':'full-private-pages','dirty':'dirty-pages'}[policy],probe_mode=probe)
    return result


def projection(receipt, decoded):
    keys=('status','raw_status','returned_hex','gas_consumed','native_instructions','kcalls','hcalls',
          'cross_domain_calls','copied_bytes','changed_objects','created_objects','deleted_objects',
          'events','events_hex','failure')
    return {k:receipt[k] for k in keys} | dict(fee=decoded['fee'])


def probe_counts(value, job, role):
    mode=compiled(job['variant'])
    if mode.get('probe_mode','off') == 'off':
        require(value is None, 'G1 off/clean contains diagnostic observations')
        return
    require(value.get('schema') == 'e07-cleanup-probe/v1' and
            all(value.get(k) == mode[k] for k in ('cleanup_policy','probe_mode')), 'G1 diagnostic compiled identity differs')
    paths=value['paths']
    require({'cold','resident','store'} <= paths.keys(), 'G1 restore path counters missing')
    keys=('calls','failed_calls','dirty_pages','reset_eligible_pages','reset_pages','reset_bytes','template_read_pages',
          'template_read_bytes','zero_pages','zero_bytes','copy_pages','copy_bytes','clean_adopted_pages','restore_staging_ns')
    for name in ('cold','resident','store'):
        counts=paths[name]
        require(all(integer(counts.get(k)) for k in keys), 'G1 invalid/missing restore counter')
        require(counts['reset_pages'] <= counts['reset_eligible_pages'], 'G1 reset count exceeds eligible private pages')
        require(counts['reset_bytes']==counts['reset_pages']*4096, 'G1 rebuilt byte accounting differs')
        require(counts['zero_pages'] == counts['reset_pages'] and counts['zero_bytes'] == counts['zero_pages']*4096,
                'G1 reset allocation/zero byte accounting differs')
        require(counts['copy_pages'] == counts['template_read_pages'] and
                counts['copy_bytes'] == counts['template_read_bytes'] and
                counts['copy_bytes'] <= counts['copy_pages']*4096, 'G1 template/copy accounting differs')
        require(counts['failed_calls'] == 0, 'G1 failed restore hidden in diagnostic sequence')
        if counts['calls']:
            require(counts['restore_staging_ns'] > 0, 'G1 restoration timer missing')
        if name == 'cold' or mode['cleanup_policy'] == 'full-private-pages':
            require(counts['reset_pages'] == counts['reset_eligible_pages'], 'G1 full/cold did not reset every eligible page')
        else:
            require(counts['reset_pages'] == counts['dirty_pages'], 'G1 dirty path rebuilt clean pages or missed frozen dirty pages')
    if role in ('measure','warmup'):
        selected=paths[job['path']]
        require(selected['calls'] > 0, 'G1 requested real restoration path never executed')
        if job['workload'] == 'private-reset':
            require(selected['dirty_pages'] >= job['business_pages'], 'G1 true dirty set omits guest business writes')
            require(selected['reset_eligible_pages'] >= 128, 'G1 did not expose 128 business data pages')
    if mode['probe_mode'] == 'trace':
        require(value.get('dropped_events') == 0 and isinstance(value.get('events'),list), 'G1 trace missing or truncated')
        events=value['events']
        for name in ('cold','resident','store'):
            recipes=[e for e in events if e['path']==name and e['operation']=='reset_recipe']
            require(len(recipes)==paths[name]['reset_pages'], 'G1 page trace disagrees with reset count')
            frozen=[e for e in events if e['path']==name and e['operation']=='frozen_dirty']
            identity=lambda e: (e['restore_id'],e['owner_slot'],e['domain_load_handle'],e['virtual_address'])
            restored_set={identity(e) for e in recipes}
            frozen_set={identity(e) for e in frozen}
            require(len(restored_set)==len(recipes) and len(frozen_set)==len(frozen), 'G1 duplicate page evidence')
            require(len(frozen)==paths[name]['dirty_pages'], 'G1 frozen page trace count differs')
            if name!='cold':
                require(frozen_set <= restored_set, 'G1 frozen dirty page omitted by restoration')
                if mode['cleanup_policy']=='dirty-pages':
                    require(restored_set==frozen_set, 'G1 actual restored set differs from frozen dirty set')


def measurement(raw, job):
    value=raw['measurement']
    require(value.get('schema')=='txplane.e07.measurement.v1' and
            value.get('wall_clock')=='std::time::Instant' and
            value.get('cpu_clock')=='CLOCK_THREAD_CPUTIME_ID', 'G1 measurement clock contract differs')
    require(value['counter_availability']==dict(wall_clock='available',thread_cpu='available',
            vm_deterministic='available',host_cycles='unavailable',pmu='unavailable'),
            'G1 minimum counters missing or optional counters fabricated')
    require(all(integer(value['resolution'].get(k),1) for k in ('wall_ns','thread_cpu_ns')),
            'G1 clock resolution unavailable')
    calibration=value['calibration']
    require(calibration['samples']==128 and calibration['empty_loop_iterations']==32 and
            integer(calibration['elapsed_ns'],1), 'G1 calibration population differs')
    for key in ('wall_bracket_ns','thread_cpu_bracket_ns','empty_loop_ns'):
        require(isinstance(calibration.get(key),list) and len(calibration[key])==128 and
                all(integer(v) for v in calibration[key]) and max(calibration[key])>0,
                'G1 missing/invalid raw timer calibration: '+key)
    breakdown=raw['preparation_breakdown']
    require(set(breakdown)=={'artifact_validation_ns','factory_genesis_ns'} and
            all(integer(v,1) for v in breakdown.values()) and
            raw['preparation_ns']==sum(breakdown.values()), 'G1 incomplete preparation accounting')
    require(integer(raw['full_sequence_ns'],1) and raw['full_sequence_ns']==raw['preparation_ns']+raw['sequence_ns'],
            'G1 prepared sequence accounting differs')
    boundaries=raw['timing_boundaries']
    require(set(boundaries)=={'calibration','preparation','artifact_validation','factory_genesis',
            'sequence','full_sequence','service','thread_cpu'} and
            all(isinstance(v,str) and v for v in boundaries.values()), 'G1 timing scope missing')
    amortization=raw['amortization']
    if job['scenario']=='normal':
        count=1+job['warmup_transactions']+job['measured_transactions']
        require(isinstance(amortization,dict) and amortization['numerator_ns']==raw['full_sequence_ns'] and
                amortization['successful_transactions']==count and
                amortization['logical_calls']==count*(2 if job['path']=='resident' else 1),
                'G1 amortization denominator/scope differs')
    else:
        require(amortization is None, 'G1 abnormal sequence mixed into successful amortized costs')
    return value


def verify_sequence(output, job, build, metadata):
    output=Path(output)
    request,raw,attempt=(read(output/name) for name in ('request.json','result.json','attempt.json'))
    require(request.get('schema')=='txplane.private-reset.request.v1' and request['sequence_id']==job['id'],
            'G1 request identity mismatch')
    require(set(request)=={'schema','sequence_id','bpa','kernel','path','workload','business_pages',
                          'warmup_transactions','measured_transactions','scenario'}, 'G1 undeclared runtime input')
    for key in ('path','workload','business_pages','warmup_transactions','measured_transactions','scenario'):
        require(request[key]==job[key], 'G1 request differs from frozen schedule: '+key)
    variant=build['variants'][job['variant']]
    for key,name in (('bpa','private-reset.bpa'),('kernel','kernel.elf')):
        expected=build['files']['guest/'+name]
        require(request[key]['sha256']==expected and raw[key+'_sha256']==expected, 'G1 guest artifact mismatch')
    require(raw.get('schema')=='txplane.private-reset.sequence.v2' and raw['sequence_id']==job['id'] and
            raw['request_sha256']==sha(output/'request.json'), 'G1 raw/request binding mismatch')
    require(raw.get('terminal_status')=='completed' and raw['driver_sha256']==variant['sha256'] and
            raw['compiled']==compiled(job['variant']), 'G1 actual executable or compiled mode mismatch')
    require(attempt['job']==job and attempt['driver_sha256']==variant['sha256'] and attempt['cpu']==metadata['cpu'] and
            attempt['exit_code']==0 and attempt['outcome']=='finished', 'G1 unsuccessful/unbound process attempt')
    if 'runtime_configuration' in metadata:
        require(attempt.get('runtime_manifest_sha256') == metadata['runtime_configuration']['manifest_sha256'],
                'G1 process runtime configuration is not bound to the frozen input')
    from performance_host import check_snapshot
    for name in ('host_before','host_after'):
        check_snapshot(metadata['host']['topology'],attempt[name])
    require(raw['backend']=='TxPlaneRv32' and raw['fallback_count']==0 and
            raw['engine']['memory_backend']=='software-mmu' and
            raw['engine']['interpreter_loop']=='reference-with-step-quiet' and raw['engine']['vm_logging']=='quiet',
            'G1 backend/production loop differs')
    require(raw['declared_private_data_pages']==128 and raw['page_size']==4096 and
            raw['workload_id']=='W-PRIVATE-RESET' and raw['workload_version']==1, 'G1 workload contract differs')
    for key in ('path','workload','scenario','business_pages'):
        require(raw[key]==job[key], 'G1 actual workload differs')
    require(raw['calls_per_successful_transaction']==(2 if job['path']=='resident' else 1), 'G1 logical call count differs')
    require(integer(raw['preparation_ns']) and integer(raw['sequence_ns'],1), 'G1 whole sequence/preparation time missing')
    require(raw['process_memory']['source']=='/proc/self/status' and integer(raw['process_memory']['peak_rss_kib'],1),
            'G1 peak process memory unavailable')
    clocks=measurement(raw,job)
    roles=['deploy','cold']
    roles+= ['warmup']*job['warmup_transactions']+['measure']*job['measured_transactions'] if job['scenario']=='normal' else ['failure','recovery']
    require([t['role'] for t in raw['transactions']]==roles, 'G1 required transaction population differs')
    normalized=[]
    previous=0
    for index,row in enumerate(raw['transactions']):
        role,receipt=row['role'],row['receipt']
        require(integer(row['service_ns'],1) and row['service_ns']==row['service_end_ns']-row['service_start_ns'] and
                previous <= row['service_start_ns'] < row['service_end_ns'] <= raw['sequence_ns'], 'G1 timing boundary/order mismatch')
        require(integer(row.get('thread_cpu_ns'),1), 'G1 service thread CPU time missing')
        previous=row['service_end_ns']
        decoded=deployment_receipt(receipt) if role=='deploy' else canonical_receipt(receipt)
        require(decoded['transaction_id']==index+1, 'G1 transaction ordering changed')
        require(not any(decoded[k] for k in ('changed_objects','created_objects','deleted_objects','events','events_hex')),
                'G1 unexpected business effects or partial failure commit')
        if role=='deploy':
            require(receipt['instruction_verification']=='passed', 'G1 deployment instruction policy not verified')
        elif role=='failure':
            require(receipt['status']=='Rejected' and receipt['returned_hex']=='', 'G1 failure did not reject atomically')
            if job['scenario']=='user-fail':
                require(decoded['rejection_code']==13 and decoded['failure'] is not None and
                        decoded['failure']['kind']=='UserPanic' and decoded['failure']['error_code']==0xe704,
                        'G1 wrong user failure cause')
            elif job['scenario']=='oog':
                require(decoded['rejection_code']==14 and decoded['gas_consumed']==5000000 and decoded['failure'] is None,
                        'G1 wrong OOG classification/accounting')
            else:
                require(decoded['rejection_code']==11 and decoded['failure'] is not None and
                        decoded['failure']['kind']=='UserTrap' and decoded['failure']['error_code']==0xfffffc13,
                        'G1 wrong USER memory fault classification')
        else:
            require(receipt['status']=='Committed' and decoded['failure'] is None,
                    'G1 reset/reuse failed or stale memory detected')
            expected=expected_result(job['workload'],job['business_pages']).to_bytes(4,'little').hex()
            require(receipt['returned_hex']==expected, 'G1 independent business checksum mismatch')
            returns=[part.split('=',1)[1] for line in decoded['trace'] if line.startswith('txplane-suite4-result-v1;')
                     for part in line.split(';')[1:] if part.startswith('returned=')]
            require(returns==[expected], 'G1 returned value not bound to canonical result trace')
            require(decoded['cross_domain_calls']==(2 if job['path']=='resident' else 0), 'G1 resident topology did not execute')
        if decoded['fee'] is None:
            require(row['fee_settlement'] is None, 'G1 fee projection differs')
        else:
            require(decoded['fee']==dict(object_id=90,gas_used=decoded['gas_consumed'],amount=decoded['gas_consumed']) and
                    row['fee_settlement']==dict(gas_object_id=90,gas_used=decoded['gas_consumed'],fee_amount=decoded['gas_consumed']),
                    'G1 canonical Gas/fee mismatch')
        probe_counts(row['probe'],job,role)
        normalized.append(dict(role=role,status=receipt['status'],service_ns=row['service_ns'],
                               thread_cpu_ns=row['thread_cpu_ns'],semantics=projection(receipt,decoded),diagnostics=row['probe']))
    successes=[r['semantics'] for r in normalized if r['role'] not in ('deploy','failure')]
    require(successes and all(s==successes[0] for s in successes), 'G1 cold/warm/exception recovery changed semantics or Gas')
    return dict(job=job,transactions=normalized,sequence_ns=raw['sequence_ns'],
        preparation_ns=raw['preparation_ns'],preparation_breakdown=raw['preparation_breakdown'],
        full_sequence_ns=raw['full_sequence_ns'],amortization=raw['amortization'],
        measurement=clocks,timing_boundaries=raw['timing_boundaries'],
        peak_rss_kib=raw['process_memory']['peak_rss_kib'],process_instance_id=raw['process_instance_id'],
        factory_instance_id=raw['factory_instance_id'],ledger_instance_id=raw['ledger_instance_id'])


def verify_pairs(samples):
    for key in ('process_instance_id','factory_instance_id','ledger_instance_id'):
        require(len({s[key] for s in samples})==len(samples), 'G1 independent blocks reused '+key)
    groups=defaultdict(list)
    write_sets=defaultdict(list)
    traced_write_sets=defaultdict(list)
    for sample in samples:
        j=sample['job']
        for row in sample['transactions']:
            probe=row.get('diagnostics')
            if probe:
                control=(j['workload'],j['path'],j['business_pages'],j['scenario'],row['role'])
                invariant={path:{k:probe['paths'][path][k] for k in
                    ('calls','failed_calls','dirty_pages','reset_eligible_pages')} for path in ('cold','resident','store')}
                write_sets[control].append(invariant)
                if probe['probe_mode']=='trace':
                    # Logical restoration identities are deterministic for the
                    # same workload/role. Physical backing addresses are absent.
                    traced_write_sets[control].append(sorted(
                        (e['path'],e['restore_id'],e['owner_slot'],e['domain_load_handle'],
                         e['member_index'],e['virtual_address'])
                        for e in probe['events'] if e['operation']=='frozen_dirty'))
            if row['role']=='deploy':
                continue
            key=(j['workload'],j['path'],j['business_pages'],j['scenario'] if row['role']=='failure' else 'success')
            groups[key].append(row['semantics'])
    for values in groups.values():
        require(all(v==values[0] for v in values), 'G1 full/dirty/off/count/trace/clean canonical projection differs')
    for values in write_sets.values():
        require(all(v==values[0] for v in values), 'G1 full/dirty or probes changed true dirty set, eligible pages or restoration path')
    for values in traced_write_sets.values():
        require(all(v==values[0] for v in values), 'G1 full/dirty frozen dirty page identities differ')
