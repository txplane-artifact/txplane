#!/usr/bin/env python3
"""Continue drained E06 collections with the original frozen measurement worker.

The controller/storage modules are explicit, separately hashed operational
changes. VM, sequence producer, measurement policy and worker stay frozen.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import time


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[name] = result
    spec.loader.exec_module(result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check-imports', 'preflight', 'recover', 'audit', 'resume'))
    parser.add_argument('--repository', type=Path, required=True)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--store', type=Path, required=True)
    parser.add_argument('--operator', type=Path, required=True)
    parser.add_argument('--window',type=Path,help='explicit extended CPU/SMT window authorization')
    parser.add_argument('--handoff-request', type=Path, help='frozen request to transfer one wholly unstarted legacy group')
    parser.add_argument('--handoff-request-sha256', help='immutable request file digest')
    parser.add_argument('--storage-estimates', type=Path,
                        help='optional historical scheduling catalogue; never performance admission evidence')
    parser.add_argument('--audit-workers', type=int, choices=range(1,5), default=1,
                        help='bounded full-evidence readers on allocated CPUs before sampling (default: serial)')
    parser.add_argument('--audit-separate-filesystems', action='store_true',
                        help='avoid concurrent reads of one filesystem when SquashFS uses a single decompressor')
    args = parser.parse_args()
    repo, output, store, operator = (p.resolve() for p in (args.repository, args.run, args.store, args.operator))
    sys.path.insert(0, str(repo / 'experiments/support/runner'))
    import e06_parallel as frozen_parallel
    import performance_host
    from e06_campaign import inspect
    from t6_scan import encoded, read, require, sha
    from storage import sha as file_sha
    manifest = read(operator / 'operator.json')
    for name, checksum in manifest['files'].items():
        require(Path(name).name == name and file_sha(operator / name) == checksum, 'operational controller changed')
    require(Path(__file__).resolve() == operator / 'e06_continue.py', 'run the immutable operator copy')
    require('e06_assignments.py' in manifest['files'], 'operator is missing group assignment binding')
    require('e06_work_queue.py' in manifest['files'], 'operator is missing work scheduler binding')
    module('e06_work_queue', operator / 'e06_work_queue.py')
    module('e06_assignments', operator / 'e06_assignments.py')
    require('e06_handoff.py' in manifest['files'], 'operator is missing legacy group handoff binding')
    handoff = module('e06_handoff', operator / 'e06_handoff.py')
    # Dependencies deliberately resolve from the original checkout. Only the
    # coordinator and continuation audit are replaced, under explicit names.
    continuation = module('e06_continuation', operator / 'e06_continuation.py')
    coordinator = module('e06_continuation_controller', operator / 'e06_parallel.py')
    require('e06_recovery.py' in manifest['files'],'operator is missing window recovery binding')
    recovery = module('e06_recovery',operator/'e06_recovery.py')
    continuation.parallel=coordinator
    compactor = module('e06_compact_operator', operator / 'e06_compact.py')
    require('storage_scheduling.py' in manifest['files'], 'operator is missing storage scheduler binding')
    scheduling = module('storage_scheduling', operator / 'storage_scheduling.py')
    if args.action == 'check-imports':
        module('e06_acceptance_operator', operator / 'e06_acceptance.py')
        print(json.dumps({'status':'OPERATOR_IMPORTS_PASS', 'operator_sha256':file_sha(operator/'operator.json'),
                          'worker':str(Path(frozen_parallel.__file__).resolve()), 'science_pass':False}), flush=True)
        return
    campaign = read(output / 'campaign.json')
    require(bool(args.handoff_request) == bool(args.handoff_request_sha256), 'handoff request digest required')
    group_request = None
    if args.handoff_request:
        group_request = handoff.read_request(args.handoff_request, args.handoff_request_sha256)
        handoff.select_request(output, campaign, group_request)
    window=read(args.window) if args.window else None
    estimates = read(args.storage_estimates) if args.storage_estimates else {
        'schema':scheduling.SCHEMA, 'estimates':{}, 'science_pass':False}
    require(estimates.get('schema') == scheduling.SCHEMA, 'unsupported storage estimate catalogue')
    policy = frozen_parallel.validate(campaign)
    require(args.audit_workers<=len(policy['cpus']), 'audit workers exceed allocated CPUs')
    audit_cpus=policy['cpus'][:args.audit_workers] if args.audit_workers>1 else None
    def audit_observer(record):
        path=output/'operations/continuation-audit.jsonl'
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('a') as stream:
            stream.write(json.dumps({**record,'time_unix_ns':time.time_ns(),
                'operator_sha256':file_sha(operator/'operator.json')})+'\n')
    require(time.time_ns() < recovery.window_deadline(campaign,window),
            'maintenance window ended')
    os.environ['TXPLANE_PERF_CPU'] = str(policy['controller_cpu'])
    require(not read(output / 'progress.json').get('active'), 'collection still has workers')
    require(os.path.ismount(output), 'compressed result view must be mounted before continuation')
    require(compactor.read(store / 'mounted.json')['source'] == str(output), 'wrong storage mount')
    print('CONTINUATION_PREFLIGHT_STARTED: frozen build, campaign and host validation',flush=True)
    with performance_host.exclusive():
        current = inspect(campaign['spec'])
        require({k: v for k, v in campaign.items() if k != 'created_unix_ns'} == current,
                'frozen campaign/build/host changed; do not adopt previous runs')
        require(campaign['status'] == 'READY_NOT_EXECUTED' and not campaign['blockers'], 'original campaign was blocked')
    print(json.dumps({'status': 'CONTINUATION_PREFLIGHT_PASS', 'science_pass': False,
                      'campaign_sha256': sha(encoded(campaign)), 'operator_sha256': file_sha(operator / 'operator.json'),
                      'worker': str(Path(frozen_parallel.__file__).resolve()),
                      'free_gib': shutil.disk_usage(output).free / 2**30}), flush=True)
    if args.action == 'preflight': return
    prior=continuation.journals(output)
    stop=output/'continuations'/prior[-1].name.replace('-start.json','-stop.json') if prior else output/'interrupted.json'
    if args.action == 'recover' or (args.action=='resume' and read(stop).get('error') in recovery.WINDOW_STOPS):
        # The original measurement worker remains a separate, frozen process.
        with performance_host.exclusive():
            # Recovery validators need support for the new interruption record,
            # while all plan/build/host semantics are the unchanged validators.
            previous=sys.modules['e06_parallel']
            try:
                sys.modules['e06_parallel']=coordinator
                result=recovery.prepare(output,campaign,window)
            finally:sys.modules['e06_parallel']=previous
        print(json.dumps({'status':'WINDOW_INTERRUPTION_RECOVERED',
                          'added_attempts':len(result['added_results']),'science_pass':False}),flush=True)
        if args.action=='recover': return
    if args.action == 'audit':
        with performance_host.exclusive():
            result = continuation.audit(output, campaign,window=window,
                                        verification_cpus=audit_cpus,on_verified=audit_observer,
                                        separate_filesystems=args.audit_separate_filesystems)
        print(json.dumps({'status': 'WHOLE_ENTRY_AUDIT_PASS', 'retained_attempts': len(result['results']),
                          'pending': len(result['pending_entries']), 'science_pass': False}), flush=True)
        return
    if args.handoff_request:
        with performance_host.exclusive():
            result = handoff.apply_request(output, campaign, group_request)
        print(json.dumps({'event':'GROUP_HANDOFF_REQUEST', 'request_file_sha256':args.handoff_request_sha256,
                          **result}), flush=True)

    class StorageMaintenance:
        def __init__(self):
            self.current = store
            self.schedule = scheduling.MaintenanceSchedule(campaign['entries'], estimates['estimates'])
            self.last_decisions = {}
            self.estimate_hash = sha(encoded(estimates))
            self.verification_cache = compactor.ImageVerificationCache()
            self.last_budget = None
            self.written_cache = scheduling.WrittenBytesCache()
            self.start_gate = scheduling.StartBudgetGate()
        def written(self, run, active, *, fresh=False):
            sizes={}
            for cpu,row in active.items():
                key=(row['entry'],row['attempt'])
                folder=coordinator.destination(run,row['entry'],campaign['entries'][row['entry']],row['attempt'])
                sizes[cpu]=self.written_cache.get(key,folder,fresh=fresh)
            return sizes
        def separate_disk(self):
            mount_record=read(self.current/'mounted.json')
            return Path(mount_record['overlay_store']).stat().st_dev != self.current.parent.stat().st_dev
        def permit_start(self, index, cpu, active, *, run, policy):
            decision=self.start_gate.check(index,cpu,active,lambda:self.schedule.start_budget(
                index,policy,active,written=self.written(run,active,fresh=True),
                free=shutil.disk_usage(run).free,separate_image_disk=self.separate_disk()))
            key=(index,decision['reason'],decision['allowed'],decision['required_free_bytes'])
            if self.last_decisions.get(('start',cpu))!=key:
                path=run/'operations/storage-scheduling.jsonl';path.parent.mkdir(parents=True,exist_ok=True)
                with path.open('a') as stream:
                    stream.write(json.dumps({**decision,'cpu':cpu,'time_unix_ns':time.time_ns(),
                        'scope':'individual-start-budget','science_pass':False})+'\n')
                self.last_decisions[('start',cpu)]=key
            return decision['allowed']
        def needed(self, run, policy):
            threshold = policy['minimum_start_free_bytes'] + len(policy['cpus']) * policy['reserve_per_worker_bytes'] + 64 * 2**30
            return self.schedule.draining or shutil.disk_usage(run).free < threshold
        def pressure(self, active, *, now):
            self.schedule.pressure(active, now=now)
        def observe(self, run, result):
            if result['capture'] != 'COMPLETE': return
            index=result['entry']
            folder=coordinator.destination(run,index,campaign['entries'][index],result['attempt'])
            size=sum(path.stat().st_size for path in folder.rglob('*') if path.is_file())
            seconds=(result['finished_unix_ns']-result['started_unix_ns'])/1e9
            self.schedule.observe(index,seconds=seconds,size=size)
            path=run/'operations/storage-observations.jsonl';path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('a') as stream:
                stream.write(json.dumps({'entry':index,'attempt':result['attempt'],'bytes':size,
                    'seconds':seconds,'time_unix_ns':time.time_ns(),'science_pass':False})+'\n')
        def assess(self, run, policy, *, active, pending, retries):
            # Account for active remaining growth; check each queued start alone.
            candidates=[retries[cpu][0] if cpu in retries else queue[0]
                        for cpu,queue in pending.items() if cpu in retries or queue]
            separate=self.separate_disk()
            free=shutil.disk_usage(run).free
            decision=self.schedule.remaining_budget(policy,active,candidates,written=self.written(run,active),
                free=free,separate_image_disk=separate)
            key=encoded(decision)
            if key!=self.last_budget:
                path=run/'operations/storage-budget.json';path.parent.mkdir(parents=True,exist_ok=True)
                temporary=path.with_suffix('.tmp')
                temporary.write_bytes(encoded({**decision,'free_bytes':free,'time_unix_ns':time.time_ns(),
                    'estimates_sha256':self.estimate_hash,'science_pass':False}))
                temporary.replace(path)
                self.last_budget=key
            return decision['needed']
        def allow_start(self, index, cpu, active, **conditions):
            decision = self.schedule.allow(index, cpu, active, **conditions)
            key = (index, decision['reason'])
            if self.last_decisions.get(cpu) != key:
                path = output/'operations/storage-scheduling.jsonl'
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open('a') as stream:
                    stream.write(json.dumps({'time_unix_ns':time.time_ns(), 'science_pass':False,
                        'estimates_sha256':self.estimate_hash, **decision})+'\n')
                self.last_decisions[cpu] = key
            return decision['allowed']
        def started(self, cpu):
            self.schedule.started(cpu)
        def compact(self, run, policy, lease):
            from t6_scan import write_new
            stamp = str(time.time_ns())
            mount_record = read(self.current / 'mounted.json')
            next_store = Path(mount_record['overlay_store']).parent / 'images' / ('layer-' + stamp)
            next_overlay = Path(mount_record['overlay_store']).parent / ('overlay-' + stamp)
            before = shutil.disk_usage(run).free
            print(f'STORAGE_MAINTENANCE started free_gib={before / 2**30:.1f}', flush=True)
            # execute() still owns both shared locks; all worker processes have
            # exited. rotate cannot overlap measurements or compiler activity.
            require(not read(run/'progress.json').get('active'), 'storage maintenance still has workers')
            maintenance_cpus = [policy['controller_cpu'], *policy['cpus']]
            started = time.monotonic()
            cache_before = self.verification_cache.stats()
            with scheduling.maintenance_affinity(maintenance_cpus):
                result = compactor.rotate(self.current, next_store, overlay_store=next_overlay,
                                          processors=min(8,len(maintenance_cpus)),
                                          minimum_free_bytes=policy['minimum_run_free_bytes'], verification_mode='quick',
                                          verification_cache=self.verification_cache)
            after = shutil.disk_usage(run).free
            require(after > before + 2**30, 'storage maintenance reclaimed less than 1 GiB; stop instead of looping')
            self.current = next_store
            write_new(run / 'storage-maintenance' / (stamp + '.json'), {
                'schema': 'txplane.e06-storage-maintenance.v1', 'before_free_bytes': before,
                'after_free_bytes': after, 'result': result, 'science_pass': False,
                'maintenance_seconds':time.monotonic()-started, 'maintenance_cpus':maintenance_cpus,
                'verification_cache_delta':{key:value-cache_before[key]
                    for key,value in self.verification_cache.stats().items()},
                'storage_verification':'quick', 'estimates_sha256':self.estimate_hash})
            current_path = store.parent / 'current-store.json'
            temporary = current_path.with_suffix('.tmp')
            temporary.write_bytes(encoded({'store': str(next_store), 'source': str(run)}))
            temporary.replace(current_path)
            self.schedule.reset(); self.last_decisions.clear(); self.last_budget=None
            print(f'STORAGE_MAINTENANCE complete free_gib={after / 2**30:.1f}; cooldown=120s', flush=True)
            # The frozen measurement environment is rechecked by each worker.
            time.sleep(120)
    coordinator.execute(campaign, output, resume=True,
                        worker_script=Path(frozen_parallel.__file__).resolve(), maintenance=StorageMaintenance(),
                        cooldown_seconds=120, operator_sha256=file_sha(operator / 'operator.json'),window=window,
                        audit_cpus=audit_cpus,audit_observer=audit_observer,
                        audit_separate_filesystems=args.audit_separate_filesystems)


if __name__ == '__main__': main()
