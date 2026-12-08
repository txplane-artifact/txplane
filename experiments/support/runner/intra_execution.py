"""Bounded, fixed-owner processes for independent experiment components/blocks.

The unit is a complete native comparison/history, never one transaction or arm.
The caller retains its native oracle and owns aggregate files. No retry, sample
selection, build-key change, or acceptance shortcut is implemented here.
"""
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import sys
import time

from component_reuse import sha, write
from domain_execution import discover_topology, run_lanes, validate_topology
from performance_host import active_lease, exclusive, lease_environment, topology

SCHEMA = 'txplane.intra-execution.v1'
MODES = ('normal', 'control-serial', 'control-parallel')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), default=str).encode()).hexdigest()


def mode():
    value = os.environ.get('TXPLANE_INTRA_MODE', 'normal')
    if value not in MODES:
        raise ValueError('unknown intra-experiment execution mode')
    return value


def positive(name, default):
    value = os.environ.get(name, str(default))
    if not value.isascii() or not value.isdecimal() or int(value) < 1:
        raise ValueError(name + ' must be a positive integer')
    return int(value)


def physical_cpus():
    cores = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        base = Path('/sys/devices/system/cpu') / f'cpu{cpu}' / 'topology'
        try:
            key = ((base/'physical_package_id').read_text(), (base/'core_id').read_text())
        except OSError:
            return [min(os.sched_getaffinity(0))]
        cores.setdefault(key, cpu)
    return list(cores.values())


def allocations(phase, count):
    """Outer affinity/lease, memory and I/O budgets bound inner * compiler jobs."""
    from campaign_intra import inherited
    frozen = inherited()
    if frozen and not os.environ.get('TXPLANE_INTRA_CHILD'):
        return frozen['build_pools' if phase=='build' else 'functional_pools'][:count]
    from campaign_policy import available_memory
    cpus = physical_cpus()
    jobs = min(4, positive('TXPLANE_BUILD_JOBS', 4)) if phase == 'build' else 1
    memory = min(available_memory(), positive('TXPLANE_INTRA_MEMORY_BYTES', int(available_memory() * .8)))
    per_worker = positive('TXPLANE_INTRA_WORKER_MEMORY_BYTES', (8 if phase == 'build' else 4)*1024**3)
    workers = min(count, 8, max(1, len(cpus)//jobs), max(1, memory//per_worker),
                  positive('TXPLANE_INTRA_WORKERS', 8))
    if os.environ.get('TXPLANE_INTRA_CHILD'):
        workers = 1
    width = max(1, min(jobs, len(cpus)//max(1, workers)))
    return [cpus[i*width:(i+1)*width] for i in range(workers)]


@contextmanager
def child_environment(lease, cpus, name, *, build=False):
    previous = dict(os.environ)
    affinity = os.sched_getaffinity(0)
    try:
        os.sched_setaffinity(0, cpus)
        os.environ.update(lease_environment(lease, cpus, name))
        os.environ['TXPLANE_INTRA_CHILD'] = name
        os.environ['TXPLANE_PERF_CPU'] = str(cpus[0])
        if build:
            from campaign_policy import assign_build_jobs
            assign_build_jobs(os.environ, min(4,len(cpus)))
        yield
    finally:
        os.environ.clear(); os.environ.update(previous)
        os.sched_setaffinity(0, affinity)


def failure_reporter(name, phase, out, items, started, identify=None):
    def report(row):
        index = row['index']
        unit = identify(items[index]) if identify and index is not None else index
        observed = time.time_ns()
        detail = dict(name=name, phase=phase, unit=unit, attempt_started_ns=started, observed_ns=observed, **row)
        print(f'{name} {phase} failed (unit={unit}, index={index}, CPU={row["cpu"]}): {row["error"]}',
              file=sys.stderr, flush=True)
        filename = f'{started}-{observed}-{os.getpid()}-{index}.json'
        if out is not None:
            path = Path(out)/'intra'/name/'failures'/filename
            write(path, detail)
            detail['receipt'] = str(path.resolve())
        directory = os.environ.get('TXPLANE_INTRA_STATUS')
        if directory:
            write(Path(directory)/'failures'/filename, detail)
    return report


def serial_results(items, assigned, invoke, *, on_failure):
    from process_budget import interruption_count
    if len(items) != len(assigned):
        raise ValueError('each serial unit needs exactly one CPU assignment')
    result=dict(outcome='finished',failures=[],uncompleted_indices=[],cancelled=False,results=[])
    for i,(item,cpu) in enumerate(zip(items,assigned)):
        generation = interruption_count()
        try:
            result['results'].append(dict(index=i,cpu=cpu,value=invoke(i,item,cpu)))
        except BaseException as error:
            result['failures'].append(dict(index=i,cpu=cpu,error=f'{type(error).__name__}: {error}'))
            on_failure(result['failures'][-1])
            if isinstance(error, Exception) and generation == interruption_count():
                result['outcome'] = 'worker-failure'
                result.setdefault('_exception', error)
                continue
            result['_exception'] = error
        else:
            if generation == interruption_count():
                continue
            result['_exception'] = KeyboardInterrupt('native worker interrupted')
        result['outcome'] = 'interrupted'
        result['cancelled'] = True
        result['uncompleted_indices']=list(range(i+1,len(items)))
        break
    return result


def parallel_map(name, items, callback, *, phase='functional', out=None, identify=None):
    """callback(item) may write only its own files; results retain planned order.

    Idle workers take the next independent unit; returned results retain input order.
    Nested maps execute serially inside their allocated worker. Forked workers
    inherit real lock descriptors; no lock bypass or background shell launch.
    """
    items = list(items)
    if not items:
        return []
    if phase not in ('build', 'functional', 'prepare', 'postprocess'):
        raise ValueError('timed native work must use measurement_plan/measure')
    pools = allocations(phase, len(items))
    from campaign_intra import publish
    publish(name,phase,pools,'RUNNING')
    begun = time.time_ns()
    on_failure = failure_reporter(name, phase, out, items, begun, identify)
    with exclusive(lease=active_lease()) as lease:
        def invoke(index, item, cpu):
            pool = next(p for p in pools if p[0] == cpu)
            with child_environment(lease, pool, name, build=phase == 'build'):
                start = time.time_ns()
                value = callback(item)
                return dict(value=value, started_ns=start, finished_ns=time.time_ns(), cpus=pool)
        if len(pools) == 1:
            result=serial_results(items,[pools[0][0]]*len(items),invoke,on_failure=on_failure)
        else:
            result = run_lanes(items, [pools[i % len(pools)][0] for i in range(len(items))], invoke,
                               dynamic=True, on_failure=on_failure)
    error=result.pop('_exception',None)
    publish(name,phase,pools,result['outcome'])
    if out is not None:
        receipt=Path(out)/'intra'/name/'execution.json'
        if receipt.exists():receipt=receipt.with_name('execution-'+str(begun)+'.json')
        write(receipt, dict(schema=SCHEMA, phase=phase,
            pools=pools, started_ns=begun, finished_ns=time.time_ns(), **json.loads(json.dumps(result,default=str))))
    if error is not None:raise error
    if result['cancelled']:raise KeyboardInterrupt(name+': interrupted; retained attempts')
    if result['outcome'] != 'finished':
        raise ValueError(f'{name}: incomplete {phase}; retained failures: {result["failures"]}')
    return [r['value']['value'] for r in result['results']]


def input_files(paths):
    """Stable logical names bind actual bytes; no run path or Git commit key."""
    return {name: sha(path) for name,path in sorted(paths.items())}


def measurement_plan(name, units, binding, cpu, out, *, strata=None, workers=None, assignments=None, frozen_topology=None, allow_prefix=False):
    """Freeze before measurement; timing_policy determines missing-proof handling.

    Control mode is explicitly non-publication and is used only by the native
    serial/concurrent qualification command. It never grants admission itself.
    """
    if name.startswith('E10'):
        raise ValueError('E10 is exclusive and retains its native worker model')
    units = list(units)
    if not units or cpu not in os.sched_getaffinity(0):
        raise ValueError('nonempty units and an allowed anchor CPU required')
    requested = min(8, positive('TXPLANE_INTRA_MEASUREMENT_WORKERS', 8)) if workers is None else workers
    if type(requested) is not int or not 1 <= requested <= 8:
        raise ValueError('measurement workers must be 1..8')
    strata=list(strata) if strata is not None else [str(i) for i in range(len(units))]
    if len(strata)!=len(units) or any(s is not None and (not isinstance(s,str) or not s) for s in strata):
        raise ValueError('one predeclared control stratum per complete unit required')
    from campaign_intra import inherited, publish
    frozen = inherited()
    timing_policy = os.environ.get('TXPLANE_INTRA_POLICY','auto')
    if timing_policy not in ('serial','auto','require-qualified'):
        raise ValueError('unknown inner timing policy')
    from campaign_policy import available_memory
    memory=min(available_memory(),positive('TXPLANE_INTRA_MEMORY_BYTES',int(available_memory()*.8)))
    per_worker=positive('TXPLANE_INTRA_WORKER_MEMORY_BYTES',4*1024**3)
    requested=min(requested,max(1,memory//per_worker),positive('TXPLANE_INTRA_IO_SLOTS',8))
    if frozen and workers != 1:
        requested = frozen['measurement_topology']['workers']
        if frozen_topology is None:
            frozen_topology = frozen['measurement_topology']
        elif (frozen_topology['cpus'] != frozen['measurement_topology']['cpus']):
            raise ValueError('native frozen CPUs differ from the campaign inner allocation')
    lanes = discover_topology(requested) if frozen_topology is None else frozen_topology
    validate_topology(lanes)
    # Start with the requested anchor's LLC. Do not silently move --cpu.
    rows = {r['cpu']: r for r in lanes['topology']}
    if frozen_topology is not None:
        if not set(lanes['cpus'])<=os.sched_getaffinity(0):raise ValueError('frozen lane CPUs unavailable')
    elif lanes['fallback_reason'] is None:
        cpus = [cpu] + [c for c in lanes['cpus'] if not set(rows[c]['llc_cpus']) & set(rows[cpu]['llc_cpus'])]
        lanes['cpus'] = cpus[:requested]; lanes['workers'] = len(lanes['cpus'])
        validate_topology(lanes)
    else:
        lanes['cpus'] = [cpu]
    cpus = lanes['cpus']
    frozen_host = {str(c): topology(c) for c in cpus}
    scope = dict(name=name, units=units, strata=strata, inputs=binding, lanes=lanes,
        host=frozen_host, assignments=assignments, allow_prefix=allow_prefix,
        machine=sha('/etc/machine-id'), scheduler=sha(__file__),
        window_scope=os.environ.get('TXPLANE_INTRA_WINDOW_SCOPE','job'))
    identity = digest(scope)
    decision = dict(status='SERIAL', reason='no applicable native concurrency qualification')
    if timing_policy=='serial':decision['reason']='explicit serial policy in the campaign plan'
    proof = None
    if mode() == 'normal' and len(cpus)>1 and timing_policy!='serial':
        from intra_qualification import admission
        refs = json.loads(os.environ.get('TXPLANE_INTRA_PROOFS','[]'))
        if os.environ.get('TXPLANE_INTRA_QUALIFICATION'):
            path=Path(os.environ['TXPLANE_INTRA_QUALIFICATION'])
            refs.append(dict(path=str(path),sha256=sha(path)))
        for ref in refs:
            if sha(ref['path'])!=ref['sha256']:raise ValueError('inner qualification reference changed')
            candidate = admission(Path(ref['path']), identity)
            if candidate['decision']['status']!='SERIAL':
                if proof is not None:raise ValueError('multiple proofs match one native schedule; select one original')
                proof=candidate;decision=proof['decision']
    budget_ok = len(cpus) <= requested
    if not budget_ok and mode() == 'control-parallel':
        raise ValueError('frozen measurement lanes exceed the current parent resource budget')
    concurrent = budget_ok and len(cpus)>1 and (mode() == 'control-parallel' or
                 timing_policy!='serial' and decision['status']=='PASS')
    if mode()=='normal' and workers!=1 and timing_policy=='require-qualified' and not concurrent:
        publish(name,'measurement',[], 'NOT_STARTED_NEEDS_QUALIFICATION',decision=decision)
        raise ValueError(name+': plan requires qualified inner parallelism; no matching PASS. '
                         'Collect/reuse its registered native control or explicitly choose serial/auto in a new plan.')
    assigned = list(assignments) if assignments is not None else [cpus[i % len(cpus)] for i in range(len(units))]
    if len(assigned)!=len(units) or not set(assigned)<=set(cpus):raise ValueError('frozen unit assignment differs from LLC selection')
    # Serial controls use the *same assigned core* as their concurrent mate.
    # Normal fallback retains the original single-core experiment condition.
    if mode() == 'normal' and not concurrent and assignments is None:
        assigned = [cpu]*len(units)
    value = dict(schema=SCHEMA, name=name, units=units, strata=strata, inputs=binding, identity=identity,
        topology=lanes, host=frozen_host, cpus=assigned, concurrent=concurrent,
        mode=mode(), decision=decision, qualification=proof, allow_prefix=allow_prefix, scope=scope,
        ordering='logical unit order; actual start/end recorded separately; arms/history remain sequential')
    if frozen:
        value['campaign_contract_sha256']=frozen['sha256']
        value['authority']=json.loads(os.environ.get('TXPLANE_SCHEDULE_AUTHORITY','null'))
    path=Path(out)/'intra'/name/'plan.json'
    value=json.loads(json.dumps(value,default=str))
    if path.exists():
        if json.loads(path.read_text())!=value:
            raise ValueError('existing immutable intra schedule differs; retain original')
    else:write(path,value)
    publish(name,'measurement',[[c] for c in sorted(set(assigned))] if concurrent else [[assigned[0]]],
            'QUALIFIED_PARALLEL' if concurrent else 'SERIAL',decision=decision)
    return value


def measure(plan, callback, out, *, metrics, resume=False):
    """callback(index, unit, cpu) returns native results, not executor wall time.

    metrics(value) extracts a dictionary of native-window numbers. Every arm is
    retained separately in qualification; a favourable average cannot hide one
    slowed variant. Pure bookkeeping in callbacks is part of the qualified mix.
    """
    units, assigned = plan['units'], plan['cpus']
    existing=Path(out)/'intra'/plan['name']/'execution.json'
    previous = {}
    resumed_from = None
    if existing.exists():
        record = json.loads(existing.read_text())
        if record['outcome'] == 'finished':
            read_plan(out,plan['name'])
            return [r['value']['value'] for r in record['results']]
        if not resume or plan['concurrent']:
            raise ValueError('retained incomplete sampling; explicit native serial resume or a fresh qualified run required')
        if record['plan_sha256'] != sha(existing.parent/'plan.json'):
            raise ValueError('resume schedule changed')
        previous = {r['index']: r['value'] for r in record['results']}
        if sorted(previous) != list(range(len(previous))):
            raise ValueError('serial resume requires an intact completed prefix')
        resumed_from = existing.with_name('execution-incomplete-'+str(time.time_ns())+'.json')
        resumed_from.write_bytes(existing.read_bytes())
    with exclusive(lease=active_lease()) as lease:
        on_failure = failure_reporter(plan['name'], 'measurement', out, units, time.time_ns())
        def invoke(index, unit, cpu):
            if index in previous:
                return previous[index]
            from campaign_windows import window
            with window(label=dict(name=plan['name'], index=index)) as held, child_environment(lease, [cpu], plan['name']):
                start = time.time_ns()
                value = callback(index, unit, cpu)
                values = metrics(value)
                if not isinstance(values, dict) or any(type(v) not in (int,float) or not math.isfinite(v) or v<=0 for v in values.values()):
                    raise ValueError('positive finite native-window metrics required')
                return dict(value=value, metrics=values, started_ns=start,
                            finished_ns=time.time_ns(), cpu=cpu, pid=os.getpid(),
                            window=held)
        if plan['concurrent']:
            result = run_lanes(units, assigned, invoke, on_failure=on_failure)
        else:
            result=serial_results(units,assigned,invoke,on_failure=on_failure)
    error=result.pop('_exception',None)
    from campaign_intra import publish
    publish(plan['name'],'measurement',[[c] for c in sorted(set(assigned))] if plan['concurrent'] else [[assigned[0]]],
            result['outcome'],decision=plan['decision'])
    write(Path(out)/'intra'/plan['name']/'execution.json', dict(schema=SCHEMA,
        plan_sha256=sha(Path(out)/'intra'/plan['name']/'plan.json'),
        **(dict(resumed_from=resumed_from.name) if resumed_from else {}), **result))
    if error is not None:raise error
    if result['cancelled']:raise KeyboardInterrupt(plan['name']+': interrupted; retained attempts')
    if result['outcome']!='finished':
        raise ValueError(plan['name']+': incomplete sampling; failures and raw evidence retained')
    return [r['value']['value'] for r in result['results']]


def host_for(plan, index):
    return plan['host'][str(plan['cpus'][index])]


def read_plan(out, name):
    path = Path(out)/'intra'/name/'plan.json'
    if not path.exists():
        return None  # Sealed historical serial runs keep their original oracle.
    plan = json.loads(path.read_text())
    validate_plan(plan)
    validate_topology(plan['topology'])
    if plan['schema']!=SCHEMA or len(plan['units'])!=len(plan['cpus']):
        raise ValueError('intra schedule changed')
    record = json.loads((path.parent/'execution.json').read_text())
    if (record['plan_sha256']!=sha(path) or record['outcome']!='finished' or record['failures']
            or record['uncompleted_indices'] or record.get('cancelled') is not False):
        raise ValueError('incomplete or changed intra execution')
    count=len(plan['units'])
    if plan.get('allow_prefix') and record.get('protocol_prefix') is not None:
        count=record['protocol_prefix']
        if type(count) is not int or not 0<count<=len(plan['units']):raise ValueError('invalid protocol checkpoint prefix')
    if [r['index'] for r in record['results']]!=list(range(count)):
        raise ValueError('intra sample coverage differs')
    lanes = {}
    last_end = 0
    for row in record['results']:
        actual = row['value']; cpu = plan['cpus'][row['index']]
        if row['cpu']!=cpu or actual['cpu']!=cpu or actual['started_ns']>=actual['finished_ns']:
            raise ValueError('intra CPU or actual timestamps differ')
        if lanes.get(cpu,0)>actual['started_ns']:
            raise ValueError('two units overlap on a fixed-owner CPU')
        if not plan['concurrent'] and last_end>actual['started_ns']:
            raise ValueError('serial control contains overlapping units')
        lanes[cpu]=actual['finished_ns']
        last_end=actual['finished_ns']
    if plan['concurrent'] and plan['mode']=='normal':
        from intra_qualification import replay_admission
        replay_admission(plan['qualification'], plan['identity'])
    return plan


def validate_plan(plan):
    """Offline identity check; never substitutes today's code for a sealed runner."""
    scope = plan['scope']
    if digest(scope) != plan['identity'] or any(
        scope[left] != plan[right] for left, right in (
            ('name','name'), ('units','units'), ('strata','strata'), ('inputs','inputs'),
            ('lanes','topology'), ('host','host'), ('allow_prefix','allow_prefix'))):
        raise ValueError('intra schedule identity differs from its frozen scope')
    if plan['mode'] not in MODES or not set(plan['cpus']) <= set(plan['topology']['cpus']):
        raise ValueError('intra mode or CPU assignment invalid')
    if scope['assignments'] is not None and plan['cpus'] != scope['assignments']:
        raise ValueError('fixed protocol CPU assignment changed')
    if plan['concurrent'] or plan['mode'] != 'normal':
        expected = scope['assignments'] or [plan['topology']['cpus'][i % len(plan['topology']['cpus'])]
                                          for i in range(len(plan['units']))]
        if plan['cpus'] != expected:
            raise ValueError('frozen lane assignment changed')


def formal(plan):
    return plan is None or plan['mode']=='normal'
