"""Formal campaign resources and replayable, prospective concurrency admission."""
import copy
from experiment_profile import public_profile
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path

from calibration_policy import policy, decide
from e07_stats import paired

PHASES = ('build', 'prepare', 'functional', 'measurement', 'postprocess')


@dataclass
class Admission:
    simultaneous: list = field(default_factory=list)
    dynamic: list = field(default_factory=list)
    decisions: list = field(default_factory=list)

    def record(self):
        return dict(simultaneous=[sorted(g) for g in self.simultaneous],
                    dynamic=[sorted(g) for g in self.dynamic], decisions=self.decisions)


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def build_jobs(job):
    # txplane_config.schema caps this scheduling-only setting at four.
    return job.get('build_jobs',min(4,len(job['cpus'])))


def assign_build_jobs(env, jobs, *, component_jobs=None):
    """Bind a scheduler-owned child budget over a possibly prepared parent."""
    overrides = json.loads(env.get('TXPLANE_CONFIG_CLI', '{}'))
    require(isinstance(overrides, dict), 'TXPLANE_CONFIG_CLI must be an object')
    overrides['build.parallelism.build_jobs'] = jobs
    if component_jobs is not None:
        overrides['build.parallelism.component_jobs'] = component_jobs
        env.pop('TXPLANE_COMPONENT_JOBS', None)
    env.pop('TXPLANE_ACCEPTANCE_BUILD_JOBS', None)
    env.pop('TXPLANE_CONFIG_BUILD_JOBS', None)
    env.update(TXPLANE_BUILD_JOBS=str(jobs), CARGO_BUILD_JOBS=str(jobs),
               TXPLANE_CONFIG_CLI=json.dumps(overrides, sort_keys=True))


def sha(path):
    from component_reuse import sha as checksum
    return checksum(path)


def available_memory():
    rows = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    available = int(rows['MemAvailable'].split()[0]) * 1024
    # Respect the current cgroup, including a container with less RAM than the host.
    for line in Path('/proc/self/cgroup').read_text().splitlines():
        if line.startswith('0::'):
            base = Path('/sys/fs/cgroup') / line[3:].lstrip('/')
            while base.is_relative_to('/sys/fs/cgroup'):
                maximum, current = base/'memory.max', base/'memory.current'
                if maximum.is_file() and current.is_file() and maximum.read_text().strip() != 'max':
                    available = min(available, max(0, int(maximum.read_text())-int(current.read_text())))
                if base == Path('/sys/fs/cgroup'): break
                base = base.parent
    return available


def retired(argv):
    """Reject a retired E09 sampling command even in an old saved cohort."""
    from e09_scope import RETIRED
    for old in ('--e09-sequences-only','--e09-pgo-build','--e09-strict','--e09-quick','E09-PGO'):
        require(old not in argv, RETIRED)
    if not any(Path(v).name in ('run.sh', 'main.py') for v in argv): return
    formal = any(arg in ('--profile=full', '--profile=paper') for arg in argv) or any(
        option == '--profile' and public_profile(value) == 'full' for option, value in zip(argv, argv[1:]))
    if not formal or 'timing' in argv: return
    position = next((i for i,v in enumerate(argv[:-1]) if v in
                     ('all','prepare','run','collect','verify','plot','list')), None)
    targets = {argv[position+1]} if position is not None else set()
    # all all/prepare all paper also includes E09 unless explicitly bounded before it.
    before = next((argv[i+1] for i,v in enumerate(argv[:-1]) if v == '--until'), None)
    selected = next((argv[i+1] for i,v in enumerate(argv[:-1]) if v == '--case'), None)
    includes = 'E09' in targets or ('all' in targets and (before is None or before >= 'E09')
                                  and (selected is None or selected.startswith('E09-')))
    replay = any(a in argv for a in ('collect','verify','plot')) and '--batch-id' in argv
    require(not includes or replay, RETIRED)


def resolve(plan, allowed, physical):
    """Allocate real physical cores; explicit allocations are never silently changed."""
    result = copy.deepcopy(plan)
    if public_profile(result['profile']) == 'full':
        experiments={j.get('experiment') for j in result['jobs']}
        require('E04' not in experiments or experiments=={'E04'},
                'E04 must run in a separate campaign, never mixed with E01-E03/E05-E10')
    cores = list(dict((physical[c], c) for c in sorted(allowed, reverse=True)).values())
    cores.sort()
    cursor = 0
    for job in result['jobs']:
        retired(job['argv'])
        if public_profile(result['profile']) != 'full': continue
        require(job.get('experiment') in {f'E{i:02}' for i in range(1,11)}, 'formal job needs experiment E01..E10')
        require(job.get('phase') in PHASES, 'formal job needs a registered phase')
        # A composite entry has sampling in it and cannot be relabelled as a build.
        if any(Path(v).name in ('run.sh','main.py','r07.py') for v in job['argv']):
            if 'all' in job['argv'] or 'timing' in job['argv']:
                index=next((i for i,v in enumerate(job['argv'][:-1]) if v=='all'),None)
                finite=(index is not None and job['argv'][index+1] in ('E01','E02','E04','E05','E08')
                        and 'timing' not in job['argv'] and 'crossover' not in job['argv'])
                require(job['phase']=='measurement' or finite and job['phase']=='functional',
                        'composite all/timing entry must claim measurement resources unless it is a finite E01/E02/E04/E05/E08 functional catalog')
        e04_entry='E04' in job['argv'] or any(Path(v).name in
            ('control_closeout.py','control_experiment.py','control_counterfactual.py',
             'control_normal.py','control_science.py','control_family.py','control_build.py') for v in job['argv'])
        require(not e04_entry or job['experiment']=='E04','E04 cannot escape its standalone campaign scope')
        e10_entry='E10' in job['argv'] or any(Path(v).name.startswith('e10_') or Path(v).name=='e10-reference.py' for v in job['argv'])
        require(not e10_entry or job['experiment']=='E10','E10 cannot escape its host barrier')
        if job['experiment'] == 'E10':
            job['cpus'] = list(cores)
        elif 'cpus' not in job:
            count = job.get('cpu_count', 1)
            require(type(count) is int and 0 < count <= len(cores), 'invalid physical CPU count')
            if cursor + count > len(cores): cursor = 0
            job['cpus'] = cores[cursor:cursor+count]; cursor += count
        scope=job.get('measurement_scope','job')
        require(scope in ('job','complete-block'),'unknown measurement scope')
        require(scope!='complete-block' or job['phase']=='measurement' and job['experiment'] in ('E03','E06','E07','E08','E09'),
                'complete-block adapter requires a supported E03/E06/E07/E08/E09 measurement entry')
        inner=job.get('intra',{})
        require(isinstance(inner,dict) and not set(inner)-{'workers','measurement_workers','worker_memory_bytes',
                'timing_policy','qualifications','controls'},'unknown intra resource field')
        for name in ('workers','measurement_workers'):
            require(name not in inner or type(inner[name]) is int and 1<=inner[name]<=8,'intra workers must be 1..8')
        require('worker_memory_bytes' not in inner or type(inner['worker_memory_bytes']) is int and inner['worker_memory_bytes']>0,'invalid worker memory budget')
        require(inner.get('timing_policy','auto') in ('serial','auto','require-qualified'),'unknown inner timing policy')
        exclusive_preparation=job.get('exclusive_preparation',False)
        require(type(exclusive_preparation) is bool,'exclusive_preparation must be boolean')
        if exclusive_preparation:
            require(job['phase']=='measurement' and job['experiment'] in ('E03','E06','E07','E08','E09')
                    and inner.get('timing_policy')=='serial'
                    and isinstance(job.get('exclusive_preparation_reason'),str)
                    and job['exclusive_preparation_reason'].strip(),
                    'exclusive preparation requires a documented serial native measurement entry')
            require(not inner.get('controls') and not inner.get('qualifications')
                    and not any(job['id'] in group for group in result.get('cohorts',[]))
                    and not any(job['id'] in group['jobs'] for group in result.get('dynamic_cohorts',[])),
                    'exclusive preparation cannot participate in concurrency controls or qualifications')
        for name in ('qualifications','controls'):
            refs=inner.get(name,[])
            require(isinstance(refs,list) and all(isinstance(r,dict) and set(r)=={'path','sha256'}
                and Path(r['path']).is_absolute() and isinstance(r['sha256'],str) and len(r['sha256'])==64
                for r in refs),'inner proof/control needs an absolute path and SHA-256')
        require(job.get('environment',{}).get('TXPLANE_INTRA_MODE','normal')=='normal','calibration collections are not formal campaign jobs')
        require(type(job.get('memory_bytes')) is int and job['memory_bytes'] > 0, 'positive memory budget required')
        require(type(job.get('io_slots')) is int and job['io_slots'] > 0, 'positive I/O budget required')
        require(type(build_jobs(job)) is int and 1<=build_jobs(job)<=min(4,len(job['cpus'])),
                'compiler jobs exceed allocated CPUs or the current configuration limit of four')
        require(isinstance(job.get('compiler_targets', []), list), 'compiler target inventory required')
        # Claim mutable targets across every phase, including composite all entries.
        job['exclusive_resources'] = sorted(set(job.get('exclusive_resources', [])) |
            {'target:'+str(Path(p).resolve()) for p in job.get('compiler_targets', [])})
    if public_profile(result['profile']) == 'full':
        budget = result.get('resources', {})
        memory = budget.get('memory_bytes', int(available_memory()*.8))
        io = budget.get('io_slots', 1)
        require(type(memory) is int and 0 < memory <= available_memory(), 'memory budget exceeds available host RAM')
        require(type(io) is int and io > 0, 'positive host I/O budget required')
        require(all(j['memory_bytes'] <= memory and j['io_slots'] <= io for j in result['jobs']), 'job exceeds host budget')
        result['resources'] = dict(memory_bytes=memory, io_slots=io)
    return result


def host_topology(allowed):
    from performance_host import topology
    result = {cpu:topology(cpu) for cpu in allowed}
    for cpu, row in result.items():
        row['cache_domains'] = {p.name: {name:(p/name).read_text().strip()
            for name in ('level','type','shared_cpu_list')} for p in
            Path(f'/sys/devices/system/cpu/cpu{cpu}/cache').glob('index*')}
    return result


def binding(plan, host):
    """No Git key: bind commands, actual artifacts/inputs, protocol and host allocation."""
    inputs = plan.get('input_files', {})
    require(inputs, 'formal concurrency qualification needs explicit compiler/workload/protocol input files')
    for path, expected in inputs.items():
        require(sha(path) == expected, 'campaign input changed: '+path)
    return digest(dict(jobs=plan['jobs'], input_files=inputs, resources=plan['resources'], host=host,
                       cohorts=plan.get('cohorts', []), policy=policy()))


def qualified(plan, host):
    """Recompute every decision from the retained native summaries, never trust PASS."""
    path = plan.get('qualification')
    if not path: return Admission()
    record = json.loads(Path(path).read_text())
    from campaign_mixed import binding as mixed_binding, qualified as mixed_qualified
    version = record.get('schema')
    require(version in ('txplane.campaign-calibration.v1','txplane.campaign-calibration.v2'),
            'unknown concurrency qualification schema')
    expected = mixed_binding(plan,host) if version.endswith('.v2') else binding(plan,host)
    require(record['binding'] == expected, 'concurrency qualification belongs to different inputs/resources')
    require(record['policy'] == policy(), 'concurrency qualification policy changed')
    groups = []
    for cohort in record['cohorts']:
        require(cohort['jobs'] in plan.get('cohorts',[]), 'unregistered concurrent cohort')
        require(len(cohort['pairs'])==10, 'calibration must retain exactly ten preregistered pairs')
        values = {name:[] for name in cohort['jobs']}
        for pair in cohort['pairs']:
            intervals=[]
            observations=[]
            for name in values:
                measures = []
                for arm in ('serial','concurrent'):
                    sample = pair[arm][name]
                    require(sha(sample['path']) == sample['sha256'], 'changed calibration raw summary')
                    job = next(j for j in plan['jobs'] if j['id'] == name)
                    for kind in ('launch','exit'):
                        require(sha(sample[kind])==sample[kind+'_sha256'], 'changed calibration process evidence')
                    launch=json.loads(Path(sample['launch']).read_text())
                    ending=json.loads(Path(sample['exit']).read_text())
                    folder=Path(sample['launch']).parent
                    require(launch['argv']==[str(v).replace('{output}',str(folder)) for v in job['calibration']['argv']]
                            and launch['cpus']==job['cpus'] and ending['code']==0
                            and ending['finished_ns']>launch['started_ns'], 'calibration command/CPU/process differs')
                    if arm=='concurrent':
                        require(type(ending.get('observed_overlap_ns')) is int and ending.get('pid',0)>0,
                                'missing simultaneous live-process observation')
                        intervals.append((launch['started_ns'],ending['finished_ns']))
                        observations.append(ending['observed_overlap_ns'])
                    measures.append(observe(Path(sample['path']), job['calibration']))
                values[name].append((measures[1]/measures[0]-1)*100)
            require(max(a for a,b in intervals)<min(b for a,b in intervals), 'calibration processes did not overlap')
            require(len(set(observations))==1 and all(a<=observations[0]<b for a,b in intervals),
                    'concurrency observation is outside the original process intervals')
        decisions = [decide(paired(v,True,expected_blocks=10), policy()) for v in values.values()]
        if decisions and all(v['status'] == 'PASS' for v in decisions): groups.append(set(values))
    dynamic, decisions = mixed_qualified(plan,record) if version.endswith('.v2') else ([],[])
    return Admission(groups,dynamic,decisions)


def observe(path, spec):
    import math
    row = json.loads(Path(path).read_text())
    def field(parts):
        value = row
        for part in parts: value = value[int(part)] if isinstance(value,list) else value[part]
        return value
    require({'acceptance','artifact','input','window'} <= {c.get('role') for c in spec.get('checks',[])},
            'calibration must verify native acceptance, artifact, input and timing window')
    for check in spec['checks']:
        value=field(check['path'])
        if 'equals' in check:
            require(value==check['equals'],'calibration native acceptance/identity differs')
        else:
            require('minimum' in check and type(value) in (int,float) and math.isfinite(value)
                    and value>=check['minimum'],'calibration native work count differs')
    value = field(spec['metric'])
    require(type(value) in (int,float) and math.isfinite(value) and value > 0, 'invalid calibration metric')
    return value


def resource_fit(together, plan, physical):
    cores=[physical[c] for j in together for c in j['cpus']]
    claims=[r for j in together for r in j.get('exclusive_resources',[])]
    measured=[j for j in together if j['phase']=='measurement']
    io=sum(j['io_slots'] for j in together)
    if len(measured)==1 and measured[0].get('measurement_scope')=='complete-block':
        # The window gate excludes these I/O phases in time; memory remains live.
        io=max(measured[0]['io_slots'],sum(j['io_slots'] for j in together if j['phase']!='measurement'))
    return (len(cores)==len(set(cores)) and len(claims)==len(set(claims))
            and sum(j['memory_bytes'] for j in together)<=plan['resources']['memory_bytes']
            and io<=plan['resources']['io_slots'])


def select(candidates, active, plan, groups, physical, *, free_memory=None):
    """Admit ready sub-tasks, including joins, only for verified complete states."""
    from campaign_mixed import closed_states
    admission=groups if isinstance(groups,Admission) else Admission(list(groups))
    dynamic=closed_states(admission.dynamic,plan)
    free_memory=available_memory() if free_memory is None else free_memory
    if any(j['experiment']=='E10' or j.get('exclusive_preparation',False) for j in active):return []
    # Respect preregistered priority. Once E10 reaches the front, drain instead
    # of continually admitting later jobs into its exclusive slot.
    e10=next((j for j in candidates if j['experiment']=='E10' or j.get('exclusive_preparation',False)),None)
    if e10:
        before=candidates[:candidates.index(e10)]
        if not before:
            return [e10] if not active and resource_fit([e10],plan,physical) and e10['memory_bytes']<=free_memory else []
        candidates=before

    def fits(additions):
        return (sum(j['memory_bytes'] for j in additions)<=free_memory
                and resource_fit(active+additions,plan,physical))

    # Historical qualifications retain their original simultaneous-start scope.
    if not active:
        for first in candidates:
            if first['phase']!='measurement':continue
            for group in admission.simultaneous:
                found=[j for j in candidates if j['id'] in group]
                if first['id'] in group and len(found)==len(group) and fits(found):return found
            break
    chosen=[]
    for job in candidates:
        together=active+chosen+[job]
        names=frozenset(j['id'] for j in together)
        timing=any(j['phase']=='measurement' for j in together)
        if fits(chosen+[job]) and (not timing or len(together)==1 or names in dynamic):
            chosen.append(job)
    return chosen
