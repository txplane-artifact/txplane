"""Freeze one job's effective inner resources in the executable campaign plan.

Resource recommendations and capability inventories are never execution inputs.
Both the coordinator's table and the inner workers consume this contract.
"""
import copy
import json
import os
from experiment_profile import public_profile
from pathlib import Path

from campaign_policy import build_jobs, digest, require, sha
from component_reuse import write
from domain_execution import discover_topology, validate_topology

SCHEMA = 'txplane.campaign-intra.v1'
POLICIES = ('serial', 'auto', 'require-qualified')
GIB = 1024**3


def contract(job, host):
    cpus = list(job['cpus'])
    inner = job.get('intra', {})
    jobs = build_jobs(job)
    workers = min(8, inner.get('workers', 8))
    build_memory = inner.get('worker_memory_bytes', 8*GIB)
    other_memory = inner.get('worker_memory_bytes', 4*GIB)
    builds = min(workers, max(1, len(cpus)//jobs), max(1, job['memory_bytes']//build_memory))
    functions = min(workers, len(cpus), max(1, job['memory_bytes']//other_memory))
    if job['experiment'] in ('E02','E04'):
        functions = min(4, functions)  # Existing native worker protocols.
    requested = min(8, inner.get('measurement_workers', 8), job['io_slots'],
                    max(1, job['memory_bytes']//other_memory))
    anchor = job.get('measurement_cpu', cpus[0])
    lanes = discover_topology(requested, affinity=cpus)
    if lanes['fallback_reason'] is None:
        rows = {r['cpu']: r for r in lanes['topology']}
        lanes['cpus'] = ([anchor] + [c for c in lanes['cpus']
            if not set(rows[c]['llc_cpus']) & set(rows[anchor]['llc_cpus'])])[:requested]
        lanes['workers'] = len(lanes['cpus'])
    else:
        lanes['cpus'] = [anchor]
    validate_topology(lanes)
    timing = inner.get('timing_policy', 'auto')
    if job['experiment'] == 'E10':
        builds = functions = 1
        timing = 'serial'  # Only the common inner scheduler; native E10 is unchanged.
    value = dict(schema=SCHEMA, job_id=job['id'], cpus=cpus, anchor=anchor,
        build_jobs=jobs, build_pools=[cpus[i*jobs:(i+1)*jobs] for i in range(builds)],
        functional_pools=[[c] for c in cpus[:functions]], measurement_topology=lanes,
        timing_policy=timing, memory_bytes=job['memory_bytes'], io_slots=job['io_slots'],
        host_identity=digest({str(c): host[c] for c in cpus}),
        limits=dict(workers=inner.get('workers',8), measurement_workers=inner.get('measurement_workers',8),
                    build_worker_memory_bytes=build_memory, functional_worker_memory_bytes=other_memory))
    value['sha256'] = digest(value)
    return value


def freeze(plan, host):
    result = copy.deepcopy(plan)
    if public_profile(result['profile']) != 'full':
        return result
    for job in result['jobs']:
        frozen = contract(job, host)
        require('intra_execution' not in job or job['intra_execution'] == frozen,
                'frozen inner resources/host changed: '+job['id'])
        job['intra_execution'] = frozen
    return result


def inherited():
    raw = os.environ.get('TXPLANE_INTRA_CONTRACT')
    if not raw:
        return None
    value = json.loads(raw)
    require(value['schema'] == SCHEMA and value['sha256'] == digest({k:v for k,v in value.items() if k!='sha256'}),
            'inner execution contract changed')
    allowed = os.sched_getaffinity(0)
    # A nested worker may be restricted further, never expanded beyond its job.
    require(allowed <= set(value['cpus']), 'inner CPU affinity escaped the campaign plan')
    if not os.environ.get('TXPLANE_INTRA_CHILD'):
        require(allowed == set(value['cpus']), 'job affinity differs from frozen campaign allocation')
    return value


def check_proofs(plan):
    """Replay sealed originals before/after work; native scopes match at sampling."""
    from intra_qualification import admission
    for job in plan['jobs']:
        for ref in job.get('intra', {}).get('qualifications', []):
            path = Path(ref['path'])
            require(sha(path) == ref['sha256'], 'inner qualification reference changed: '+job['id'])
            saved = json.loads(path.read_text())
            require(saved.get('schedules'), 'empty inner qualification')
            for entry in saved['schedules']:
                admission(path, entry['identity'])


def observations(folder):
    result = []
    for path in sorted((Path(folder)/'intra-status').glob('*.json')):
        result.append(json.loads(path.read_text()))
    return result


def publish(name, phase, cpus, state, *, decision=None):
    directory = os.environ.get('TXPLANE_INTRA_STATUS')
    if not directory or os.environ.get('TXPLANE_INTRA_CHILD'):
        return
    path = Path(directory)/(digest(name)[:16]+'.json')
    value = dict(name=name, phase=phase, cpus=cpus, workers=len(cpus), state=state,
                 decision=decision, authority=json.loads(os.environ.get('TXPLANE_SCHEDULE_AUTHORITY','null')))
    temp = path.with_suffix('.new')
    write(temp, value)
    temp.replace(path)


def status(job):
    inner = job.get('intra', {})
    frozen = job.get('intra_execution')
    if not frozen:
        return 'LEGACY_UNFROZEN'
    if job['experiment'] == 'E10':
        return 'E10_NATIVE_EXCLUSIVE'
    if job['phase'] != 'measurement':
        return 'NON_TIMING_PARALLEL'
    if frozen['timing_policy'] == 'serial':
        return 'EXPLICIT_SERIAL'
    if inner.get('qualifications'):
        return 'PROOF_ATTACHED_NATIVE_MATCH_PENDING'
    return 'NEEDS_NATIVE_QUALIFICATION' if frozen['timing_policy']=='require-qualified' else 'AUTO_SERIAL_WITHOUT_PROOF'
