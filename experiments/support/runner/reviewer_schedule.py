"""Resource admission for the public native recipes. Timing estimates only order ready work."""
import csv
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
from statistics import median

from campaign_policy import Admission, available_memory, select
from intra_execution import physical_cpus

GIB = 1024**3
SHAREABLE = {'build', 'prepare', 'functional', 'postprocess'}


@dataclass
class Stage:
    name: str
    phase: str
    fresh: tuple = ()
    witness: Path = None
    replay: bool = False
    additions: Path = None
    steps: list = field(default_factory=list)
    requires: tuple = None  # None needs all preceding stages, including for export.


def cpu_limit():
    """The process affinity and the tightest ancestor cgroup quota both apply."""
    entry = next((s[3:] for s in Path('/proc/self/cgroup').read_text().splitlines() if s.startswith('0::')), '')
    root = Path('/sys/fs/cgroup')
    limits = []
    for folder in (root/entry.lstrip('/'), *(root/entry.lstrip('/')).parents):
        if not folder.is_relative_to(root):
            continue
        path = folder/'cpu.max'
        if path.is_file():
            quota, period = path.read_text().split()
            if quota != 'max':
                limits.append(max(1, int(quota)//int(period)))
    return min(limits, default=len(os.sched_getaffinity(0)))


def resources(anchor, serial):
    cpus = physical_cpus()
    anchor = cpus[0] if anchor is None else anchor
    if anchor not in os.sched_getaffinity(0):
        raise ValueError('--cpu is outside this process affinity')
    if anchor not in cpus:
        from performance_host import cpu_list
        try:
            siblings = cpu_list(Path(f'/sys/devices/system/cpu/cpu{anchor}/topology/thread_siblings_list').read_text().strip())
            cpus = [c for c in cpus if c not in siblings]
        except OSError:
            cpus = []  # Unidentified siblings cannot count as additional lanes.
    cpus = [anchor, *(c for c in cpus if c != anchor)][:cpu_limit()]
    # Reserve headroom and bucket the budget so ordinary free-memory jitter does
    # not change the plan. A small machine still has a single standalone lane.
    free = max(1, available_memory()*4//5)
    budget = min(64*GIB, 2**int(math.log2(free)))
    lanes = [cpus]
    if not serial and len(cpus) >= 4 and budget >= 16*GIB:
        lanes = [cpus[::2], cpus[1::2]]
    return dict(cpus=cpus, pools=lanes, memory_bytes=budget, io_slots=len(lanes), timing_cpu=anchor,
                serial=serial, timing_policy='serial' if serial else 'auto')


def history(root, profile, identity):
    """Prefer exact-host/profile local stages; archived successful cold builds give an initial order."""
    rows = {}
    sources = []
    # Frozen campaign tables may retain the original UTF-8 basename.
    archives = [path for path in (root/'experiments/publication').glob('*/timing/*.csv')
                if path.name == 'scheduled-subtasks.csv'
                or hashlib.sha256(path.name.encode()).hexdigest()
                == 'dfb3a9c76699e2f32979bc86502eb063f73ce1c900b85a06bf0f500eea25a767']
    for path in sorted(archives, key=lambda p: p.parent.parent.name.rsplit('-',1)[-1], reverse=True):
        try:
            with path.open() as fp:
                for row in csv.DictReader(fp):
                    if row.get('status') != 'EXECUTED' or ':job:' not in (row.get('id') or ''):
                        continue
                    try:
                        seconds = float(row['seconds'])
                    except (KeyError, TypeError, ValueError):
                        continue
                    if row.get('task') and seconds > 0 and math.isfinite(seconds):
                        rows.setdefault(row['task'], []).append(seconds)
        except (OSError, UnicodeError, csv.Error):
            rows.clear()
            continue
        if rows:
            sources.append(str(path.relative_to(root)))
            break
    # Build-only archived jobs also include lightweight admission/reuse commands.
    # Use the longest successful build as a cold-start priority, never as an ETA.
    costs = {k: max(v) if 'build' in k else median(v) for k, v in rows.items()}
    if 'e08-representatives' in costs:
        total = costs['e08-representatives']
        costs['e08-representative-build'] = total * .75
        costs['e08-representatives'] = total * .25
    for where, original, share in [('e07-g3-archive', 'e07-g3-verify', 1),
            ('e07-g4-build-off', 'e07-g4-build', .5), ('e07-g4-build-trace', 'e07-g4-build', .5),
            ('e10-standalone', 'e10-paper', 1)]:
        if original in costs:
            costs[where] = costs[original]*share
    loc = {}
    if profile == 'quick':
        costs = {k:v for k,v in costs.items() if 'build' in k}
    for path in sorted((root/'experiments/results/reviewer-work/history').glob('*.json'), reverse=True)[:32]:
        try:
            item = json.loads(path.read_text())
            if (not isinstance(item, dict) or item.get('identity') != identity
                    or not isinstance(item.get('seconds'), dict)):
                continue
            for name, seconds in item['seconds'].items():
                if type(seconds) in (int, float) and math.isfinite(seconds) and seconds > 0:
                    loc.setdefault(name, []).append(seconds)
        except (KeyError, ValueError, OSError):
            continue
    costs.update({k:median(v) for k,v in loc.items()})
    return costs, sources


def stage_seconds(run, step, costs):
    default = {'measurement': 300, 'build': 300, 'exclusive': 60}.get(step.phase, 5)
    return costs.get(run.target.lower()+'-'+step.name, default)


def priorities(run, costs):
    total = 0
    result = {}
    for step in reversed(run.stages):
        total += stage_seconds(run,step,costs)
        result[step.name] = total
    return result


def admit(ready, active, layout, *, memory=None):
    """Select disjoint jobs, retaining a whole host for composite or timed entries.

    ready is in downstream-cost order. A lane always belongs to one target.
    Resource-fit and timing exclusion use the same rules as a frozen campaign.
    """
    if not ready or any(job['exclusive_preparation'] for job in active):
        return []
    occupied = {c for job in active for c in job['cpus']}
    pools = [p for p in layout['pools'] if not occupied.intersection(p)]
    if not pools:
        return []
    # Drain a timing candidate only after useful parallel preparation. Never
    # start E10 until the other *selected* targets have become terminal.
    safe = [(r,s) for r,s in ready if s.phase in SHAREABLE]
    options = safe or ready[:1]
    if not safe and active:
        return []
    if not active and (not safe or len(safe) == 1):
        pools = [layout['cpus']]
    free = available_memory() if memory is None else memory
    candidates = []
    for (run, step), cpus in zip(options, pools):
        shared = step.phase in SHAREABLE
        budget = layout['memory_bytes'] // (len(layout['pools']) if cpus != layout['cpus'] else 1)
        # These are ceilings for nested worker allocation, not a demand for
        # every available byte. Under pressure run a narrower solo job.
        budget = min(budget, 32*GIB if step.phase in ('build','exclusive','measurement') else 8*GIB)
        if not active:
            budget = min(budget, max(1, free//len(pools)))
        slots = layout['io_slots'] if cpus == layout['cpus'] else 1
        inner_io = min(8, len(cpus))  # independent native block/worker cap
        candidates.append(dict(id=run.target+'/'+step.name, target=run.target, experiment=run.target.split('-')[0],
            phase=step.phase if shared else 'measurement', exclusive_preparation=not shared,
            cpus=cpus, memory_bytes=budget, io_slots=slots, native_io_slots=inner_io,
            build_jobs=min(4,len(cpus)), measurement_cpu=layout['timing_cpu'] if not shared else cpus[0]))
    return select(candidates, active, {'resources':layout, 'jobs':active+candidates}, Admission(), {c:c for c in layout['cpus']},
                  free_memory=free)
