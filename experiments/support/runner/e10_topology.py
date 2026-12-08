"""Discover and freeze the Linux CPU inventory used by a native E10 run."""
import os
from pathlib import Path

from e10_contract import CORES, require
from e10_resources import cpu_list

ADAPTIVE = 'native-performance-isolated-v1'
SYS = Path('/sys/devices/system/cpu')
BOOST = {'cpufreq/boost': '1', 'intel_pstate/no_turbo': '0'}


def scaling_points(maximum):
    """Keep the reference five interior budgets in proportion to the usable endpoint."""
    require(type(maximum) is int and maximum > 0, 'invalid physical-core budget')
    if maximum <= len(CORES):
        return list(range(1, maximum + 1))
    interior = []
    for ordinal, reference in enumerate(CORES[1:-1], 1):
        # Integer round-half-up; leave room on each side for distinct points.
        target = (reference * maximum + CORES[-1] // 2) // CORES[-1]
        lower = interior[-1] + 1 if interior else 2
        upper = maximum - (len(CORES) - 1 - ordinal)
        interior.append(max(lower, min(target, upper)))
    # The registered contention and alternate-worker controls use the 8-core
    # scaling cell as their baseline when the host can provide it.
    if maximum > 8 and 8 not in interior:
        nearest = min(range(len(interior)), key=lambda i: abs(interior[i] - 8))
        interior[nearest] = 8
    return [1, *interior, maximum]


def profile(inventory):
    """Derive both partitions from recorded facts; this also works during offline replay."""
    online, allowed = inventory['online'], inventory['allowed']
    require(online and online == sorted(set(online)) and all(type(i) is int and i >= 0 for i in online)
            and allowed and allowed == sorted(set(allowed)) and set(allowed) <= set(online),
            'invalid online CPUs or caller affinity')
    eligible = set(allowed)
    seen = []
    candidates = []
    for node, groups in inventory['nodes'].items():
        cores = []
        for siblings in groups:
            require(siblings and siblings == sorted(set(siblings)), 'invalid SMT siblings')
            seen.extend(siblings)
            usable = eligible.intersection(siblings)
            if usable:
                cores.append((min(usable), siblings))
        if cores:
            candidates.append((-len(cores), int(node), sorted(cores)))
    require(sorted(seen) == online, 'NUMA/SMT groups do not partition the online CPUs')
    # Fill one NUMA node before using the next. On a multi-node machine the
    # endpoint can use all eligible cores; smaller points retain locality.
    ranked = [(node, cpu, siblings) for _, node, group in sorted(candidates) for cpu, siblings in group]
    # The production ParallelTransactionRunner accepts at most 256 workers.
    cores = ranked[:256]
    selected = {i for _, _, siblings in cores for i in siblings}
    spare = eligible - selected
    if not spare:
        secondary = [min(eligible.intersection(siblings) - {cpu}) for _, cpu, siblings in cores
                     if eligible.intersection(siblings) - {cpu}]
        if secondary:
            spare = set(secondary[:max(1, len(cores) // 8)])
        else:
            require(len(cores) != CORES[-1],
                    'the 32-core reference point requires a separate eligible housekeeping CPU or SMT sibling')
            require(len(cores) > 1, 'no separate CPU for housekeeping within the caller affinity')
            cores.pop()
    physical = [cpu for _, cpu, _ in cores]
    points = scaling_points(len(physical))
    policies = inventory['frequency']
    require(set(policies) == {str(c) for c in online} and inventory['boost'] in (None, *BOOST),
            'invalid CPU frequency inventory')
    for spec in policies.values():
        if spec is not None:
            require(isinstance(spec['driver'], str) and bool(spec['driver'])
                    and 0 < int(spec['min_khz']) <= int(spec['max_khz'])
                    and type(spec['performance']) is bool, 'invalid native frequency capability')

    def layout(group, keep=()):
        siblings = {i for _, _, ids in group for i in ids}
        reserved = siblings.difference(keep)
        background = sorted(set(online) - reserved)
        require(bool(eligible.intersection(background)), 'observer has no eligible housekeeping CPU')
        return dict(test=[cpu for _, cpu, _ in group], reserved=sorted(reserved),
                    housekeeping=background, frequency=sorted(siblings))

    layouts = {'endpoint': layout(cores, spare)}
    if len(points) > 1:
        size = points[-2]
        offset = min(len(cores) - size, max(1, len(cores) // 8))
        layouts['scaling'] = layout(cores[offset:offset + size])
    return dict(inventory=inventory, numa_nodes=sorted({node for node, _, _ in cores}),
                available_physical=len(ranked), physical=physical, points=points, layout=layouts)


def discover(*, sysfs=SYS, allowed=None):
    def read(path):
        return path.read_text().strip()

    online = cpu_list(read(sysfs/'online'))
    allowed = sorted(os.sched_getaffinity(0) if allowed is None else allowed)
    nodes, frequency = {}, {}
    for cpu in online:
        base = sysfs/f'cpu{cpu}'
        siblings = sorted(set(cpu_list(read(base/'topology/thread_siblings_list'))) & set(online))
        require(cpu in siblings, f'missing SMT identity for CPU {cpu}')
        node_ids = [int(p.name[4:]) for p in base.glob('node[0-9]*')]
        require(len(node_ids) <= 1, f'ambiguous NUMA identity for CPU {cpu}')
        node = str(node_ids[0] if node_ids else 0)
        groups = nodes.setdefault(node, [])
        if siblings not in groups:
            groups.append(siblings)
        freq = base/'cpufreq'
        frequency[str(cpu)] = None
        if (freq/'scaling_driver').is_file():
            frequency[str(cpu)] = dict(driver=read(freq/'scaling_driver'), min_khz=read(freq/'cpuinfo_min_freq'),
                max_khz=read(freq/'cpuinfo_max_freq'), performance='performance' in read(freq/'scaling_available_governors').split())
    boost = next((name for name in BOOST if (sysfs/name).is_file()), None)
    return profile(dict(online=online, allowed=allowed, nodes=nodes, frequency=frequency, boost=boost))


def native_limits(host, cpu):
    freq = host['inventory']['frequency'][str(cpu)]
    require(freq and freq['performance'], f'CPU {cpu} does not expose a performance governor and native frequency bounds')
    return ['performance', freq['min_khz'], freq['max_khz']]
