"""E10 CPU partitions and independently replayable host receipts."""
import errno
import hashlib
import json
import os
from pathlib import Path
from contextlib import contextmanager
import subprocess

from e10_contract import require
from e10_resources import cpu_list
from e10_topology import ADAPTIVE, BOOST, native_limits

NAME = 'host25-performance-isolated-v1'
CG = Path('/sys/fs/cgroup')
GROUP = 'txplane-e10-benchmark'
SYS = Path('/sys/devices/system/cpu')
WQ = Path('/sys/devices/virtual/workqueue/cpumask')
SMALL = '1-20'
FULL = '32'
LAYOUT = {
    SMALL: dict(test=list(range(4, 24)), reserved=[*range(4, 24), *range(36, 56)],
                housekeeping=[*range(4), *range(24, 36), *range(56, 64)], frequency=[*range(4, 24), *range(36, 56)]),
    FULL: dict(test=list(range(32)), reserved=[*range(32), *range(36, 64)],
               housekeeping=list(range(32, 36)), frequency=list(range(64))),
}


def phase(cores, host=None):
    if host is None:
        return FULL if cores == 32 else SMALL
    return 'endpoint' if cores == len(host['physical']) else 'scaling'


def layouts(host):
    return LAYOUT if host is None else host['layout']


def online_cpus(host):
    return list(range(64)) if host is None else host['inventory']['online']


def boost_control(host):
    return 'cpufreq/boost' if host is None else host['inventory']['boost']


def limits(host, cpu):
    return ['performance', '1500000', '2500000'] if host is None else native_limits(host, cpu)


def cores_for(protocol, physical, count):
    host = protocol.get('host')
    if protocol.get('host_policy') == ADAPTIVE:
        require(host and physical == host['physical'], 'frozen physical CPU selection differs')
    elif protocol.get('host_policy') == NAME:
        require(physical == list(range(32)), 'historical CPU numbering unavailable')
    else:
        return physical[:count]
    selected = layouts(host)[phase(count, host)]['test'][:count]
    require(len(selected) == count, 'CPU count exceeds phase capacity')
    return selected


def mask(cpus):
    return sum(1 << cpu for cpu in cpus)


def unmask(value):
    return int(value.replace(',', ''), 16)


def read(path):
    return path.read_text().strip()


def route_digest(routes):
    return hashlib.sha256(json.dumps(routes, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def verify_stable_restore(restore):
    evidence = restore.get('irq_routes') or {}
    reads = evidence.get('reads', [])
    interval = evidence.get('interval_seconds')
    require(evidence.get('verified') is True and type(interval) is int and interval > 0
            and len(reads) >= 2 and not evidence['differences'] and not evidence['write_errors'],
            'stable IRQ affinity readback missing')
    expected = route_digest(restore['original']['requested_routes'])
    previous = -1
    since = None
    for elapsed, snapshot in reads:
        require(type(elapsed) is int and elapsed > previous, 'IRQ readback clock did not advance')
        previous = elapsed
        if snapshot != expected:
            since = None
        elif since is None:
            since = elapsed
    require(since is not None and previous - since >= interval * 1_000_000_000,
            'IRQ readbacks did not match for a complete irqbalance interval')


def device_interrupts(online):
    lines = read(Path('/proc/interrupts')).splitlines()
    require(lines and lines[0].split() == [f'CPU{i}' for i in online], 'IRQ CPU topology differs')
    for line in lines[1:]:
        irq, colon, values = line.partition(':')
        if colon and irq.strip().isdecimal():
            counters = list(map(int, values.split()[:len(online)]))
            require(len(counters) == len(online), 'incomplete device interrupt counters')
            yield irq.strip(), counters


def observation(stage, host=None):
    layout = layouts(host)[stage]
    online = online_cpus(host)
    counters = [0] * len(online)
    for _, row in device_interrupts(online):
        counters = [a + b for a, b in zip(counters, row)]
    policy = {}
    for cpu in layout['frequency']:
        freq = SYS / ('cpu%d/cpufreq' % cpu)
        policy[str(cpu)] = [read(freq / field) for field in
                            ('scaling_governor', 'scaling_min_freq', 'scaling_max_freq')]
    group = CG / GROUP
    return dict(governors=policy, boost=read(SYS/boost_control(host)) if boost_control(host) else None,
                online=cpu_list(read(SYS/'online')), partition=read(group/'cpuset.cpus.partition'),
                reserved=cpu_list(read(group/'cpuset.cpus.effective')),
                housekeeping=cpu_list(read(CG/'cpuset.cpus.effective')),
                sampler=sorted(os.sched_getaffinity(0)), workqueue=read(WQ),
                device_irq_counts=counters)


def verify_observation(stage, data, host=None):
    layout = layouts(host)[stage]
    require(data['online'] == online_cpus(host) and data['partition'] == 'root'
            and data['reserved'] == layout['reserved'] and data['housekeeping'] == layout['housekeeping'],
            'exclusive test/housekeeping partitions differ')
    require(bool(data['sampler']) and set(data['sampler']) <= set(layout['housekeeping']),
            'sampling observer overlaps the test partition')
    require(data['boost'] == BOOST.get(boost_control(host)) and data['governors'] == {
        str(cpu): limits(host, cpu) for cpu in layout['frequency']},
        'required performance governor / native P-state limits / boost missing')
    require(unmask(data['workqueue']) == mask(layout['housekeeping']), 'unbound workqueue escaped housekeeping')
    require(len(data['device_irq_counts']) == len(online_cpus(host)) and all(type(x) is int and x >= 0 for x in data['device_irq_counts']),
            'device IRQ counts unavailable')


def verify_routes(stage, routing, host=None):
    layout = layouts(host)[stage]
    require(unmask(routing['irqbalance_banned']) & mask(layout['reserved']) == mask(layout['reserved']),
            'irqbalance can move device IRQs onto the test partition')
    require(routing['routes'] and set(routing['immutable']) < set(routing['routes'])
            and all(reason in (errno.EIO, errno.EINVAL, errno.EPERM, errno.EACCES)
                    for reason in routing['immutable'].values()), 'IRQ routes or native refusal reasons missing')
    pending = set()
    for irq, row in routing['routes'].items():
        if irq not in routing['immutable']:
            require(bool(row['requested']) and set(cpu_list(row['requested'])) <= set(layout['housekeeping']),
                    'movable device IRQ requested outside housekeeping')
            if row['effective'] and set(cpu_list(row['effective'])) - set(layout['housekeeping']):
                # Some idle MSI lines keep the old effective CPU until the next
                # delivery, even after the kernel accepted the new requested mask.
                pending.add(irq)
    require(set(routing.get('pending_effective', [])) == pending and
            all(type(routing.get('delivered_to_reserved', {}).get(i)) is int for i in pending),
            'pending IRQ destination lacks an explicit delivery counter')


def verify_route_interval(stage, first, last, host=None):
    verify_routes(stage, first, host)
    verify_routes(stage, last, host)
    for irq in set(first.get('pending_effective', [])) | set(last.get('pending_effective', [])):
        before = first.get('delivered_to_reserved', {}).get(irq)
        after = last.get('delivered_to_reserved', {}).get(irq)
        require(before is not None and before == after,
                'pending effective IRQ delivered to reserved CPUs: ' + irq)


def verify_sample_host(protocol, cell, raw_dir, process, pool):
    if protocol.get('host_policy') not in (NAME, ADAPTIVE):
        return
    data = json.loads((raw_dir/'isolation.json').read_text())
    host = protocol.get('host')
    stage = phase(cell['cores'], host)
    require(data['stage'] == stage and data['host_policy'] == protocol['host_policy'], 'sample CPU partition identity differs')
    for key in ('before', 'after'):
        verify_observation(stage, data[key], host)
    require(all(b >= a for a, b in zip(data['before']['device_irq_counts'], data['after']['device_irq_counts'])),
            'device IRQ counter reversed')
    require(data['attachment']['pid'] == process['pid']
            and data['attachment']['start_ticks'] == process['start_ticks']
            and data['attachment']['cgroup'] == '/'+GROUP, 'native process partition identity differs')
    require(pool['sampler_affinity'] == data['before']['sampler'], 'external observer affinity differs')
    for sample in pool['samples']:
        for proc in sample['processes']:
            require(proc['cgroup'] == '/'+GROUP, 'execution process escaped exclusive partition')


class Controller:
    def __init__(self, directory, lease, protocol):
        from e10_host_access import command
        self.host = protocol.get('host')
        self.name = protocol['host_policy']
        from performance_host import lock_paths
        self.directory = directory
        self.stage = None
        self.receipts = []
        self.process = subprocess.Popen(command('serve', str(os.getpid()), *map(str, lease), *map(str, lock_paths())),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def request(self, action, **args):
        self.process.stdin.write(json.dumps(dict(action=action, **args)) + '\n')
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        require(line, 'privileged control ended; inspect host-control log and recovery journal')
        result = json.loads(line)
        if not result.get('ok'):
            (self.directory/'host-control-error.json').write_text(json.dumps(result,indent=2)+'\n')
            raise ValueError('E10 host control: ' + str(result.get('error')))
        return result['value']

    def select(self, stage):
        if stage != self.stage:
            self.leave()
            data = self.request('enter', stage=stage, inventory_digest=route_digest(self.host) if self.host else None)
            self.receipts.append(dict(stage=stage, before=data))
            self.stage = stage
            self.save()
            verify_routes(stage, data['routing'], self.host)

    def leave(self):
        if self.stage is not None:
            saved = self.receipts[-1]
            try:
                saved['end'] = self.request('inspect')
            finally:
                saved['restore'] = self.request('leave')
                self.stage = None
                self.save()
            verify_route_interval(saved['stage'], saved['before']['routing'], saved['end'], self.host)
            require(saved['restore']['verified'], 'host restoration verification failed: '
                    + '; '.join(saved['restore']['errors']))

    def save(self):
        (self.directory/'host-phases.json').write_text(json.dumps(self.receipts, indent=2)+'\n')


@contextmanager
def controlled(out, protocol, lease):
    require(protocol.get('host_policy') in (NAME, ADAPTIVE),
            'new E10 sampling requires performance, boost and CPU/IRQ isolation')
    from performance_host import exclusive
    with exclusive(lease=lease):
        controller = Controller(out, lease, protocol)
    try:
        yield controller
    finally:
        try:
            controller.leave()
        finally:
            controller.process.stdin.close()
            # On EOF the guardian may still be completing a bounded recovery
            # across several daemon scans. Keep the lease until it exits.
            controller.process.wait()
            require(controller.process.returncode == 0, 'host guardian failed to restore')


def verify_phases(protocol, out):
    if protocol.get('host_policy') not in (NAME, ADAPTIVE):
        return
    cells = {c['id']: c for c in protocol['cells']}
    expected = []
    for job in protocol['jobs']:
        name = phase(cells[job['cell']]['cores'], protocol.get('host'))
        if not expected or name != expected[-1]:
            expected.append(name)
    data = json.loads((out/'host-phases.json').read_text())
    require([r['stage'] for r in data] == expected, 'host phase chronology differs')
    for row in data:
        leases = row['before']['leases']
        require(len(leases) == 2 and [Path(r['path']).name for r in leases] == ['activity.lock','opt004-performance.lock']
                and all(r['exclusive_flock'] and r['inode'] > 0 for r in leases), 'shared host activity lease evidence missing')
        verify_route_interval(row['stage'], row['before']['routing'], row['end'], protocol.get('host'))
        restore = row['restore']
        require(restore['verified'] and not restore['errors']
                and restore['original'] == restore['readback'], 'host settings restoration not reproduced')
        if 'irq_restore' in protocol:
            verify_stable_restore(restore)
