#!/usr/bin/python3 -IB
"""Privileged, short-lived Linux host control for E10 CPU partitions.

The sampler owns the activity lease. The guardian tracks its pipe, keeps a
root-owned rollback journal and never executes the native benchmark as root.
"""
import errno
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e10_host_policy import (CG, GROUP, LAYOUT, SYS, WQ, boost_control, cpu_list, device_interrupts,
                             layouts, limits, mask, online_cpus, phase, read, route_digest, unmask)
from e10_topology import BOOST, discover

JOURNAL = Path('/run/txplane-e10-host-rollback.json')
BENCH = CG / GROUP
FREQ = ('scaling_governor', 'scaling_min_freq', 'scaling_max_freq')


def expect(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def put(path, value):
    with path.open('w') as stream:
        stream.write(str(value) + '\n')


def change(path, value):
    if read(path) != value:
        put(path, value)


def hexmask(number):
    words = max(1, (number.bit_length() + 31) // 32)
    return ','.join(f'{(number >> (32 * i)) & 0xffffffff:08x}' for i in reversed(range(words)))


def irqbalance(command):
    sockets = list(Path('/run/irqbalance').glob('irqbalance*.sock'))
    expect(len(sockets) == 1, 'start irqbalance with its management socket before E10')
    path = sockets[0]
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(35)
        client.connect(str(path))
        client.sendall(command.encode())
        if command == 'setup':
            return client.recv(32768).decode().strip('\0\n ')


def banned():
    fields = irqbalance('setup').split()
    return fields[fields.index('BANNED')+1]


def ban(number, *, restore_default=False):
    # irqbalance 1.8 accepts a *CPU list* on its management socket and
    # reports a hexadecimal bitmap on 'setup'. It applies changes at rescan.
    fields = irqbalance('setup').split()
    interval = int(fields[1])
    expect(interval > 0, 'invalid irqbalance scan interval')
    initial = unmask(fields[fields.index('BANNED')+1])
    if restore_default or initial != number:
        indices = ','.join(str(i) for i in range(number.bit_length()) if number & (1 << i))
        irqbalance('settings cpus ' + (indices + ' ' if indices else 'NULL '))
        for _ in range((interval + 3) * 10):
            if unmask(banned()) == number:
                break
            time.sleep(.1)
    expect(unmask(banned()) == number, 'irqbalance CPU-ban readback differs')
    return interval


def routes():
    return {p.parent.name: dict(requested=read(p), effective=read(p.with_name('effective_affinity_list')))
            for p in Path('/proc/irq').glob('[0-9]*/smp_affinity_list')}


def requested_routes():
    return {p.parent.name:read(p) for p in Path('/proc/irq').glob('[0-9]*/smp_affinity_list')}


def policy(cpu):
    return SYS / ('cpu%d/cpufreq' % cpu)


def capture(stage, host=None):
    layout = layouts(host)[stage]
    return dict(policies={str(c): [read(policy(c)/name) for name in FREQ] for c in layout['frequency']},
                boost=read(SYS/boost_control(host)) if boost_control(host) else None, workqueue=unmask(read(WQ)),
                irqbalance=unmask(banned()), requested_routes=requested_routes(),
                parent=read(CG/'cpuset.cpus.effective'), online=read(SYS/'online'),
                group_absent=not BENCH.exists())


def set_freq(cpu, fields):
    governor, lo, hi = fields
    base = policy(cpu)
    # Respect the kernel min<=max invariant while changing an existing range.
    if int(lo) > int(read(base/'scaling_max_freq')):
        change(base/'scaling_max_freq', hi)
    change(base/'scaling_min_freq', lo)
    change(base/'scaling_max_freq', hi)
    change(base/'scaling_governor', governor)


def frequency_probe(stage, cores, host=None):
    # PMU access on host25 requires privilege. Only the perf counter reader
    # retains this privilege; the scalar workers run with the sampler's UID.
    points = host['points'] if host else (1, 4, 8, 12, 16, 20, 32)
    expect(type(cores) is int and cores in points and phase(cores, host) == stage,
           'frequency probe outside selected partition')
    cpus = layouts(host)[stage]['test'][:cores]
    uid, gid = str(int(os.environ['SUDO_UID'])), str(int(os.environ['SUDO_GID']))
    expect(int(uid) > 0, 'scalar probe requires the original unprivileged user')
    args = ['/usr/bin/perf','stat','--no-big-num','-x',';','-e','cycles,task-clock','--',
            '/usr/bin/setpriv','--reuid',uid,'--regid',gid,'--clear-groups','--no-new-privs',
            '/usr/bin/python3','-IB',str(Path(__file__).with_name('e10_frequency_probe.py')),
            ','.join(map(str,cpus))]
    def place_counter():
        put(BENCH/'cgroup.procs',str(os.getpid()))
        os.sched_setaffinity(0,cpus)
    run = subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=30,
                         preexec_fn=place_counter,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
    expect(run.returncode == 0,'frequency probe failed: '+run.stderr[-500:])
    return dict(cpus=cpus,argv=args,perf_stat=run.stderr,workers=json.loads(run.stdout),
                scope='five-second scalar probe; process counters include worker startup and teardown')


def get_route_evidence(stage, immutable, host=None):
    layout = layouts(host)[stage]
    result = routes()
    online = online_cpus(host)
    indices = [index for index, cpu in enumerate(online) if cpu in layout['reserved']]
    deliveries = {irq: sum(counters[i] for i in indices) for irq, counters in device_interrupts(online)}
    pending = [irq for irq, row in result.items() if irq not in immutable and row['effective']
               and set(cpu_list(row['effective'])) - set(layout['housekeeping'])]
    return dict(irqbalance_banned=banned(), routes=result, immutable=immutable,
                pending_effective=sorted(pending), delivered_to_reserved=deliveries)


def enter(state):
    stage = state['stage']
    host = state.get('host')
    layout = layouts(host)[stage]
    reserved = layout['reserved']
    background = layout['housekeeping']
    BENCH.mkdir()
    put(BENCH/'cpuset.mems', read(CG/'cpuset.mems.effective'))
    put(BENCH/'cpuset.cpus', ','.join(map(str, reserved)))
    put(BENCH/'cpuset.cpus.partition', 'root')
    expect(read(BENCH/'cpuset.cpus.partition') == 'root' and
           cpu_list(read(CG/'cpuset.cpus.effective')) == background, 'exclusive cpuset could not be installed')
    if boost_control(host):
        change(SYS/boost_control(host), BOOST[boost_control(host)])
    for c in layout['frequency']:
        set_freq(c, limits(host, c))
    put(WQ, hexmask(mask(background)))
    ban(state['original']['irqbalance'] | mask(reserved))
    immutable = {}
    target = ','.join(map(str, background))
    for irq, row in routes().items():
        if row['requested'] and set(cpu_list(row['requested'])) <= set(background):
            continue
        try:
            put(Path('/proc/irq')/irq/'smp_affinity_list', target)
        except OSError as error:
            if error.errno not in (errno.EIO, errno.EINVAL, errno.EPERM, errno.EACCES):
                raise
            immutable[irq] = error.errno
    return immutable


def restore_routes(expected, interval):
    # The socket acknowledges the CPU mask before the daemon finishes assigning
    # IRQs. Require matching reads spanning a scan after the last correction.
    started = time.monotonic_ns()
    interval_ns = interval * 1_000_000_000
    deadline = started + 3 * (interval_ns + 1_000_000_000)
    stable_since = None
    repairs = {}
    errors = {}
    reads = []
    while True:
        actual = requested_routes()
        now = time.monotonic_ns()
        reads.append([now - started, route_digest(actual)])
        changed = {irq:dict(expected=expected.get(irq), actual=actual.get(irq))
                   for irq in expected.keys() | actual.keys() if expected.get(irq) != actual.get(irq)}
        if changed:
            stable_since = None
        elif stable_since is None:
            stable_since = now
        stable = stable_since is not None and now - stable_since >= interval_ns
        if stable or now >= deadline:
            return dict(interval_seconds=interval, reads=reads, repairs=repairs, differences=changed,
                        write_errors={k:v for k,v in errors.items() if k in changed}, verified=stable)
        for irq in changed.keys() & expected.keys() & actual.keys():
            try:
                put(Path('/proc/irq')/irq/'smp_affinity_list', expected[irq])
                repairs[irq] = repairs.get(irq, 0) + 1
                errors.pop(irq, None)
            except OSError as error:
                errors[irq] = str(error)
        time.sleep(min(.5, max(0, deadline-time.monotonic_ns()) / 1_000_000_000))


def restore(state):
    original = state['original']
    errors = []
    def attempt(fn, *args):
        try:
            return fn(*args)
        except Exception as error:
            errors.append(repr(error))
    # If the sampler died mid-command, return its own remaining native processes
    # to the original session before removing the dedicated partition.
    if BENCH.is_dir():
        attempt(change, BENCH/'cpuset.cpus.partition', 'member')
        for pid in read(BENCH/'cgroup.procs').split():
            try:
                put(CG/state['origin_group'].lstrip('/')/'cgroup.procs', pid)
            except ProcessLookupError:
                pass
            except OSError as error:
                errors.append(repr(error))
        attempt(BENCH.rmdir)
    for cpu, fields in original['policies'].items():
        attempt(set_freq, int(cpu), fields)
    host = state.get('host')
    if boost_control(host):
        attempt(change, SYS/boost_control(host), original['boost'])
    if unmask(read(WQ)) != original['workqueue']:
        attempt(put, WQ, hexmask(original['workqueue']))
    interval = attempt(lambda: ban(original['irqbalance'],restore_default=True))
    # Even after a socket error, try to put the original routes back. The error
    # keeps the recovery journal and prevents the next partition from starting.
    routing = attempt(restore_routes, original['requested_routes'], interval or 1)
    if routing and not routing['verified']:
        errors.append('IRQ affinities did not stabilize: ' + json.dumps(
            dict(differences=routing['differences'], write_errors=routing['write_errors']), sort_keys=True))
    actual = attempt(capture, state['stage'], host)
    if actual is not None and original != actual:
        errors.append('restored readback differs in ' + ','.join(k for k in original if original[k] != actual[k]))
    return dict(original=original, readback=actual, irq_routes=routing, errors=errors, verified=not errors)


def preflight(stage, host=None):
    expect(not JOURNAL.exists(), 'unfinished E10 host recovery: ' + str(JOURNAL))
    layout = layouts(host)[stage]
    online = online_cpus(host)
    expect(not BENCH.exists() and cpu_list(read(CG/'cpuset.cpus.effective')) == online,
           'exclusive host access requires all online CPUs in the root cgroup')
    expect('cpuset' in read(CG/'cgroup.subtree_control').split(), 'enable the cgroup v2 cpuset controller at the root')
    expect(cpu_list(read(SYS/'online')) == online, 'online CPU set changed')
    for cpu in layout['frequency']:
        fields = limits(host, cpu)
        base = policy(cpu)
        expect(read(base/'cpuinfo_min_freq') == fields[1] and read(base/'cpuinfo_max_freq') == fields[2]
               and fields[0] in read(base/'scaling_available_governors').split(), 'native CPU frequency capabilities differ')
    if host is None:
        native = discover()
        expect(native['physical'] == list(range(32)) and native['layout']['scaling'] == LAYOUT['1-20']
               and native['layout']['endpoint'] == LAYOUT['32'] and boost_control(native) == boost_control(None)
               and all(native['inventory']['frequency'][str(c)]['driver'] == 'acpi-cpufreq' for c in online),
               'historical reference CPU policy unavailable')
    expect(any(True for _ in device_interrupts(online)), 'E10 requires readable per-CPU device IRQ counters')
    return capture(stage, host)


def attach(pid, parent):
    proc = Path('/proc') / str(pid)
    stat = read(proc/'stat').rsplit(')', 1)[1].split()
    expect(int(stat[1]) == parent and proc.stat().st_uid == int(os.environ['SUDO_UID']), 'unrelated benchmark process')
    put(BENCH/'cgroup.procs', str(pid))
    group = read(proc/'cgroup').split('0::')[-1]
    expect(group == '/'+GROUP, 'native cgroup membership readback failed')
    return dict(pid=pid, start_ticks=int(stat[19]), cgroup=group)


def shared_leases(parent, descriptors, paths):
    evidence = []
    for fd, path, name in zip(descriptors, paths, ('activity.lock', 'opt004-performance.lock')):
        target = Path(path)
        reference = Path('/proc',str(parent),'fd',str(int(fd)))
        expect(target.is_absolute() and target.name == name and not target.is_symlink()
               and target.is_file() and reference.samefile(target), 'registered activity lock identity differs')
        info = read(Path('/proc',str(parent),'fdinfo',str(int(fd)))).splitlines()
        held = any(line.startswith('lock:') and {'FLOCK','WRITE'} <= set(line.split()) for line in info)
        expect(held, 'host sampler does not hold both exclusive leases')
        evidence.append(dict(path=str(target), inode=target.stat().st_ino, exclusive_flock=held))
    return evidence


def guardian(parent, descriptors, paths):
    expect(Path('/proc',str(parent)).stat().st_uid == int(os.environ['SUDO_UID']), 'sampler owner differs')
    caller_affinity = os.sched_getaffinity(parent)
    state = None
    immutable = {}
    def finish():
        nonlocal state
        result = restore(state)
        if result['verified']:
            JOURNAL.unlink()
            state = None
        return result
    def abort(*_):
        raise SystemExit(1)
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, abort)
    try:
        for line in sys.stdin:
            try:
                job = json.loads(line)
                action = job['action']
                if action == 'enter' and state is None:
                    stage = job['stage']
                    leases = shared_leases(parent, descriptors, paths)
                    host = None
                    if job.get('inventory_digest') is not None:
                        host = discover(allowed=caller_affinity)
                        expect(route_digest(host) == job['inventory_digest'], 'CPU inventory differs from the frozen protocol')
                    original = preflight(stage, host)
                    proposed = dict(stage=stage, host=host, original=original, origin_group=read(Path('/proc',str(parent),'cgroup')).split('0::')[-1])
                    fd = os.open(JOURNAL, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd,'w') as stream:
                        json.dump(proposed, stream)
                        stream.flush()
                        os.fsync(stream.fileno())
                    state = proposed
                    immutable = enter(state)
                    result = dict(routing=get_route_evidence(state['stage'], immutable, state['host']), leases=leases)
                elif action == 'inspect' and state:
                    result = get_route_evidence(state['stage'], immutable, state['host'])
                elif action == 'frequency' and state:
                    result = frequency_probe(state['stage'], job['cores'], state['host'])
                elif action == 'attach' and state:
                    result = attach(int(job['pid']), parent)
                elif action == 'leave' and state:
                    result = finish()
                else:
                    raise ValueError('unexpected host-control action')
                print(json.dumps(dict(ok=True,value=result)),flush=True)
            except Exception as error:
                failure = dict(ok=False, error=repr(error))
                if state and job.get('action') == 'enter':
                    failure['restore'] = finish()
                print(json.dumps(failure),flush=True)
    finally:
        if state:
            restored = finish()
            if not restored['verified']:
                print(json.dumps(restored['errors']),file=sys.stderr)
                raise RuntimeError('host recovery journal retained')


if __name__ == '__main__':
    expect(os.geteuid() == 0, 'requires administrative access')
    # Only the actual measurement lease holder may request mutation. The recovery
    # action is for an abandoned journal after verifying the guardian has exited.
    if sys.argv[1] in ('serve', 'recover'):
        guardian_lock = os.open('/run/txplane-e10-guardian.lock', os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW, 0o600)
        fcntl.flock(guardian_lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
    if sys.argv[1:] == ['preflight']:
        host = discover()
        print(json.dumps(dict(host=host, partitions={s: preflight(s, host) for s in layouts(host)})))
    elif sys.argv[1:] == ['historical-preflight']:
        print(json.dumps({s: preflight(s) for s in LAYOUT}))
    elif sys.argv[1] == 'serve' and len(sys.argv) == 7:
        guardian(int(sys.argv[2]), sys.argv[3:5], sys.argv[5:7])
    elif sys.argv[1] == 'recover' and len(sys.argv) == 2:
        result = restore(json.loads(read(JOURNAL)))
        print(json.dumps(result))
        if result['verified']:
            JOURNAL.unlink()
        sys.exit(0 if result['verified'] else 1)
    else:
        sys.exit(2)
