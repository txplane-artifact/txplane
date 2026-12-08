"""Bounded Linux worker processes for derived E06 work, with bound checkpoints.

Each worker exits after one job to release decoded JSON heaps. Only JSON results
are persisted. Acceptance and independent replay use separate namespaces.
"""
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import re
import signal
import stat as stat_types
import time
import traceback


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def result_bytes(value):
    # Preserve insertion order: downstream ledgers iterate ordered phase maps.
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False).encode()


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f'.{os.getpid()}.tmp')
    with temporary.open('wb') as stream:
        stream.write(result_bytes(value))
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def fingerprint(roots):
    rows = {}
    for name in roots:
        root = Path(name).absolute()
        if root.resolve() != root or not root.exists():
            raise ValueError(f'missing or redirected evidence root: {root}')
        for path in [root, *sorted(root.rglob('*'))] if root.is_dir() else [root]:
            if path.is_symlink():
                raise ValueError(f'evidence symlink: {path}')
            stat = path.stat()
            # Overlay xino=off directory inode numbers are not persistent across
            # inode cache reclaim. Inventory and directory metadata still bind
            # the tree; regular file identities and content validation are intact.
            inode = None if stat_types.S_ISDIR(stat.st_mode) else stat.st_ino
            rows[str(path)] = [stat.st_dev, inode, stat.st_mode, stat.st_size,
                               stat.st_mtime_ns, stat.st_ctime_ns]
    return rows


def require_unchanged(roots, before, job_id):
    after = fingerprint(roots)
    if after != before:
        changed = sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))
        first = changed[0]
        raise ValueError(f'evidence changed during processing: {job_id}; changed_paths={len(changed)}; '
                         f'first={first}; before={before.get(first)}; after={after.get(first)}')


def storage_resources(roots, *, mountinfo=None):
    """Avoid simultaneous large reads through the same SquashFS superblock.

    Linux single-decompressor mounts can repeatedly evict their shared block
    cache when different files are read concurrently. Reserve by device, not
    mount pathname: bind mounts share that cache. This affects scheduling only.
    """
    decode = lambda value: re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), value)
    mounts = []
    for line in (mountinfo if mountinfo is not None else Path('/proc/self/mountinfo').read_text()).splitlines():
        left, right = line.split(' - ', 1)
        fields, filesystem = left.split(), right.split()
        mounts.append((Path(decode(fields[4])), fields[2], filesystem[0], filesystem[2],
                       Path(decode(fields[3]))))
    mounts.sort(key=lambda row: len(row[0].parts), reverse=True)

    def resource(path, visited=()):
        if path in visited:
            raise ValueError('recursive compressed evidence mount')
        for point, device, kind, options, mount_root in mounts:
            if not path.is_relative_to(point):
                continue
            if kind == 'squashfs':
                return {'squashfs:' + device}
            if kind != 'overlay':
                return set()
            options = dict(item.split('=', 1) for item in options.split(',') if '=' in item)
            relative = mount_root.relative_to('/')/path.relative_to(point)
            candidates = ([decode(options['upperdir'])] if 'upperdir' in options else [])
            candidates += [decode(value) for value in options.get('lowerdir', '').split(':') if value]
            for base in candidates:
                candidate = Path(base)/relative
                if candidate.is_file():
                    return resource(candidate, (*visited, path))
            # An unreadable backing view must not silently remove the I/O limit.
            return {'overlay:' + device}
        return set()

    resources = set()
    for name in roots:
        root = Path(name).absolute()
        paths = root.rglob('*') if root.is_dir() else [root]
        for path in paths:
            if path.is_file() and path.stat().st_size >= 2**20:
                resources.update(resource(path))
    return resources


def _child(function, arguments, destination):
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    try:
        save(destination, {'result': function(arguments)})
    except BaseException as error:
        save(destination, {'error': f'{type(error).__name__}: {error}', 'traceback': traceback.format_exc()})
        raise SystemExit(1)


class Executor:
    def __init__(self, root, *, workers=4, memory_bytes=96 * 2**30, binding, namespace='', progress=None):
        if (type(workers) is not int or not 1 <= workers <= 4 or type(memory_bytes) is not int
                or not 1 <= memory_bytes <= 112 * 2**30):
            raise ValueError('invalid postprocessing resource budget')
        self.root = Path(root).resolve()
        self.workers, self.memory_bytes = workers, memory_bytes
        self.binding, self.namespace = binding, namespace
        self.progress = Path(progress) if progress else self.root/'progress.json'
        self.boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()

    def map(self, stage, jobs, function):
        jobs = list(jobs)
        if len({job['id'] for job in jobs}) != len(jobs):
            raise ValueError('duplicate processing job')
        # Reject configuration mistakes before creating even a progress file.
        for job in jobs:
            for name in job['inputs']:
                source = Path(name).resolve()
                for destination in (self.root, self.progress.resolve()):
                    if destination.is_relative_to(source) or source.is_relative_to(destination):
                        raise ValueError('processing output overlaps immutable evidence')
        stage_key = hashlib.sha256(encoded([self.namespace, stage])).hexdigest()[:24]
        folder = self.root/stage_key
        folder.mkdir(parents=True, exist_ok=True)
        results, pending, active, identities, resources = {}, [], {}, {}, {}
        reused = 0

        def publish(status='RUNNING', error=None):
            value = {'status': status, 'namespace': self.namespace, 'phase': stage,
                     'total': len(jobs), 'completed': len(results), 'reused': reused,
                     'workers': self.workers, 'memory_budget_bytes': self.memory_bytes,
                     'storage_policy': 'one-heavy-job-per-squashfs-device',
                     'updated_unix': time.time(), 'updated_monotonic': time.monotonic(),
                     'active': [{'id': jobs[i]['id'], 'pid': row['process'].pid,
                                 'started_unix': row['started'], 'memory_bytes': row['weight'],
                                 'storage_resources': sorted(resources[i])}
                                for i, row in active.items()]}
            if error:
                value['error'] = error
            save(self.progress, value)
            print('E06 parallel progress ' + json.dumps(value, ensure_ascii=False), flush=True)

        try:
            for index, job in enumerate(jobs):
                weight = job.get('memory_bytes', 1)
                if type(weight) is not int or weight <= 0 or weight > self.memory_bytes:
                    raise ValueError(f"job exceeds postprocessing memory budget: {job['id']} ({weight})")
                identity = {'binding': self.binding, 'boot_id': self.boot_id, 'namespace': self.namespace,
                            'stage': stage, 'arguments': job['arguments'], 'inputs': fingerprint(job['inputs'])}
                identities[index] = identity
                key = hashlib.sha256(encoded(identity)).hexdigest()
                checkpoint = folder/(hashlib.sha256(encoded(job['id'])).hexdigest() + '.json')
                try:
                    old = json.loads(checkpoint.read_text())
                    if job.get('checkpoint', True) and old['key'] == key and old['result_sha256'] == hashlib.sha256(result_bytes(old['result'])).hexdigest():
                        results[index] = old['result']
                        reused += 1
                        continue
                except (OSError, ValueError, KeyError, TypeError):
                    pass
                resources[index] = storage_resources(job['inputs'])
                pending.append((index, weight, identity, key, checkpoint))
            publish()
            context = multiprocessing.get_context('fork')
            while pending or active:
                available = self.memory_bytes - sum(row['weight'] for row in active.values())
                while pending and len(active) < self.workers:
                    occupied = set().union(*(resources[i] for i in active))
                    eligible = next((n for n, row in enumerate(pending)
                                     if row[1] <= available and not resources[row[0]].intersection(occupied)), None)
                    if eligible is None:
                        break
                    index, weight, identity, key, checkpoint = pending.pop(eligible)
                    destination = folder/f'work-{index}-{time.time_ns()}.json'
                    process = context.Process(target=_child, args=(function, jobs[index]['arguments'], destination))
                    process.start()
                    active[index] = dict(process=process, weight=weight, identity=identity, key=key,
                                         checkpoint=checkpoint, destination=destination, started=time.time())
                    available -= weight
                    publish()
                finished = [i for i, row in active.items() if row['process'].exitcode is not None]
                for index in finished:
                    row = active.pop(index)
                    row['process'].join()
                    try:
                        record = json.loads(row['destination'].read_text())
                    except (OSError, ValueError) as error:
                        raise ValueError(f"processing worker {jobs[index]['id']} exited {row['process'].exitcode} without result") from error
                    if row['process'].exitcode or 'error' in record:
                        raise ValueError(f"processing worker {jobs[index]['id']}: {record.get('error', 'failed')}")
                    require_unchanged(jobs[index]['inputs'], row['identity']['inputs'], jobs[index]['id'])
                    value = record['result']
                    if jobs[index].get('checkpoint', True):
                        save(row['checkpoint'], {'key': row['key'], 'result_sha256': hashlib.sha256(result_bytes(value)).hexdigest(),
                                                 'result': value})
                    row['destination'].unlink()
                    results[index] = value
                    publish()
                if active and not finished:
                    time.sleep(.05)
            for index, job in enumerate(jobs):
                require_unchanged(job['inputs'], identities[index]['inputs'], job['id'])
            publish('COMPLETE')
            return [results[index] for index in range(len(jobs))]
        except BaseException as error:
            for row in active.values():
                row['process'].terminate()
            for row in active.values():
                row['process'].join(timeout=5)
                if row['process'].is_alive():
                    row['process'].kill()
                    row['process'].join()
            active.clear()
            publish('FAILED', f'{type(error).__name__}: {error}')
            raise


def memory_estimate(root, *, diagnostics=True):
    """Reserve decoded JSON expansion; stream hashing uses a separate small budget."""
    root = Path(root)
    files = list(root.glob('raw/*/sequence.json'))
    if not diagnostics:
        selection = json.loads((root/'config/selection.json').read_text())
        files = [root/'raw'/f'{i:04}'/'sequence.json' for i, job in enumerate(selection['jobs'])
                 if job['probe'] != 'diagnostic']
    return 2 * 2**30 + 4 * sum(path.stat().st_size for path in files)
