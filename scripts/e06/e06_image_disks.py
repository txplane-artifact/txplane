#!/usr/bin/env python3
"""Route future compressed images across two disks without changing measurements.

Only the coordinator is briefly paused to prevent a storage-maintenance race.
Workers, raw output paths, frozen code and admission rules remain untouched.
Old images are exposed through recursive bind mounts, never copied or deleted.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import time


class PlacementBusy(ValueError):
    pass


def require(ok, message):
    if not ok: raise ValueError(message)


def read(path):
    return json.loads(Path(path).read_text())


def validate(config):
    paths = [Path(config[k]) for k in ('run', 'logical', 'ssd', 'nvme', 'audit')]
    require(all(p.is_absolute() and p.resolve() == p and not p.is_symlink() for p in paths),
            'storage paths must be absolute without symlinks')
    require(all(not a.is_relative_to(b) and not b.is_relative_to(a)
                for i, a in enumerate(paths) for b in paths[i+1:]), 'storage paths overlap')
    require(type(config['fallback_free_bytes']) is int and config['fallback_free_bytes'] >= 64 * 2**30,
            'SSD fallback threshold must preserve the original safety floor')


def mount(*args):
    subprocess.run(['sudo', '-n', 'mount', *map(str, args)], check=True)


def unmount(path):
    subprocess.run(['sudo', '-n', 'umount', str(path)], check=True)


def is_mount(path):
    # os.path.ismount misses bind mounts whose source shares the parent's device.
    wanted = str(Path(path).absolute())
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        name = re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), line.split()[4])
        if name == wanted: return True
    return False


def event(config, action, **details):
    audit = Path(config['audit']); audit.mkdir(parents=True, exist_ok=True)
    record = {'schema': 'txplane.e06-image-disks.v1', 'action': action,
              'time_unix_ns': time.time_ns(), 'config': config, 'science_pass': False, **details}
    path = audit / f"{record['time_unix_ns']}-{action}.json"
    with path.open('x') as output:
        json.dump(record, output, indent=2); output.write('\n'); output.flush(); os.fsync(output.fileno())
    handle = os.open(audit, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(handle)
    finally: os.close(handle)
    print(json.dumps(record), flush=True)
    return record


def detect(config):
    logical = Path(config['logical'])
    if not is_mount(logical): return 'unmounted'
    for name in ('ssd', 'nvme'):
        if Path(config[name]).exists() and os.path.samefile(logical, config[name]): return name
    raise ValueError('image root is mounted from an unexpected source')


def attach(config):
    validate(config)
    phase = detect(config)
    if phase != 'unmounted': return {'phase': phase}
    logical, ssd, nvme = (Path(config[k]) for k in ('logical', 'ssd', 'nvme'))
    for path in (logical, ssd, nvme):
        require(not path.exists() or (path.is_dir() and not any(path.iterdir())),
                'initial placement requires empty directories; use restore for previous layers')
    for path in (logical, ssd, nvme): path.mkdir(parents=True, exist_ok=True)
    require(shutil.disk_usage(ssd).free >= config['fallback_free_bytes'], 'SSD lacks initial reserve')
    mount('--bind', ssd, logical)
    mount('--make-rprivate', logical)
    require(os.path.samefile(logical, ssd), 'SSD mapping differs')
    return event(config, 'attach', phase='ssd', ssd_free_bytes=shutil.disk_usage(ssd).free)


def same_layer_files(left, right):
    for name in ('evidence.squashfs', 'verified.json', 'mounted.json', 'released.json'):
        require((left/name).exists() and (right/name).exists()
                and os.path.samefile(left/name, right/name), f'layer mapping differs: {name}')


def same_layer(left, right):
    same_layer_files(left, right)
    require(os.path.samefile(left/'lower', right/'lower'), 'layer mapping differs: lower')
    require(is_mount(right/'lower'), 'layer lower mount is missing')


def image_entries(config):
    """Validate image layers and the coordinator's replaceable location pointer."""
    logical=Path(config['logical'])
    entries=sorted(logical.iterdir())
    pointer=logical/'current-store.json'
    layers=[p for p in entries if p.name!='current-store.json']
    require(all(p.is_dir() and not p.is_symlink() and re.fullmatch(r'layer-\d+',p.name)
                for p in layers), 'unexpected image directory')
    payload=None
    if pointer.exists():
        require(pointer.is_file() and not pointer.is_symlink(), 'invalid current-store pointer')
        payload=pointer.read_bytes(); value=json.loads(payload)
        require(isinstance(value,dict) and set(value)=={'source','store'}
                and value['source']==config['run']
                and value['store'] in {str(p) for p in layers}, 'foreign current-store pointer')
    return layers,payload


def latest_pivot(config):
    records = sorted(Path(config['audit']).glob('*-pivot.json'))
    return read(records[-1]) if records else None


def layer_origins(config, record):
    """Physical image owners, including the original one-way audit format."""
    if record is None: return {}
    require(all(record['config'][key] == config[key]
                for key in ('run', 'logical', 'ssd', 'nvme')), 'placement history paths differ')
    origins = record.get('origins')
    if origins is None:
        origins = {name: str(Path(config['ssd'])/name) for name in record['layers']}
    require(set(origins) == set(record['layers']), 'placement origin inventory differs')
    for name, path in origins.items():
        require(re.fullmatch(r'layer-\d+', name)
                and path in {str(Path(config[disk])/name) for disk in ('ssd', 'nvme')},
                'invalid physical layer origin')
    return origins


def pivot(config, *, target_phase='nvme'):
    validate(config)
    require(target_phase in ('ssd', 'nvme'), 'invalid destination disk')
    source_phase = detect(config)
    if source_phase == target_phase: return {'phase': target_phase}
    require(source_phase in ('ssd', 'nvme'), 'image mapping is not active')
    logical, destination = Path(config['logical']), Path(config[target_phase])
    require(shutil.disk_usage(destination).free >= config.get('minimum_image_free_bytes', 64 * 2**30),
            'destination disk lacks image reserve')
    layers,pointer_payload = image_entries(config)
    prior_origins = layer_origins(config, latest_pivot(config))
    origins = {}
    require(set(p.name for p in destination.iterdir()) <= {p.name for p in layers} | {'current-store.json'},
            'unexpected destination entries')
    for layer in layers:
        require(layer.is_dir() and not layer.is_symlink() and re.fullmatch(r'layer-\d+', layer.name),
                'unexpected image directory')
        for name in ('evidence.squashfs', 'verified.json', 'mounted.json', 'released.json'):
            require((layer/name).is_file(), 'unfinished storage maintenance; do not switch disks')
        require(is_mount(layer/'lower'), 'layer lower mount is missing')
        origin = Path(prior_origins.get(layer.name, str(Path(config[source_phase])/layer.name)))
        same_layer_files(layer, origin)
        origins[layer.name] = str(origin)
        target = destination/layer.name
        if is_mount(target):
            same_layer(layer, target)
        elif target.exists() and any(target.iterdir()):
            # A previous destination can own the original image directory.
            # Bind its existing nested lower view without copying the image.
            same_layer_files(layer, target)
            require({p.name for p in target.iterdir()} == {p.name for p in layer.iterdir()},
                    'destination layer contains foreign files')
            require(all(os.path.samefile(p, target/p.name) for p in layer.iterdir() if p.name != 'lower'),
                    'destination layer file differs')
    pointer = destination/'current-store.json'
    require(not pointer.is_symlink() and not is_mount(pointer), 'destination pointer is not a regular file')
    if pointer.exists():
        old = read(pointer)
        require(isinstance(old, dict) and set(old) == {'source', 'store'}
                and old['source'] == config['run'] and old['store'] in {str(p) for p in layers},
                'destination pointer belongs to another run')
    for layer in layers:
        target = destination/layer.name
        if not is_mount(target):
            target.mkdir(exist_ok=True)
            mount('--rbind', layer, target); mount('--make-rprivate', target)
        same_layer(layer, target)
    control_files={}
    if pointer_payload is not None:
        temporary = destination/('.current-store-' + str(time.time_ns()) + '.tmp')
        with temporary.open('xb') as output:
            output.write(pointer_payload);output.flush();os.fsync(output.fileno())
        temporary.replace(pointer)
        control_files['current-store.json']=hashlib.sha256(pointer_payload).hexdigest()
    # Validate an entire alternate tree before publishing it at the existing
    # pathname. A recursive bind publishes the validated mount tree in one
    # mount operation, including when the host parent mount is shared. Existing
    # open lower mounts and image file descriptors remain valid.
    view = destination.parent / ('image-disks-view-' + str(time.time_ns()))
    view.mkdir()
    try:
        mount('--rbind', destination, view); mount('--make-rprivate', view)
        for layer in layers: same_layer(layer, view/layer.name)
        if pointer_payload is not None:
            require((logical/'current-store.json').read_bytes()==pointer_payload
                    and (view/'current-store.json').read_bytes()==pointer_payload, 'current-store pointer changed')
        event(config, 'pivot-prepared', phase=target_phase, previous_phase=source_phase,
              layers=[p.name for p in layers], origins=origins, control_files_sha256=control_files)
        mount('--rbind', view, logical); mount('--make-rprivate', logical)
        require(detect(config) == target_phase, 'destination root differs')
        for layer in layers: same_layer(destination/layer.name, logical/layer.name)
        return event(config, 'pivot', phase=target_phase, previous_phase=source_phase,
                     layers=[p.name for p in layers], origins=origins, control_files_sha256=control_files,
                     ssd_free_bytes=shutil.disk_usage(config['ssd']).free)
    finally:
        if is_mount(view):
            subprocess.run(['sudo', '-n', 'umount', '-R', str(view)], check=True)
        view.rmdir()


def process_state(pid):
    return Path(f'/proc/{pid}/stat').read_text().rsplit(') ', 1)[1].split()[0]


def wait_state(pid, *, stopped, timeout=2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if (process_state(pid) in ('T', 't')) == stopped: return True
        time.sleep(.01)
    return False


@contextmanager
def pause_controller(config, pid):
    """Brief scheduler pause only; the unit/cgroup and workers are never stopped."""
    validate(config)
    def ready():
        progress = read(Path(config['run'])/'progress.json')
        if not (progress.get('status') == 'RUNNING' and progress.get('active')):
            raise PlacementBusy('wait for workers; never pivot during storage maintenance')
    ready()
    handle = os.pidfd_open(pid)
    paused = False
    started = time.monotonic_ns()
    try:
        argv = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
        require(config['coordinator_token'].encode() in argv, 'wrong coordinator process')
        require(process_state(pid) not in ('T', 't'), 'coordinator was already paused')
        signal.pidfd_send_signal(handle, signal.SIGSTOP); paused = True
        require(wait_state(pid, stopped=True), 'coordinator did not pause')
        ready()
        yield
    finally:
        if paused:
            try: signal.pidfd_send_signal(handle, signal.SIGCONT)
            except ProcessLookupError: pass
        os.close(handle)
        if paused:
            event(config, 'coordinator-resumed', pid=pid,
                  pause_nanoseconds=time.monotonic_ns()-started,
                  worker_signals_sent=0)


def coordinator(config):
    result = subprocess.check_output(['systemctl', '--user', 'show', config['unit'],
                                      '--property=MainPID', '--value'], text=True)
    pid = int(result.strip())
    require(pid > 0, 'coordinator is not running')
    return pid


def restore(config):
    validate(config)
    require(not is_mount(config['run']), 'restore image mapping before restoring the result view')
    require(detect(config) == 'unmounted', 'image root is already mounted')
    logical, ssd, nvme = (Path(config[k]) for k in ('logical', 'ssd', 'nvme'))
    require(not any(logical.iterdir()), 'underlying image root must be empty')
    record = latest_pivot(config)
    if record:
        origins = layer_origins(config, record)
        require(record['phase'] in ('ssd', 'nvme'), 'invalid recorded placement phase')
        destination = Path(config[record['phase']])
        for name, origin_name in origins.items():
            origin = Path(origin_name)
            require((origin/'evidence.squashfs').is_file(), 'physical image is missing')
            target = destination/name
            if target == origin: continue
            if not is_mount(target):
                require(target.is_dir() and not any(target.iterdir()), 'fallback alias is not empty')
                mount('--bind', origin, target); mount('--make-rprivate', target)
        mount('--rbind', destination, logical)
    else: mount('--bind', ssd, logical)
    mount('--make-rprivate', logical)
    return event(config, 'restore', phase=detect(config))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('attach', 'watch', 'restore', 'status', 'route'))
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--target', choices=('ssd', 'nvme'))
    args = parser.parse_args(); config = read(args.config); validate(config)
    if 'helper_sha256' in config:
        require(hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == config['helper_sha256'],
                'image placement helper changed')
    audit = Path(config['audit']); audit.mkdir(parents=True, exist_ok=True)
    with (audit/'placement.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == 'status': print(json.dumps({'phase':detect(config)})); return
        if args.action == 'restore': restore(config); return
        if args.action == 'route':
            require(args.target is not None, 'route requires a destination disk')
            with pause_controller(config, coordinator(config)):
                pivot(config, target_phase=args.target)
            return
        if args.action == 'attach':
            with pause_controller(config, coordinator(config)): attach(config)
            return
        while True:
            phase = detect(config)
            require(phase != 'unmounted', 'image root mapping disappeared')
            if phase == 'nvme': return
            if time.time_ns() >= config['deadline_unix_ns']: return
            if shutil.disk_usage(config['ssd']).free < config['fallback_free_bytes']:
                progress = read(Path(config['run'])/'progress.json')
                if progress.get('status') == 'RUNNING' and progress.get('active'):
                    try:
                        with pause_controller(config, coordinator(config)): pivot(config)
                        return
                    except PlacementBusy:
                        pass
            time.sleep(15)


if __name__ == '__main__': main()
