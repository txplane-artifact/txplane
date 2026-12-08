#!/usr/bin/env python3
"""Lossless compressed storage, outside the frozen measurement toolchain.

pack only writes an image and proof. activate replaces the storage representation
after verification; the source bytes, paths, failure records and gates stay intact.
Root is used only by the mount/umount commands, never for deleting source data.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import stat
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))


def sha(path):
    # Frozen operator packages live outside the checkout. Their CLI supplies
    # --repository to measurement_lock before storage operations begin.
    from storage import sha as storage_sha
    return storage_sha(path)


def verify_image(image, source):
    from storage import verify_image as storage_verify_image
    return storage_verify_image(image, source)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def save(path, value):
    with path.open('x') as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
        f.write('\n'); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def read(path):
    return json.loads(path.read_text())


def inventory(root):
    rows = {}
    for path in [root, *sorted(root.rglob('*'))]:
        s = path.lstat()
        require(not stat.S_ISLNK(s.st_mode), f'symlink in evidence: {path}')
        require(stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode), f'special evidence file: {path}')
        rows[str(path.relative_to(root))] = {
            'kind': 'file' if stat.S_ISREG(s.st_mode) else 'directory',
            'size': s.st_size if stat.S_ISREG(s.st_mode) else 0,
            'mode': stat.S_IMODE(s.st_mode), 'mtime': int(s.st_mtime),
            'mtime_ns': s.st_mtime_ns, 'ctime_ns': s.st_ctime_ns,
            'inode': s.st_ino, 'device': s.st_dev,
        }
    return rows


def stopped(source):
    progress = read(source / 'progress.json')
    require(progress.get('status') in ('STOPPED_NOT_ADMITTED', 'EXECUTED_NOT_ADMITTED', 'STORAGE_PAUSED')
            and progress.get('active') == [], 'collection must be quiescent with no active workers')
    require((source / 'campaign.json').is_file(), 'missing frozen campaign')


def safe_path(path):
    path = Path(path).absolute()
    require(path.resolve() == path and not path.is_symlink(), 'symlink in storage path')
    require(not any(c in str(path) for c in ',:\\\n'), 'unsupported mount option characters in path')
    return path


def pack(source, store, *, processors=4, verification_mode='full'):
    stopped(safe_path(source))
    return pack_tree(source, store, processors=processors, verification_mode=verification_mode)


def pack_tree(source, store, *, processors=4, minimum_free_bytes=0, verification_mode='full'):
    """Internal tree packer; callers must hold the measurement lock and drain workers."""
    source, store = safe_path(source), safe_path(store)
    require(not store.is_relative_to(source) and not source.is_relative_to(store), 'image must be outside source')
    require(not store.exists(), 'use a new image store; never replace old proof')
    require(type(processors) is int and 1 <= processors <= 8, 'invalid compression processor limit')
    require(type(minimum_free_bytes) is int and minimum_free_bytes >= 0, 'invalid storage reserve')
    require(verification_mode in ('full', 'quick'), 'unknown image verification mode')
    started = time.monotonic()
    before = inventory(source)
    store.mkdir(parents=True)
    save(store / 'source-inventory.json', before)
    image = store / 'evidence.squashfs'
    with (store / 'pack.log').open('x') as log:
        require(shutil.disk_usage(store).free >= minimum_free_bytes, 'insufficient image-store reserve')
        command = ['mksquashfs', str(source), str(image), '-comp', 'zstd', '-Xcompression-level', '3',
                   '-b', '1M', '-processors', str(processors), '-mem', '512M', '-noappend', '-no-progress']
        with subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT) as process:
            try:
                while process.poll() is None:
                    require(shutil.disk_usage(store).free >= minimum_free_bytes,
                            'image-store disk guard; original bytes retained')
                    time.sleep(.2)
                require(process.returncode == 0, f'compression failed: exit {process.returncode}')
            finally:
                if process.poll() is None:
                    process.terminate()
                    try: process.wait(timeout=5)
                    except subprocess.TimeoutExpired: process.kill(); process.wait()
    require(inventory(source) == before, 'source changed during compression; originals retained')
    packed = time.monotonic()
    if verification_mode == 'quick':
        print('Image created; checking superblock, mounted inventory and image SHA256; no source byte comparison', flush=True)
        verification = verify_structure(image, before)
    else:
        print('Image created; checking every byte against original evidence', flush=True)
        verification = verify_image(image, source)
    require(inventory(source) == before, 'source changed during verification; originals retained')
    with image.open('rb') as f: os.fsync(f.fileno())
    log_text = (store / 'pack.log').read_text()
    duplicates = re.search(r'Number of duplicate files found\s+(\d+)', log_text)
    require('duplicates are removed' in log_text and duplicates is not None, 'file deduplication not confirmed')
    result = {'schema': 'txplane.e06-storage-image.v1', 'source': str(source), 'image': str(image),
              'verification': verification, 'inventory_sha256': sha(store / 'source-inventory.json'),
              'duplicate_files_shared': int(duplicates.group(1)), 'pack_log_sha256': sha(store / 'pack.log'),
              'source_bytes': sum(v['size'] for v in before.values()),
              'verification_mode': verification_mode,
              'timing_seconds': {'inventory_and_compression': packed-started,
                                 'verification_and_fsync': time.monotonic()-packed},
              'created_unix_ns': time.time_ns(), 'science_pass': False,
              'scope': 'lossless storage only; original interruption and admission remain unchanged'}
    save(store / 'verified.json', result)
    return result


class ImageVerificationCache:
    """Process-local reuse for sealed images; never an archive integrity proof."""
    def __init__(self):
        self.entries = {}
        self.hashed_bytes = self.hash_reads = self.cache_hits = 0

    @staticmethod
    def signature(path):
        value = path.lstat()
        require(stat.S_ISREG(value.st_mode), 'image verification requires a regular file')
        return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
                value.st_ctime_ns, value.st_mode, value.st_nlink)

    def digest(self, path):
        path = Path(path)
        stamp = self.signature(path)
        cached = self.entries.get(str(path))
        # Re-read recent files even when timestamp resolution hides a rapid edit.
        if cached and cached[0] == stamp and stamp[4] < time.time_ns() - 10**9:
            self.cache_hits += 1
            return cached[1]
        result = sha(path)
        require(self.signature(path) == stamp, 'image file changed during verification')
        self.entries[str(path)] = (stamp, result)
        self.hashed_bytes += stamp[2]; self.hash_reads += 1
        return result

    def stats(self):
        return {'hashed_bytes':self.hashed_bytes, 'hash_reads':self.hash_reads,
                'cache_hits':self.cache_hits}


def check_image(store, *, cache=None):
    store = safe_path(store)
    proof = read(store / 'verified.json')
    require(proof.get('schema') == 'txplane.e06-storage-image.v1'
            and proof['verification']['status'] in ('BYTE_IDENTICAL', 'STRUCTURE_CHECKED'),
            'missing image verification proof')
    if proof['verification']['status'] == 'STRUCTURE_CHECKED':
        require(proof.get('verification_mode') == 'quick'
                and proof['verification'].get('source_bytes_compared') is False,
                'quick image verification scope differs')
    require(proof['image'] == str(store / 'evidence.squashfs'), 'image path differs')
    digest = sha if cache is None else cache.digest
    require(digest(store / 'evidence.squashfs') == proof['verification']['archive_sha256'], 'image changed')
    require(digest(store / 'source-inventory.json') == proof['inventory_sha256'], 'inventory changed')
    return proof


def check_prepared(store):
    store = safe_path(store)
    proof = check_image(store)
    source = safe_path(proof['source'])
    stopped(source)
    require(inventory(source) == read(store / 'source-inventory.json'), 'source changed after image verification')
    return proof


def logical_inventory(rows):
    fields = ('kind', 'size', 'mode', 'mtime')
    return {k: {f:v[f] for f in fields} for k,v in rows.items()}


def verify_structure(image, expected_inventory):
    """Metadata/structure integrity only; do not decompress and compare payloads."""
    checked = subprocess.run(['unsquashfs', '-s', str(image)], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
    require(checked.returncode == 0, 'image superblock check failed; originals retained')
    view = image.parent/'integrity-view'
    view.mkdir()
    mounted = False
    try:
        mount('-t', 'squashfs', '-o', 'loop,ro', image, view)
        mounted = True
        require(logical_inventory(inventory(view)) == logical_inventory(expected_inventory),
                'image inventory differs; originals retained')
    finally:
        if mounted: unmount(view)
        view.rmdir()
    return {'status': 'STRUCTURE_CHECKED', 'source_bytes_compared': False,
            'data_blocks_fully_read': False, 'entries': len(expected_inventory),
            'data_bytes': sum(v['size'] for v in expected_inventory.values()),
            'archive_sha256': sha(image), 'archive_bytes': image.stat().st_size,
            'scope': 'superblock, read-only mount and metadata inventory, compressed image SHA256'}


def verify_view(view, store):
    require(logical_inventory(inventory(view)) == logical_inventory(read(store / 'source-inventory.json')),
            'mounted view differs')


def mount(*args):
    subprocess.run(['sudo', '-n', 'mount', *map(str, args)], check=True)


def unmount(path):
    subprocess.run(['sudo', '-n', 'umount', str(path)], check=True)


def activate(store, *, overlay_store):
    store, overlay_store = safe_path(store), safe_path(overlay_store)
    proof = check_prepared(store)
    source = Path(proof['source'])
    require(not overlay_store.exists(), 'overlay store must be new')
    require(not overlay_store.is_relative_to(source) and not source.is_relative_to(overlay_store),
            'overlay must be outside source')
    require(not os.path.ismount(source), 'source already mounted; preserve current storage layer')
    backup = source.with_name(source.name + '.uncompressed-backup-' + str(time.time_ns()))
    require(not backup.exists(), 'backup path already exists')
    lower = store / 'lower'
    lower.mkdir()
    overlay_store.mkdir(parents=True)
    upper, work, view = (overlay_store / n for n in ('upper', 'work', 'view'))
    for p in (upper, work, view): p.mkdir()
    # Upper root metadata is visible through overlay and must match the source.
    root_stat = source.stat()
    upper.chmod(stat.S_IMODE(root_stat.st_mode))
    os.utime(upper, ns=(root_stat.st_atime_ns, root_stat.st_mtime_ns))
    lower_mounted = view_mounted = moved = False
    try:
        mount('-t', 'squashfs', '-o', 'loop,ro', store / 'evidence.squashfs', lower)
        lower_mounted = True
        verify_view(lower, store)
        mount('-t', 'overlay', 'overlay', '-o', f'lowerdir={lower},upperdir={upper},workdir={work}', view)
        view_mounted = True
        verify_view(view, store)
        # Shared parent mounts prohibit MS_MOVE. Validate the temporary view,
        # then attach the same verified layers directly at the original path.
        unmount(view)
        view_mounted = False
        require(inventory(source) == read(store / 'source-inventory.json'), 'source changed before switch')
        stopped(source)
        source.rename(backup)
        source.mkdir(mode=stat.S_IMODE(root_stat.st_mode))
        try:
            mount('-t', 'overlay', 'overlay', '-o', f'lowerdir={lower},upperdir={upper},workdir={work}', source)
            moved = True
        except BaseException:
            source.rmdir(); backup.rename(source)
            raise
        verify_view(source, store)
        canary = source / '.storage-write-test'
        with canary.open('xb') as f:
            f.write(b'overlay writable\n'); f.flush(); os.fsync(f.fileno())
        require(canary.read_bytes() == b'overlay writable\n', 'overlay write/read failed')
        canary.unlink()
        record = {'schema': 'txplane.e06-storage-mount.v1', 'source': str(source),
                  'store': str(store), 'overlay_store': str(overlay_store), 'lower': str(lower),
                  'backup': str(backup), 'verified_image_sha256': proof['verification']['archive_sha256'],
                  'verified_unix_ns': time.time_ns(), 'science_pass': False}
        save(store / 'mounted.json', record)
        # Only the verified backup is removed. Source is a different mounted
        # filesystem; all original bytes remain in the fsynced compressed image.
        require(os.path.ismount(source) and not os.path.ismount(backup), 'unsafe backup cleanup')
        require(backup.parent == source.parent and backup.name.startswith(source.name + '.uncompressed-backup-'),
                'unexpected backup location')
        shutil.rmtree(backup)
        result = {**record, 'status': 'COMPRESSED_VIEW_ACTIVE', 'released_source_bytes': proof['source_bytes'],
                  'image_bytes': proof['verification']['archive_bytes'], 'free_bytes': shutil.disk_usage(source).free}
        save(store / 'released.json', result)
        return result
    finally:
        if not moved:
            if view_mounted: unmount(view)
            if lower_mounted: unmount(lower)


def restore_mount(store):
    """Reattach the verified image and preserved writable layer after a reboot."""
    store = safe_path(store)
    check_image(store)
    record = read(store / 'mounted.json')
    source, lower, layers = (safe_path(record[k]) for k in ('source', 'lower', 'overlay_store'))
    require(not os.path.ismount(source), 'source already mounted')
    require(source.is_dir() and not any(source.iterdir()), 'mount target is not empty')
    lowers = []
    for parent_store in record.get('layers', [str(store)]):
        parent = safe_path(parent_store)
        check_image(parent)
        target = parent / 'lower'
        if not os.path.ismount(target): mount('-t', 'squashfs', '-o', 'loop,ro', parent/'evidence.squashfs', target)
        lowers.append(str(target))
    mount('-t', 'overlay', 'overlay', '-o', f'lowerdir={":".join(lowers)},upperdir={layers / "upper"},workdir={layers / "work"}', source)
    return {'status': 'COMPRESSED_VIEW_RESTORED', 'source': str(source), 'science_pass': False}


def stable_view(rows):
    # OverlayFS xino=off does not promise persistent inode/device identities.
    # Keep nanosecond timestamps and all semantic metadata. The physical upper
    # inventory still checks inode/device, and its bytes are verified in full.
    return {name:{k:v for k,v in row.items() if k not in ('inode','device')}
            for name,row in rows.items()}


def recovery_overrides(source, old_upper, store, expected):
    """Reuse a verified image only when drift is limited to failure bookkeeping."""
    saved=read(store/'source-inventory.json')
    changed={name for name in saved.keys()|expected.keys() if saved.get(name)!=expected.get(name)}
    progress=read(source/'progress.json')
    reason='ValueError: view changed while packing upper layer'
    require(progress.get('status')=='STOPPED_NOT_ADMITTED' and progress.get('active')==[]
            and progress.get('error')==reason, 'unsupported rotation recovery state')
    stops=sorted((source/'continuations').glob('*-stop.json'))
    require(stops and read(stops[-1]).get('error')==reason, 'missing rotation failure record')
    stop_name=str(stops[-1].relative_to(source))
    require(stop_name not in saved and stop_name in expected, 'recovery must preserve a newly recorded stop')
    allowed={'.','continuations','progress.json','progress.txt',stop_name}
    require(changed <= allowed and saved.keys() <= expected.keys(),
            'source changed outside recovery control files; originals retained')
    files=sorted(name for name in changed if expected[name]['kind']=='file')
    save(store/'recovery-source-inventory.json',expected)
    save(store/'recovery.json',{'schema':'txplane.e06-storage-recovery.v1',
         'reason':reason,'original_verification_sha256':sha(store/'verified.json'),
         'current_inventory_sha256':sha(store/'recovery-source-inventory.json'),
         'overrides':{name:sha(old_upper/name) for name in files},'science_pass':False})
    return files


def rotate(current_store, store, *, overlay_store, processors=4, minimum_free_bytes=0, recover=False,
           verification_mode='full', verification_cache=None):
    """Pack only new upper-layer bytes after draining; retain all older images."""
    current_store, store, overlay_store = map(safe_path, (current_store, store, overlay_store))
    old = read(current_store / 'mounted.json')
    source = safe_path(old['source'])
    stopped(source)
    require(os.path.ismount(source), 'current compressed view is not mounted')
    require(not overlay_store.exists() and not overlay_store.is_relative_to(source), 'new overlay must be outside source')
    old_layers = old.get('layers', [str(current_store)])
    require(len(old_layers) < 32, 'storage layer limit reached; explicit consolidation required')
    validation_started = time.monotonic()
    for parent in old_layers: check_image(Path(parent), cache=verification_cache)
    previous_image_check_seconds = time.monotonic() - validation_started
    old_upper = safe_path(old['overlay_store']) / 'upper'
    before = inventory(source)
    overrides=[]
    if recover:
        proof=check_image(store)
        require(proof['source']==str(old_upper), 'prepared image belongs to another upper layer')
        expected_upper=inventory(old_upper)
        overrides=recovery_overrides(source,old_upper,store,expected_upper)
    else:
        proof = pack_tree(old_upper, store, processors=processors, minimum_free_bytes=minimum_free_bytes,
                          verification_mode=verification_mode)
        expected_upper=read(store/'source-inventory.json')
    after=inventory(source)
    require(stable_view(after) == stable_view(before), 'view changed while packing upper layer')
    save(store/'view-identity.json',{'schema':'txplane.e06-storage-view.v1',
         'identity_changes':{name:{'before':before[name],'after':after[name]}
                             for name in before if before[name]!=after[name]},
         'semantic_metadata_unchanged':True,'science_pass':False})
    stopped(source)
    lower = store / 'lower'; lower.mkdir()
    overlay_store.mkdir(parents=True)
    upper, work, view = (overlay_store / n for n in ('upper', 'work', 'view'))
    for path in (upper, work, view): path.mkdir()
    root_stat = source.stat()
    upper.chmod(stat.S_IMODE(root_stat.st_mode))
    os.utime(upper, ns=(root_stat.st_atime_ns, root_stat.st_mtime_ns))
    override_dirs={Path('.')}
    for name in overrides:
        target=upper/name; target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(old_upper/name,target)
        require(sha(target)==sha(old_upper/name), 'recovery copy differs')
        override_dirs.update(Path(name).parents)
    for name in sorted(override_dirs,key=lambda p:len(p.parts),reverse=True):
        info=(source/name).stat()
        (upper/name).chmod(stat.S_IMODE(info.st_mode))
        os.utime(upper/name,ns=(info.st_atime_ns,info.st_mtime_ns))
    layers = [str(store), *old_layers]
    lowerdirs = ':'.join(str(Path(p) / 'lower') for p in layers)
    options = f'lowerdir={lowerdirs},upperdir={upper},workdir={work}'
    old_options = f'lowerdir={":".join(str(Path(p) / "lower") for p in old_layers)},upperdir={old_upper},workdir={Path(old["overlay_store"]) / "work"}'
    def logical(rows):
        return {k: {f: v[f] for f in ('kind', 'size', 'mode', 'mtime')} for k, v in rows.items()}
    mount('-t', 'squashfs', '-o', 'loop,ro', store / 'evidence.squashfs', lower)
    switched = False
    try:
        mount('-t', 'overlay', 'overlay', '-o', options, view)
        try:
            require(logical(inventory(view)) == logical(before), 'new layered view differs')
        finally:
            unmount(view)
        require(stable_view(inventory(source)) == stable_view(before), 'view changed before layer switch')
        require(inventory(old_upper)==expected_upper, 'old upper changed before layer switch; originals retained')
        unmount(source)
        try:
            mount('-t', 'overlay', 'overlay', '-o', options, source)
        except BaseException:
            mount('-t', 'overlay', 'overlay', '-o', old_options, source)
            raise
        switched = True
        require(logical(inventory(source)) == logical(before), 'rotated view differs; originals retained')
        record = {'schema': 'txplane.e06-storage-mount.v1', 'source': str(source), 'store': str(store),
                  'overlay_store': str(overlay_store), 'lower': str(lower), 'layers': layers,
                  'previous_store': str(current_store), 'verified_image_sha256': proof['verification']['archive_sha256'],
                  'verified_unix_ns': time.time_ns(), 'science_pass': False}
        if recover: record['recovery_sha256']=sha(store/'recovery.json')
        save(store / 'mounted.json', record)
        require(inventory(old_upper) == expected_upper, 'old upper changed; originals retained')
        shutil.rmtree(old_upper)
        result = {**record, 'status': 'COMPRESSED_VIEW_ACTIVE', 'released_source_bytes': proof['source_bytes'],
                  'image_bytes': proof['verification']['archive_bytes'], 'free_bytes': shutil.disk_usage(source).free,
                  'previous_image_check_seconds':previous_image_check_seconds,
                  'image_verification_cache':verification_cache.stats() if verification_cache else None}
        save(store / 'released.json', result)
        return result
    finally:
        if not switched: unmount(lower)


@contextmanager
def measurement_lock(repository):
    # Import from the active measurement checkout, not this tool's worktree.
    sys.path.insert(0, str(repository / 'experiments/support/runner'))
    import performance_host
    with performance_host.exclusive(): yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('pack', 'activate', 'check', 'restore'))
    parser.add_argument('--source', type=Path)
    parser.add_argument('--store', required=True, type=Path)
    parser.add_argument('--overlay-store', type=Path)
    parser.add_argument('--repository', required=True, type=Path)
    parser.add_argument('--processors', type=int, default=4)
    parser.add_argument('--verification-mode', choices=('full', 'quick'), default='full')
    args = parser.parse_args()
    with measurement_lock(args.repository.resolve()):
        if args.action == 'pack':
            require(args.source is not None, 'pack requires --source')
            result = pack(args.source, args.store, processors=args.processors, verification_mode=args.verification_mode)
        elif args.action == 'activate':
            require(args.overlay_store is not None, 'activate requires --overlay-store')
            result = activate(args.store, overlay_store=args.overlay_store)
        elif args.action == 'restore': result = restore_mount(args.store)
        else: result = check_prepared(args.store)
    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__': main()
