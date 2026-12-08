"""Append-only collection seals with a process-local digest cache.

The metadata fast path is not an archival integrity proof. A full checkpoint is
mandatory on exit; independent report/archive checks always read the contents.
No digest cache survives a process or permits changed old content to be sealed.
"""
import hashlib
import os
from pathlib import Path
import stat
import time

from t6_scan import read, require


def signature(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode), f'non-file or symlink in evidence: {path}')
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode, s.st_nlink)


def files(root):
    found = {}
    for name in ('run.json', 'prepare.json', 'stdout.log', 'stderr.log'):
        path = root/name
        if path.exists() or path.is_symlink(): found[name] = signature(path)
    for name in ('config', 'raw', 'events'):
        directory = root/name
        require(not directory.is_symlink(), f'symlink in evidence: {directory}')
        for base, dirs, names in os.walk(directory, followlinks=False):
            require(all(not (Path(base)/d).is_symlink() for d in dirs), 'symlink directory in evidence')
            for name in names:
                path = Path(base)/name
                found[str(path.relative_to(root))] = signature(path)
    return found


class EvidenceSeal:
    def __init__(self, root, *, existing=False):
        self.root = Path(root)
        self.expected = read(self.root/'checksums.json')['files'] if existing else {}
        self.cache = {}
        self.hashed_bytes = self.hash_reads = 0
        self.initialized = existing
        if existing: self.verify(full=True)

    def _digest(self, name, stamp, full):
        # Linux filesystems can expose the same ctime for rapid same-size
        # writes. Recent files are re-read until outside a conservative one-
        # second timestamp window. Long capture sequences naturally age prior
        # files out of this window; no sleeps are introduced.
        stable = stamp[4] < time.time_ns() - 10**9
        if not full and stable and name in self.cache and self.cache[name][0] == stamp:
            return self.cache[name][1]
        path = self.root/name
        checksum = hashlib.sha256()
        # O_NOFOLLOW also closes the ordinary symlink race between scan and open.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            for block in iter(lambda: stream.read(1024*1024), b''):
                checksum.update(block); self.hashed_bytes += len(block)
        require(signature(path) == stamp, f'evidence changed while hashing: {name}')
        result = checksum.hexdigest(); self.hash_reads += 1
        self.cache[name] = (stamp, result)
        return result

    def _check(self, *, full, append):
        if self.initialized:
            require(read(self.root/'checksums.json') == {'schema_version':1, 'files':self.expected},
                    'evidence seal changed during collection')
        observed = files(self.root)
        require(self.expected.keys() <= observed.keys(), 'missing previous evidence')
        if not append: require(observed.keys() == self.expected.keys(), 'evidence inventory changed')
        result = {}
        for name, stamp in sorted(observed.items()):
            checksum = self._digest(name, stamp, full)
            require(name not in self.expected or checksum == self.expected[name], f'previous evidence changed: {name}')
            result[name] = checksum
        return result

    def verify(self, *, full=False):
        self._check(full=full, append=False)

    def checkpoint(self, *, full=False):
        from main import write
        result = self._check(full=full, append=True)
        # Only publish after all old files have matched their original digests.
        write(self.root/'checksums.json', {'schema_version':1, 'files':result})
        self.expected = result
        self.initialized = True

