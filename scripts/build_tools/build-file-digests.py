"""Development-only memoization of local file hashes; strict runs always read bytes.

The signature includes device, inode, size, mode, mtime_ns and ctime_ns. In-place
edits (even with restored mtime), replacements, chmod and symlink retargeting all
invalidate it. JSON is an expendable local build cache, never remote evidence.
"""
import atexit
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

_cache = None
_file = None
_changed = False


def signature(stat):
    return [stat.st_dev, stat.st_ino, stat.st_size, stat.st_mode,
            stat.st_mtime_ns, stat.st_ctime_ns]


def flush():
    global _changed
    if not _changed or _file is None:
        return
    _file.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.digests-', dir=_file.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump({'schema': 2, 'files': _cache}, stream)
        os.replace(temporary, _file)
        _changed = False
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def sha256(path):
    global _cache, _file, _changed
    enabled = (os.environ.get('TXPLANE_STRICT_SOURCE', '1') == '0'
               and os.environ.get('TXPLANE_DIGEST_CACHE', '1') == '1'
               and os.environ.get('TXPLANE_T10_DEV_CACHE'))
    resolved = Path(path).resolve(strict=True)
    key = str(resolved)
    before = signature(resolved.stat())
    # Some filesystems coalesce rapid edits into one timestamp tick. Never
    # store/reuse a digest until the file is older than a two-second guard.
    settled = time.time_ns() - max(before[-2:]) > 2_000_000_000
    if enabled:
        if _cache is None:
            _file = Path(os.environ['TXPLANE_T10_DEV_CACHE']) / 'file-digests.json'
            try:
                value = json.loads(_file.read_text())
                _cache = value.get('files', {}) if isinstance(value, dict) and value.get('schema') == 2 else {}
                if not isinstance(_cache, dict):
                    _cache = {}
            except (OSError, ValueError):
                _cache = {}
            atexit.register(flush)
        entry = _cache.get(key)
        if (settled and isinstance(entry, list) and len(entry) == 2 and entry[0] == before
                and isinstance(entry[1], str) and len(entry[1]) == 64
                and all(c in '0123456789abcdef' for c in entry[1])):
            return entry[1]
    digest = hashlib.sha256()
    with resolved.open('rb') as stream:
        if signature(os.fstat(stream.fileno())) != before:
            raise ValueError('file changed before hashing: ' + key)
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
        after = signature(os.fstat(stream.fileno()))
    if before != after or signature(resolved.stat()) != before:
        raise ValueError('file changed while hashing: ' + key)
    result = digest.hexdigest()
    if enabled and settled:
        _cache[key] = [before, result]
        _changed = True
    return result
