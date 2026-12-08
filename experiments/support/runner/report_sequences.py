"""Reuse parsed raw sequences within one report, retaining all validation.

This is a parsing optimization, never a replacement for checksum integrity or
business validation. No object or file signature survives the report context.
"""
import hashlib
from pathlib import Path

from t6_scan import require


def signature(path):
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def content_digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.digest()


class ParsedSequences:
    def __init__(self, raw, reader):
        self.raw = Path(raw).resolve()
        self.reader = reader
        self.values = {}
        self.closed = False

    def __enter__(self):
        require(not self.closed, 'report sequence reader is closed')
        return self

    def __call__(self, path):
        require(not self.closed, 'report sequence reader is closed')
        path = Path(path).absolute()
        require(path.resolve().is_relative_to(self.raw), 'sequence outside report raw directory')
        stamp = signature(path)
        if path in self.values:
            expected, _, value = self.values[path]
            require(stamp == expected, 'raw sequence changed during report')
            return value
        checksum = content_digest(path)
        value = self.reader(path)
        require(signature(path) == stamp, 'raw sequence changed while parsing')
        self.values[path] = stamp, checksum, value
        return value

    def __exit__(self, error_type, error, traceback):
        try:
            if error_type is None:
                for path, (stamp, checksum, _) in self.values.items():
                    require(signature(path) == stamp, 'raw sequence changed during report')
                    # Some filesystems expose identical timestamps for rapid
                    # same-size writes. Metadata alone cannot guard reuse.
                    require(content_digest(path) == checksum, 'raw sequence content changed during report')
        finally:
            self.values.clear()
            self.closed = True
