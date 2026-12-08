"""Experiment inputs shipped in the public checkout and retained for offline replay."""
import hashlib
from pathlib import Path

SCHEMA = "txplane.public-protocol.v1"


def protocol_inputs(lock):
    if (not isinstance(lock, dict) or lock.get("schema") != SCHEMA
            or not isinstance(lock.get("inputs"), dict) or not lock["inputs"]
            or not isinstance(lock.get("documents"), dict) or lock["inputs"].keys() != lock["documents"].keys()):
        raise ValueError("incomplete public experiment protocol")
    for name, relative in lock["inputs"].items():
        if (not name or Path(name).name != name or name in (".", "..", "source.json")
                or not isinstance(relative, str) or not relative or Path(relative).is_absolute()
                or '..' in Path(relative).parts):
            raise ValueError("invalid public protocol path: " + name)
        yield name, relative, lock["documents"][name]


def freeze(root, lock, destination=None):
    root = Path(root).resolve()
    contents = {}
    for name, relative, expected in protocol_inputs(lock):
        path = (root / relative).resolve()
        if not path.is_relative_to(root):
            raise ValueError("invalid public protocol path: " + name)
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("public protocol input changed: " + relative)
        contents[name] = data
    if destination is not None:
        destination = Path(destination)
        destination.mkdir(parents=True, exist_ok=True)
        for name, data in contents.items():
            (destination / name).write_bytes(data)
    return lock
