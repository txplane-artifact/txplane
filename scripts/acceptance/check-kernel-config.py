#!/usr/bin/env python3
"""Check the versioned identity in a complete or stripped ELF32 artifact."""
import argparse
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from txplane_config import ConfigError, NOTE_MAGIC
from txplane_config.integration import project


def check(path, result):
    data = Path(path).read_bytes()
    note = NOTE_MAGIC + bytes.fromhex(result["execution_identity"])
    prefix = b"TXPLANE_EXEC_CONFIG_"
    if data.count(prefix) != 1 or data.count(note) != 1:
        raise ConfigError("missing, duplicate or incompatible Kernel configuration identity")
    offset = data.index(note)
    if data[:7] != b"\x7fELF\x01\x01\x01" or len(data) < 52:
        raise ConfigError("expected little-endian ELF32")
    phoff = struct.unpack_from("<I", data, 28)[0]
    size, count = struct.unpack_from("<HH", data, 42)
    if (struct.unpack_from("<HHI", data, 16) != (2, 243, 1)
            or struct.unpack_from("<H", data, 40)[0] != 52
            or size != 32 or count == 0 or phoff < 52 or phoff + size * count > len(data)):
        raise ConfigError("invalid program header table")
    carriers = []
    loads = []
    for index in range(count):
        kind, start, va, _, filesz, memsz, flags, _ = struct.unpack_from("<8I", data, phoff + index * size)
        if kind != 1:
            continue
        if start + filesz > len(data) or filesz > memsz or va + memsz > 1 << 32:
            raise ConfigError("invalid PT_LOAD extent")
        loads.append((index, va, memsz))
        if start < offset + len(note) and offset < start + filesz:
            if start > offset or offset + len(note) > start + filesz:
                raise ConfigError("partially aliased configuration identity")
            carriers.append((flags, va + offset - start, index))
    if len(carriers) != 1 or not carriers[0][0] & 4 or carriers[0][0] & 2:
        raise ConfigError("Kernel identity must be in exactly one readable, nonwritable PT_LOAD")
    _, address, carrier = carriers[0]
    if any(index != carrier and va < address + len(note) and address < va + memsz
           for index, va, memsz in loads):
        raise ConfigError("aliased configuration identity address")
    return result["execution_identity"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    args = parser.parse_args()
    try:
        print("OK: Kernel execution configuration " + check(args.elf, project()))
    except (ConfigError, OSError, ValueError, struct.error) as error:
        parser.exit(2, f"CONFIG_ERROR: {error}\n")


if __name__ == "__main__":
    main()
