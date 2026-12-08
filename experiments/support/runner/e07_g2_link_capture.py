#!/usr/bin/env python3
"""Preserve rustc's temporary final-link objects for the fixed G2 experiment."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    out = Path(os.environ['G2_LINK_CAPTURE'])
    out.mkdir(parents=True, exist_ok=False)
    argv = sys.argv[1:]
    durable = []
    inputs = {}
    for i, arg in enumerate(argv):
        p = Path(arg)
        if p.is_file() and p.suffix in ('.o', '.a', '.rlib', '.so'):
            inputs[str(p.resolve())] = hashlib.sha256(p.read_bytes()).hexdigest()
            target = out / f'{i:04d}-{p.name}'
            shutil.copy2(p, target)
            arg = str(target)
        durable.append(arg)
    (out/'command.json').write_text(json.dumps(dict(
        linker=shutil.which('cc'), original_argv=argv, durable_argv=durable,
        input_hashes=inputs), indent=2)+'\n')
    result = subprocess.run(['cc', *argv])
    (out/'exit.json').write_text(json.dumps({'returncode':result.returncode})+'\n')
    return result.returncode


if __name__ == '__main__':
    sys.exit(main())
