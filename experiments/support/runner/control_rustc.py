#!/usr/bin/env python3
"""E04 compiler wrapper: substitute explicitly sealed crate roots only."""
import json
import os
from pathlib import Path
import sys


def main():
    compiler, *args = sys.argv[1:]
    manifest = json.loads(Path(os.environ['TXPLANE_E04_OVERLAY']).read_text())
    roots = manifest['crate_roots']
    for i, arg in enumerate(args):
        if arg.endswith('.rs') and str(Path(arg).resolve()) in roots:
            args[i] = roots[str(Path(arg).resolve())]
    os.execv(compiler, [compiler, *args])


if __name__ == '__main__':
    main()
