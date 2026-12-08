#!/usr/bin/env python3
"""Run the isolated Coin/payload experiment without changing the G4 matrix.

Recipes are copied into a fresh evidence directory before execution. Guest ABI
extensions live only in that run's target/source tree, never the main checkout.
"""
import argparse
import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import e07_coin as api

PAYLOAD_LENGTHS = (0, 256, 512, 1024, 1536, 1640)
PAYLOAD_CELLS = tuple((op, n, length) for op in (2, 3)
                      for n in (1, 8) for length in PAYLOAD_LENGTHS)
ROUTE_ORDERS = ('ABC', 'BCA', 'CAB', 'CBA', 'ACB', 'BAC')


def route_order(block, operation, count, length):
    """Rotate by the stable cell identity, independently of traversal rotation."""
    cell_index = PAYLOAD_CELLS.index((operation, count, length))
    return ROUTE_ORDERS[(block + cell_index) % len(ROUTE_ORDERS)]


def verify_route_orders(index, blocks):
    expected = []
    for block in range(blocks):
        offset = block % len(PAYLOAD_CELLS)
        for op, n, length in PAYLOAD_CELLS[offset:] + PAYLOAD_CELLS[:offset]:
            expected.extend((block, route, op, n, length)
                            for route in route_order(block, op, n, length))
    actual = [(row['block'], row['route'], row['operation'], row['count'], row['payload_bytes'])
              for row in index]
    if actual != expected:
        raise ValueError('sampling order does not match independent cell/route rotations')


def main():
    if not __debug__:
        raise SystemExit('evidence validation requires assertions; do not use python -O')
    os.chdir(api.ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('all', 'verify'))
    parser.add_argument('--run-id', help='Fresh evidence directory name; required for verify')
    args = parser.parse_args()
    if args.action == 'verify' and not args.run_id:
        parser.error('verify requires --run-id')
    run_id = args.run_id or datetime.datetime.now().strftime('g4-%Y%m%d-coin-payload-%H%M%S')
    if not run_id.startswith('g4-') or Path(run_id).name != run_id or run_id in ('.', '..'):
        parser.error('run-id must be one directory name beginning with g4-')
    case = api.ROOT / 'experiments/e07-conditional-sharing/cases/semantic-placement-func'
    out = case / 'evidence' / run_id
    if args.action == 'all':
        if out.exists():
            parser.error('output already exists; use a fresh run-id to preserve evidence')
        recipe = Path(__file__).with_name('e07_coin_payload_recipe')
        shutil.copytree(recipe, out / 'reproduce', ignore=shutil.ignore_patterns('__pycache__'))
        for name in ('setup', 'build', 'finalize_build', 'campaign', 'diagnose', 'analyze', 'publish'):
            subprocess.run([sys.executable, str(out / 'reproduce' / (name + '.py'))],
                           cwd=api.ROOT, check=True)
    else:
        checksums = api.read_json(out / 'checksums.json')
        for name, digest in checksums.items():
            if api.sha(out / name) != digest:
                raise ValueError(f'evidence changed: {name}')
        for name, row in api.read_json(out / 'figures.json').items():
            if api.sha(case / 'figures' / run_id / name) != row['sha256']:
                raise ValueError(f'figure changed: {name}')
        sys.path.insert(0, str(out / 'reproduce'))
        import analyze
        records, result = analyze.fresh_verify()
        negatives = analyze.negative_oracle_audit()
        print(json.dumps(dict(status='PASS', sealed_files=len(checksums),
                              **result, negatives=negatives), indent=2))


if __name__ == '__main__':
    main()
