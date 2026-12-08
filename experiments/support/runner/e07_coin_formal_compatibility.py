#!/usr/bin/env python3
"""Check both Kernel variants against the historical frozen G4 Host."""
import argparse
import os
import shutil
from pathlib import Path

import e07_coin as coin
from performance_host import exclusive, selected_cpu


def check(before, after, reference, output):
    cpu = selected_cpu()
    assert cpu == coin.read_json(reference / 'sampling.json')['cpu']
    historical = reference / 'build'
    host = historical / 'driver-off'
    manifest = coin.read_json(historical / 'manifest.json')
    assert coin.sha(host) == manifest['files']['driver-off']['sha256']
    for build in (before, after):
        build_manifest = coin.read_json(build / 'manifest.json')
        for name, entry in build_manifest['files'].items():
            assert coin.sha(build / name) == entry['sha256'], (build, name)
        for name in ('user.bpa', 'coin-function.txar'):
            assert coin.sha(build / name) == coin.sha(historical / name)
    output.mkdir(parents=True, exist_ok=False)
    shutil.copy2(__file__, output / 'compatibility-script.py')
    env = {k: v for k, v in os.environ.items() if k != 'TXPLANE_PERF_CPU'}
    env['TXPLANE_MEMORY_BACKEND'] = 'software-mmu'
    effects, index, transactions = {}, [], 0
    with exclusive():
        for variant, build in [('before', before), ('after', after)]:
            for route in coin.ROUTES:
                for op, n in coin.CELLS:
                    name = f'{variant}-{route}-op{op}-n{n}'
                    req, rawpath = output / (name + '.request.json'), output / (name + '.json')
                    coin.write(req, coin.request(build, route, op, n, quick=True))
                    coin.run(['taskset', '-c', str(cpu), host, '--coin-sequence', req, rawpath],
                             output / (name + '.log'), env)
                    raw = coin.read_json(rawpath)
                    assert (raw['operation'], raw['count']) == (op, n)
                    assert raw['driver_sha256'] == coin.sha(host)
                    assert raw['kernel_sha256'] == coin.sha(build / route / 'kernel.elf')
                    effects[variant, route, op, n] = coin.verify(raw)
                    transactions += len(raw['transactions'])
                    index.append(dict(name=name, variant=variant, route=route, operation=op, count=n,
                                      raw=rawpath.name, sha256=coin.sha(rawpath)))
                    coin.write(output / 'index.json', index)
                    print(name, 'PASS', flush=True)
    for op, n in coin.CELLS:
        rows = [effects[v, r, op, n] for v in ('before', 'after') for r in coin.ROUTES]
        assert all(row == rows[0] for row in rows)
    coin.write(output / 'verification.json', dict(status='PASS', sequences=len(index), verified_transactions=transactions,
        cpu=cpu, driver_sha256=coin.sha(host), scope='historical Host; six-way business consistency; all performance cells and resource rollback'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('before', 'after', 'reference', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    check(*(getattr(args, name).resolve() for name in ('before', 'after', 'reference', 'output')))


if __name__ == '__main__':
    main()
