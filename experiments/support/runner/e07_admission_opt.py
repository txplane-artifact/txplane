#!/usr/bin/env python3
"""Independent before/after admission instruction audit; never edits sealed runs."""
import collections
import bisect
import gzip
import json
import os
from pathlib import Path

import e07_coin as api
import e07_bc_breakdown as bc
import e07_fixed_overhead as fixed
from performance_host import exclusive


def collect(before, after, output, observer):
    output.mkdir(parents=True, exist_ok=False)
    builds = {'before': before, 'after': after}
    for name in ('user.bpa', 'coin-function.txar', 'driver-off', 'driver-diagnostic'):
        assert api.sha(before / name) == api.sha(after / name), name
    env = {key: value for key, value in os.environ.items() if key != 'TXPLANE_PERF_CPU'}
    env['TXPLANE_MEMORY_BACKEND'] = 'software-mmu'
    index, effects, receipts, counts = [], {}, {}, {}
    with exclusive():
        for variant, build in builds.items():
            for route in ('A', 'B', 'C'):
                symbols = bc.symbols((output.parent / (route + '-symbols.elf')) if variant == 'after'
                                     else fixed.OUT / (route + '-limited-symbols.elf')) if route != 'A' or variant == 'after' else []
                if symbols:
                    symbol_image = (output.parent / (route + '-symbols.elf')) if variant == 'after' else fixed.OUT / (route + '-limited-symbols.elf')
                    assert bc.loads(symbol_image) == bc.loads(build / route / 'kernel.elf')
                starts = [lo for lo, _, _ in symbols]
                for op, n in fixed.CELLS:
                    for enabled in (False, True):
                        name = f'{variant}-{route}-op{op}-n{n}-' + ('count' if enabled else 'control')
                        request = api.request(build, route, op, n, diagnostic=True)
                        request.update(measured_transactions=2, warmup_transactions=2)
                        req = output / (name + '.request.json')
                        api.write(req, request)
                        rawpath, log = output / (name + '.json'), output / (name + '.log')
                        driver = observer if enabled else build / 'driver-diagnostic'
                        api.run(['taskset', '-c', '3', driver, '--coin-sequence', req, rawpath], log,
                                dict(env, E07_FIXED_COUNTS='1' if enabled else '0'))
                        raw = api.read_json(rawpath)
                        assert raw['driver_sha256'] == api.sha(driver)
                        assert raw['kernel_sha256'] == api.sha(build / route / 'kernel.elf')
                        assert raw['bpa_sha256'] == api.sha(build / 'user.bpa')
                        projection = api.verify(raw)
                        key = op, n
                        if key in effects:
                            assert projection == effects[key], name
                        effects[key] = projection
                        key = variant, route, op, n
                        sig = [bc.receipt_signature(tx) for tx in raw['transactions']]
                        if key in receipts:
                            assert sig == receipts[key], name
                        receipts[key] = sig
                        if enabled:
                            profiles = fixed.profile_rows(log)
                            fixed.validate(raw, profiles)
                            for tx, profile in zip(raw['transactions'], profiles):
                                physical = collections.Counter()
                                histogram = collections.Counter(profile['pre'] + profile['post'])
                                for pc, frequency in histogram.items():
                                    if not pc:
                                        continue
                                    position = bisect.bisect_right(starts, pc) - 1
                                    if position >= 0 and pc < symbols[position][1]:
                                        physical[symbols[position][2]] += frequency
                                counts[f'{variant}-{route}-op{op}-n{n}-batch{tx["batch"]}'] = dict(
                                    native=tx['receipt']['native_instructions'],
                                    outside_coin=sum(pc != 0 for pc in profile['pre'] + profile['post']),
                                    user=profile['user_steps'], coin=sum(count for _, count in profile['coin']),
                                    physical=dict(physical))
                        for path in (rawpath, log):
                            path.with_suffix(path.suffix + '.gz').write_bytes(gzip.compress(path.read_bytes(), mtime=0))
                            path.unlink()
                        index.append(dict(name=name, raw=name + '.json.gz', log=name + '.log.gz'))
                        api.write(output / 'index.json', index)
                    print('PASS', variant, route, op, n, flush=True)
    api.write(output / 'counts.json', counts)
    differences = []
    for route in ('A', 'B', 'C'):
        for op, n in fixed.CELLS:
            for batch in range(5):
                a, b = (counts[f'{v}-{route}-op{op}-n{n}-batch{batch}'] for v in builds)
                assert a['user'] == b['user'] and a['coin'] == b['coin']
                assert b['native'] - a['native'] == b['outside_coin'] - a['outside_coin']
                differences.append(dict(route=route, operation=op, count=n, batch=batch,
                                        instructions=b['native'] - a['native']))
    api.write(output / 'verification.json', dict(status='PASS', sequences=len(index), transactions=len(index)*5,
        identical_user_module_host=True, cross_route_and_variant_business_equal=True,
        observer_receipts_instruction_mix_memory_ops_equal=True, counts_conserved=True,
        unchanged_user_and_coin_steps=True, differences=differences))
    api.write(output / 'checksums.json', {str(p.relative_to(output)): api.sha(p)
        for p in sorted(output.rglob('*')) if p.is_file()})


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('before', 'after', 'output', 'observer'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    collect(*(getattr(args, name).resolve() for name in ('before', 'after', 'output', 'observer')))
