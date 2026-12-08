#!/usr/bin/env python3
"""OPT-011 diagnostic producer differential check using existing G7 semantics.

No provider placement or performance claim. Prior must contain the frozen
software-mmu and host-mmu lifecycle requests/results from R13 acceptance.
"""
import argparse
import os
from pathlib import Path
import e07_coin as coin
from e07_coin_r13_cross_domain import business
from e07_g7_lifecycle import verify
from performance_host import exclusive


def run(prior, kernel, output):
    blob = kernel.read_bytes()
    for marker in (b'OPT011 CALL arguments mismatch', b'OPT011 producer mismatch'):
        if marker not in blob:
            raise ValueError('Kernel lacks the expected diagnostic producer audit code')
    output.mkdir(parents=True, exist_ok=False)
    cases = []
    with exclusive():
        for backend in ('software-mmu', 'host-mmu'):
            driver = prior / f'driver-{backend}-final'
            for scenario in (0, 1, 8, 10, 12):
                name = f'{backend}-{scenario}'
                old_request = coin.read_json(prior / backend / f'after-A-{scenario}.request.json')
                request = dict(old_request, kernel=str(kernel), kernel_sha256=coin.sha(kernel))
                req = output / (name + '.request.json')
                raw_path = output / (name + '.json')
                coin.write(req, request)
                coin.run([driver, '--execution-lifecycle-sequence', req, raw_path],
                         output / (name + '.log'), os.environ | {'TXPLANE_MEMORY_BACKEND': backend})
                raw = coin.read_json(raw_path)
                assert raw['driver_sha256'] == coin.sha(driver)
                assert raw['request_sha256'] == coin.sha(req)
                receipts = verify(raw, request)
                old = coin.read_json(prior / backend / f'after-A-{scenario}.json')
                assert business(raw, receipts) == business(old, verify(old, old_request)), name
                cases.append(dict(case=name, status='PASS', raw_sha256=coin.sha(raw_path),
                                  request_sha256=coin.sha(req), driver_sha256=coin.sha(driver)))
                coin.write(output / 'index.json', cases)
                print('PASS', name, flush=True)
    coin.write(output / 'verification.json', dict(
        status='PASS', scope='V4/V3 canonical producer differential audit, not provider or performance',
        sequences=len(cases), transactions=len(cases)*4, kernel_sha256=coin.sha(kernel),
        script_sha256=coin.sha(__file__), oracle_sha256=coin.sha(Path(__file__).with_name('e07_g7_lifecycle.py')),
        cases=cases))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('prior', 'kernel', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    run(args.prior.resolve(), args.kernel.resolve(), args.output.resolve())
