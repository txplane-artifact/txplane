"""Mixed-state object/word rejection gates, separate from performance samples."""
import argparse
import json
from pathlib import Path

from e05_comp import command, write
from e07_g3_matrix import PLACEMENTS
from e07_g3_mixed import request, root_payload, verify
from e07_security import ROOT, sha
from real_evidence import require


def mutated_request(build, placement, s, obj, offset):
    value = request(build, placement, s, 1, 1, steps=[('negative', None), ('recovery', None)])
    data = [bytearray.fromhex(o['data_hex']) for o in value['genesis']['objects'][:4]]
    # Token 0 remains bound to the original bytes. Change the actual imported
    # object, NOT an already-computed decision sent to Host. The recovery token
    # matches the new state, inside the same Factory following rollback.
    data[obj][offset] ^= 1
    value['genesis']['objects'][obj]['data_hex'] = data[obj].hex()
    value['vectors'][0]['recipe']['steps'][1]['payload_hex'] = root_payload(data, 1, 1, 0, 1)
    return value


def run(build, output, cpu=None):
    build, output = Path(build).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    results = []
    # Every body plus first/middle/last word; a large last-word test catches
    # truncation/wrong extent at the 1 MiB endpoint. This is not a new timing axis.
    cases = [(1024, obj, off) for obj in range(4) for off in (0, 128, 252)]
    cases += [(1048576, 3, 262140)]
    for placement in PLACEMENTS:
        binary = build / (('host' if placement == 'host-reference' else 'plain') + '-off-driver')
        for s, obj, offset in cases:
            cell = output / placement / f'{s}-object{obj}-offset{offset}'
            cell.mkdir(parents=True)
            value = mutated_request(build, placement, s, obj, offset)
            write(cell / 'request.json', value)
            argv = (['taskset', '-c', str(cpu)] if cpu is not None else []) + [binary, '--control-sequence', cell / 'request.json', cell / 'raw.jsonl']
            command(['env', '-u', 'TXPLANE_CACHE_ROOT', *argv], ROOT, cell)
            result = verify(cell)
            write(cell / 'verification.json', result)
            require([r['allowed'] for r in result['results']] == [False, True], 'mutation/recovery did not execute')
            results.append(dict(directory=str(cell.relative_to(output)), placement=placement,
                                S=s, object=obj, offset=offset, raw_sha256=sha(cell / 'raw.jsonl')))
            print(placement, s, obj, offset, 'PASS', flush=True)
    report = dict(status='PASS', cells=len(results), transactions=2 * len(results),
                  expected_rejections=len(results), recoveries=len(results), cases=results,
                  scope='Actual object mutation rejection plus same-Factory recovery; no timing claim.')
    write(output / 'verification.json', report)
    return {k: v for k, v in report.items() if k != 'cases'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpu', type=int)
    args = parser.parse_args()
    print(json.dumps(run(args.build, args.output, args.cpu), indent=2))
