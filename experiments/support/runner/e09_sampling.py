"""Functional inputs and retired R09 expansion for historical raw verification.

The current runner never starts a new paper batch. Keep the old deterministic
expansion so sealed 1+2+100 records can still be independently checked.
"""
from copy import deepcopy
import json
from pathlib import Path

import e09_cases

CASES = {case: e09_cases.NAMES[case] for case in e09_cases.SEQUENCE_CASES}
PAPER = dict(blocks=10, cold=1, warmup=2, steady=100)


def expand(spec, profile):
    if profile not in ('quick', 'debug', 'paper'):
        raise ValueError('unsupported E09 sampling profile')
    result = deepcopy(spec)
    if profile != 'paper':
        return result
    if result.get('sampling') != dict(cold=1, warmup=2, steady=8):
        raise ValueError('paper expansion requires the frozen 1+2+8 development input')
    steps = result['steps']
    if len(steps) <= 11 or any(row['expect'] != 'commit' for row in steps[:11]):
        raise ValueError('missing successful population or negative/recovery suffix')
    cycle = steps[3:11]
    result['steps'] = steps[:3] + [dict(deepcopy(cycle[i % 8]), name='steady-' + str(i))
                                  for i in range(PAPER['steady'])] + steps[11:]
    result['sampling'] = {key: PAPER[key] for key in ('cold', 'warmup', 'steady')}
    return result


def for_run(run, config=None):
    run = Path(run)
    config = config or json.loads((run / 'config/effective.json').read_text())
    spec = json.loads((run / 'config/inputs' / e09_cases.specification(config['case']['id'])).read_bytes())
    return expand(spec, config['profile']['name'])
