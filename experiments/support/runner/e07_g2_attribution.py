"""Callgrind parsing and process-wait helpers for recorded attribution studies."""
from collections import defaultdict
import os
import re
import subprocess

from e07_build import sha


def parse_dump(path):
    """Read uncompressed Ir-only output; inclusive = self + immediate call arcs."""
    headers, functions, calls = {}, defaultdict(lambda: {'self_Ir': 0, 'inclusive_Ir': 0}), []
    current = callee = None
    pending = None
    for line in path.read_text().splitlines():
        if line.startswith(('part:', 'events:', 'summary:', 'desc: Trigger:', 'positions:')):
            key, value = line.split(':', 1)
            headers[key] = value.strip()
        elif line.startswith('fn='):
            current = line[3:]
            assert not re.match(r'^\([0-9]+\)', current), 'unexpected compressed function names'
        elif line.startswith('cfn='):
            callee = line[4:]
        elif line.startswith('calls='):
            assert pending is None
            pending = int(line[6:].split()[0])
        elif line and (line[0].isdigit() or line[0] in '+-*'):
            values = line.split()
            if not current or not all(re.fullmatch(r'(?:0x[0-9a-fA-F]+|[0-9]+)', v) for v in values):
                raise ValueError('unexpected cost line: ' + line)
            assert headers['events'] == 'Ir' and len(values) == len(headers['positions'].split()) + 1
            cost = int(values[-1])
            functions[current]['inclusive_Ir'] += cost
            if pending is None:
                functions[current]['self_Ir'] += cost
            else:
                calls.append(dict(caller=current, callee=callee, calls=pending, Ir=cost))
                pending = None
    assert pending is None
    return dict(file=path.name, sha256=sha(path), headers=headers, functions=dict(functions), calls=calls)


def wait_without_polling(process, timeout):
    """Keep the timeout without Python's periodic waitpid/sleep wakeups."""
    import select
    fd=os.pidfd_open(process.pid)
    try:
        if not select.select([fd],[],[],timeout)[0]:
            raise subprocess.TimeoutExpired(process.args,timeout)
        return process.wait()
    finally:os.close(fd)
