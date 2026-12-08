#!/usr/bin/env python3
"""Compare actual release loops; static stack references are not spill counts."""
import json
from pathlib import Path
import re
import subprocess
import sys

baseline, candidate, output = [Path(p).resolve() for p in sys.argv[1:]]
output.mkdir(parents=True, exist_ok=False)
report = {}
for label, directory in [('baseline', baseline), ('candidate', candidate)]:
    summary = json.loads((directory / 'summary.json').read_text())
    binary = summary['timing_build']['path']
    symbols = subprocess.check_output(['nm', '-S', binary], text=True)
    (output / f'{label}-symbols.txt').write_text(symbols)
    loops = {}
    for line in symbols.splitlines():
        if '21run_formal_loop_bound17h' not in line:
            continue
        address, size, _, name = line.split()
        start, length = int(address, 16), int(size, 16)
        asm = subprocess.check_output(['objdump', '-d', '-C', '--no-show-raw-insn',
            f'--start-address={start}', f'--stop-address={start+length}', binary], text=True)
        (output / f'{label}-{address}.asm').write_text(asm)
        instructions = [m.groups() for m in re.finditer(
            r'^[ \t]*([0-9a-f]+):[ \t]+([a-z][a-z0-9]*)[ \t]*(.*)$', asm, re.M)]
        frames = [int(m.group(1), 16) for _, op, arg in instructions[:20]
                  if op == 'sub' and (m := re.match(r'\$0x([0-9a-f]+),%rsp', arg))]
        calls = [arg for _, op, arg in instructions if op.startswith('call')]
        loops[name] = dict(address=address, code_bytes=length, frame_bytes=frames,
            instructions=len(instructions), entry_mod64=start % 64,
            conditional_jumps=sum(op.startswith('j') and op not in ('jmp', 'jmpq') for _, op, _ in instructions),
            unconditional_jumps=sum(op in ('jmp', 'jmpq') for _, op, _ in instructions),
            rsp_reference_instructions=sum('%rsp' in arg for _, _, arg in instructions), calls=calls)
    report[label] = dict(binary=binary, loops=loops,
        sections=subprocess.check_output(['size', binary], text=True).splitlines()[1])
common = set(report['baseline']['loops']) & set(report['candidate']['loops'])
assert len(common) == 6, 'formal loop monomorphizations changed; inspect dispatch before interpreting'
actual = next(n for n in common if 'h90b625e87df64e50E' in n)
report['actual_reference_quiet_compliance_loop'] = {
    side: report[side]['loops'][actual] for side in ('baseline', 'candidate')}
report['limits'] = ['static counts include cold/error paths; not dynamic costs',
    'rsp references include locals, arguments and spills; not a spill count',
    'no PMU attribution or independent layout experiment']
(output / 'audit.json').write_text(json.dumps(report, indent=2) + '\n')
for label, row in report['actual_reference_quiet_compliance_loop'].items():
    print(label, {k: v for k, v in row.items() if k != 'calls'})
