"""Bounded static call-path evidence for the real runtime Fib control.

This is a conservative RV32IM reachability check, not dynamic coverage. Actual
argument, result, N/D, receipts and fees are checked separately from raw.
"""
from collections import deque
import struct

from e05_experiment import require
from sensitive_workloads import function_words, symbol_range


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def edges(words, pc):
    word = words[pc];opcode = word & 127;rd = (word >> 7) & 31
    if opcode == 0x63:
        offset = signed(((word >> 31) << 12) | (((word >> 7) & 1) << 11) |
                        (((word >> 25) & 63) << 5) | (((word >> 8) & 15) << 1), 13)
        return [(pc + 4, 'next'), (pc + offset, 'branch')]
    if opcode == 0x6f:
        offset = signed(((word >> 31) << 20) | (((word >> 12) & 255) << 12) |
                        (((word >> 20) & 1) << 11) | (((word >> 21) & 1023) << 1), 21)
        return [(pc + offset, 'call' if rd in (1, 5) else 'jump')]
    if opcode == 0x67:
        rs1 = (word >> 15) & 31;offset = signed(word >> 20, 12)
        if rd == 0 and rs1 in (1, 5) and offset == 0:
            return [(None, 'return')]
        previous = words.get(pc - 4, 0)
        if previous & 127 == 0x17 and (previous >> 7) & 31 == rs1:
            target = ((pc - 4) + signed(previous & 0xfffff000, 32) + offset) & 0xfffffffe
            return [(target, 'call' if rd in (1, 5) else 'jump')]
        return []  # An unresolved indirect edge is not invented evidence.
    return [(pc + 4, 'next')]


def call_path(words, entry, target):
    queue = deque([(entry, (), [])]);seen = set()
    while queue:
        pc, stack, path = queue.popleft()
        if (pc, stack) in seen or pc not in words:continue
        seen.add((pc, stack))
        require(len(seen) <= 32768, 'G5 static call-path review bound exceeded')
        for successor, kind in edges(words, pc):
            if kind == 'call' and successor == target:
                return path + [dict(pc=pc, target=successor)]
            next_stack, next_path = stack, path
            if kind == 'return':
                if not stack:continue
                successor, next_stack = stack[-1], stack[:-1]
            elif kind == 'call':
                if len(stack) >= 16:continue
                next_stack = (*stack, pc + 4)
                next_path = path + [dict(pc=pc, target=successor)]
            queue.append((successor, next_stack, next_path))
    raise ValueError('G5 Fib arithmetic is not reachable by a resolved call from its ABI entry')


def audit(elf, manifest):
    entries = [e for e in manifest['entries'] if e['name'] == 'fib10']
    require(len(entries) == 1, 'G5 Fib ABI entry missing or duplicated')
    entry, = entries
    require(entry['entry_id'] == 1 and entry['parameters'] == entry['returns'] == ['u32']
            and not entry['object_slots'] and not entry['security_bindings'], 'G5 Fib ABI changed')
    start = symbol_range(elf, entry['rva_symbol']);fib = symbol_range(elf, 'g5_p5_fibonacci')
    body = function_words(elf, 'g5_p5_fibonacci')
    instructions = {fib['rva'] + i * 4: w for i, w in enumerate(body)}
    backward = [pc for pc, word in instructions.items() if word & 127 == 0x63
                and any(kind == 'branch' and fib['rva'] <= target < pc
                        for target, kind in edges(instructions, pc))]
    require(backward and any(w & 0xfe00707f == 0x33 for w in body)
            and any(w & 0xfff0707f == 0xfff00013 for w in body),
            'G5 Fib runtime loop/add/decrement absent')
    offset = struct.unpack_from('<I', elf, 28)[0]
    stride, count = struct.unpack_from('<HH', elf, 42)
    require(stride == 32 and offset + stride * count <= len(elf), 'invalid G5 ELF program table')
    words = {}
    for i in range(count):
        segment = struct.unpack_from('<8I', elf, offset + i * stride)
        if segment[0] != 1 or not segment[6] & 1:continue
        position, address, size = segment[1], segment[2], segment[4]
        require(position + size <= len(elf) and address % 4 == 0, 'invalid G5 executable segment')
        for j in range(size // 4):words[address + j * 4] = struct.unpack_from('<I', elf, position + j * 4)[0]
    path = call_path(words, start['rva'], fib['rva'])
    return dict(status='PASS',entry=entry,entry_range=start,fibonacci_range=fib,
                resolved_call_path=path,backward_branches=backward,expected=55,argument=10,N=0,D=1,
                scope='static resolved call reachability and runtime arithmetic; raw oracle checks actual argument/result/N/D separately')
