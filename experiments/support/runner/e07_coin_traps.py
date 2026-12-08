"""Exact fault-site and authenticated Bind/VIEW oracle for reuse cases 25/26."""
import hashlib
import json
import struct

# RISC-V instructions in the exported naked probes; not learned from a trap.
PROBES = {25: ('reuse_stale_view_fault', 18, 0x00052503, 0),
          26: ('reuse_readonly_view_fault', 19, 0x02b52023, 32)}
USER_FAULT = 0xfffffc13  # Stable V1 STATUS_USER_FAULT (-1005)


def probe_sites(bpa):
    """Read basic_probe ELF directly from this suite's frozen BPA V1 payload."""
    header = struct.unpack_from('<4s9I', bpa)
    assert header[:3] == (b'BPA\0', 1, 40), 'requires frozen BPA V1'
    cursor = header[8]
    modules = []
    for _ in range(header[5]):
        unit, size = struct.unpack_from('<II', bpa, cursor)
        cursor += 8
        name = bpa[cursor:cursor+size].decode();cursor += size
        offset, length = struct.unpack_from('<II', bpa, cursor);cursor += 40
        if name == 'basic_probe':
            blob = bpa[offset:offset+length]
            uid, abi, layout, flags, alen, llen, elen = struct.unpack_from('<IBBHIII', blob)
            assert uid == unit and flags == 0 and 20+alen+llen+elen == len(blob)
            modules.append(blob[20+alen+llen:])
    assert len(modules) == 1
    elf = modules[0]
    assert elf[:7] == b'\x7fELF\x01\x01\x01'
    assert struct.unpack_from('<H', elf, 18)[0] == 243, 'not RISC-V'
    shoff = struct.unpack_from('<I', elf, 32)[0]
    shsize, shnum = struct.unpack_from('<HH', elf, 46)
    sections = [struct.unpack_from('<10I', elf, shoff+i*shsize) for i in range(shnum)]
    symbols = {}
    for section in sections:
        if section[1] not in (2, 11):continue
        strings = sections[section[6]]
        names = elf[strings[4]:strings[4]+strings[5]]
        assert section[9] == 16
        for pos in range(section[4], section[4]+section[5], 16):
            name, value, size, info, other, index = struct.unpack_from('<IIIBBH', elf, pos)
            label = names[name:].split(b'\0', 1)[0].decode()
            if label not in {p[0] for p in PROBES.values()}:continue
            assert index != 0 and size == 8 and info & 15 == 2
            text = sections[index]
            assert text[2] & 4, 'probe is not executable'
            offset = text[4]+value-text[3]
            instructions = struct.unpack_from('<II', elf, offset)
            entry = dict(pc=value, instruction=instructions[0])
            assert instructions[1] == 0x00008067, 'probe must return after access'
            assert label not in symbols or symbols[label] == entry
            symbols[label] = entry
    sites = {}
    for op, (name, cause, instruction, offset) in PROBES.items():
        assert name in symbols, ('missing exported probe', name)
        assert symbols[name]['instruction'] == instruction, 'probe access instruction changed'
        sites[str(op)] = dict(symbol=name, cause=cause, pc=symbols[name]['pc'],
                              instruction=instruction, offset=offset)
    return dict(bpa_sha256=hashlib.sha256(bpa).hexdigest(), sites=sites)


def verify_traps(raw, context):
    if raw['operation'] not in PROBES:return
    assert raw['bpa_sha256'] == context['bpa_sha256'], 'wrong USER artifact'
    site = context['sites'][str(raw['operation'])]
    for row in raw['transactions']:
        receipt = row['receipt']
        failure = receipt['failure']
        assert failure['kind'] == 'UserTrap' and failure['error_code'] == USER_FAULT
        assert failure['source_frame_id'] == failure['source_contract_handle'] == 0
        observations = [json.loads(t.split(';', 1)[1]) for t in receipt['trace']
                        if t.startswith('txplane-workload-observation-v1;')]
        assert len(observations) == 1
        observed = observations[0]
        # This fixture has one USER member at base zero. Fail closed if relocated.
        members = [m for d in observed['domain_layouts'] for m in d['members']]
        assert len(members) == 1 and members[0]['artifact_id'] == 100
        assert members[0]['member_base_offset'] == 0
        uid = b'TxPlane/TXUID/v1' + (row['batch']+2).to_bytes(8, 'little') + raw['count'].to_bytes(8, 'little')
        binds = observed['host_work']['coin_bind_views']
        assert len(binds) == sum(r['returned_calls'] for r in observed['host_work']['coin_kcalls'] if r['id'] == 0x434f0101)
        children = [b for b in binds if bytes.fromhex(b['request_hex']) == uid+(0x434f0001).to_bytes(4,'little')]
        assert len(children) == 1, 'missing or ambiguous authenticated child Bind'
        view = bytes.fromhex(children[0]['view_hex'])
        assert len(view) == 24
        kind, grant, object_id, address, length, rights = struct.unpack('<6I', view)
        assert kind == 2 and grant != 0xffffffff and object_id > 0
        assert address != 0 and length == 40 and rights == 1
        trap = bytes.fromhex(observed['terminal_trap_hex'])
        assert len(trap) == 140
        words = struct.unpack('<35I', trap)
        cause, pc, target = words[:3]
        assert cause == site['cause'], 'wrong physical trap cause'
        assert pc == site['pc'], 'fault is outside the sealed access probe'
        assert target == address+site['offset'], 'fault target is not the child VIEW'
        assert words[3+10] == address, 'probe a0 does not match authenticated VIEW'
        if raw['operation'] == 26:
            assert words[3+11] == 999, 'wrong store operand'
