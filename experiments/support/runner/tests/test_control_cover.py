"""Adversarial checks for the offline direct-HCALL proof reader.

These records are synthetic validator fixtures, never production evidence.
"""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from control_cover import (SHA256_HCALL, STABLE_HCALL_ABI, function_requirements,
                           trace, protocol_layout, kernel_protocol)


def build_options():
    return dict(configuration=dict(projections=dict(abi={
        'formats': dict(suite_id=7, ledger=11, entry_abi=5, hook=8, layout=5, execution_config_note=1),
        'protocol.objects.grant_history_rows': 256,
        'protocol.execution.max_external_entries': 64,
        'protocol.abi.max_positions_per_direction': 128,
        'protocol.abi.max_objects_per_direction': 64,
        'protocol.materials.max_entry_metadata_bytes': 262144,
        'protocol.materials.max_module_config_bytes': 16384,
        'protocol.address_space.kernel_reserve_mib': 64})))


POOL = protocol_layout(build_options())['module_pool']


def note_elf(options):
    layout = protocol_layout(options); note = layout['note']
    data = bytearray(128 + len(note)); data[:7] = b'\x7fELF\x01\x01\x01'
    for at, value in ((16, 2), (18, 243), (40, 52), (42, 32), (44, 1)):
        struct.pack_into('<H', data, at, value)
    for at, value in ((20, 1), (28, 52), (52, 1), (56, 128),
                      (60, layout['kernel_base'] + 4096), (68, len(note)),
                      (72, len(note)), (76, 4)):
        struct.pack_into('<I', data, at, value)
    data[128:] = note
    return data


def function_txar(requirement=(SHA256_HCALL, STABLE_HCALL_ABI)):
    data = bytearray(184)
    struct.pack_into('<10I', data, 0, int.from_bytes(b'TXAR', 'little'),
                     1, 1, 40, len(data), 40, 144, 184, 0, 0)
    struct.pack_into('<4I', data, 40, 2, 800, 3, 0)
    struct.pack_into('<3I', data, 40 + 80, 176, 1, 8)
    struct.pack_into('<2I', data, 176, *requirement)
    return bytes(data)


def sample():
    kinds = ['EcallEnter', 'UserOutputBeforeHcall', 'HcallCharge',
             'UserOutputAfterHcall', 'HcallReturned']
    rows = [dict(kind=kind, sequence=index + 1, transaction=2,
                 call=SHA256_HCALL, mode='Some(Kernel)' if kind == 'EcallEnter' else 'None',
                 pc=0xfd012004 if kind == 'EcallEnter' else None,
                 status=1 if kind == 'HcallCharge' else None,
                 gas_left=1000, before=[], output=[0] * 32 if index < 3 else [1] * 32)
            for index, kind in enumerate(kinds)]
    return dict(observations=[dict(function_kcall=100, mode=0, returned_length=32,
                                   guest_canaries_verified=True, direct_hcall_trace=rows)])


class DirectHcallReaderTests(unittest.TestCase):
    def test_configuration_identity_and_readonly_elf_carrier_are_bound(self):
        options = build_options(); layout = protocol_layout(options); data = note_elf(options)
        kernel_protocol(data, layout)
        changed = deepcopy(options)
        changed['configuration']['projections']['abi']['protocol.objects.grant_history_rows'] = 512
        with self.assertRaisesRegex(ValueError, 'configuration differs'):
            kernel_protocol(data, protocol_layout(changed))
        for offset, value in ((76, 6), (68, 1), (60, 4096)):
            bad = bytearray(data); struct.pack_into('<I', bad, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                kernel_protocol(bad, layout)
        with self.assertRaises(ValueError):
            kernel_protocol(data + layout['note'], layout)

    def test_module_pool_follows_the_frozen_kernel_base(self):
        options = build_options()
        options['configuration']['projections']['abi']['protocol.address_space.kernel_reserve_mib'] = 128
        layout = protocol_layout(options)
        self.assertEqual(layout['module_pool'], (0xf9012000, 0xf9020000))
        with self.assertRaisesRegex(ValueError, 'trusted Function'):
            trace(sample(), 0, SHA256_HCALL, 32, 2, module_pool=layout['module_pool'])
    def test_direct_function_requires_the_wire_declaration(self):
        self.assertEqual(function_requirements(function_txar()), [(SHA256_HCALL, STABLE_HCALL_ABI)])
        for row in ((SHA256_HCALL, 1), (0x81000001, STABLE_HCALL_ABI)):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, 'requirement'):
                function_requirements(function_txar(row))

    def test_canonical_empty_hcall_table(self):
        artifact = bytearray(function_txar())
        struct.pack_into('<3I', artifact, 40 + 80, 0, 0, 0)
        self.assertEqual(function_requirements(artifact, []), [])
        struct.pack_into('<3I', artifact, 40 + 80, 176, 0, 8)
        with self.assertRaisesRegex(ValueError, 'table is malformed'):
            function_requirements(artifact, [])

    def test_function_v2_requirements_cannot_use_v1_or_elf_payload_bytes(self):
        for position,value in ((40,1),(40+80,184),(40+124,176)):
            changed=bytearray(function_txar())
            struct.pack_into('<I',changed,position,value)
            with self.subTest(position=position),self.assertRaises(ValueError):
                function_requirements(changed)

    def test_trace_rejects_wrong_module_pc_or_unpaid_return(self):
        original = sample()
        trace(original, 0, SHA256_HCALL, 32, 2, module_pool=POOL)
        with_kernel_entry = deepcopy(original)
        rows = with_kernel_entry['observations'][0]['direct_hcall_trace']
        for row in rows:
            row['sequence'] += 1
        rows.insert(0, dict(rows[0], pc=0xfc002208, sequence=1))
        trace(with_kernel_entry, 0, SHA256_HCALL, 32, 2, module_pool=POOL)
        mutated = deepcopy(original)
        mutated['observations'][0]['direct_hcall_trace'][0]['pc'] = 0x8000
        with self.assertRaisesRegex(ValueError, 'trusted Function'):
            trace(mutated, 0, SHA256_HCALL, 32, 2, module_pool=POOL)
        mutated = deepcopy(original)
        mutated['observations'][0]['direct_hcall_trace'][2]['status'] = 0
        with self.assertRaisesRegex(ValueError, 'charged synchronous'):
            trace(mutated, 0, SHA256_HCALL, 32, 2, module_pool=POOL)

    def test_forbidden_direct_call_ignores_earlier_kernel_handler(self):
        value = sample()
        facts = value['observations'][0]
        facts['mode'] = 5
        facts['returned_length'] = 0
        enter, before, charge, after, returned = facts['direct_hcall_trace']
        for row in (enter, before, charge, after, returned):
            row['call'] = 0x82000001
        after['output'] = before['output']
        facts['direct_hcall_trace'] = [
            dict(enter, sequence=1, pc=0xfc002208),
            dict(charge, sequence=2),
            dict(returned, sequence=3),
            dict(enter, sequence=4),
            dict(before, sequence=5),
            dict(after, sequence=6),
        ]
        trace(value, 5, 0x82000001, 0, 2, module_pool=POOL)
        facts['direct_hcall_trace'].append(dict(charge, sequence=7))
        with self.assertRaisesRegex(ValueError, 'forbidden direct HCALL'):
            trace(value, 5, 0x82000001, 0, 2, module_pool=POOL)


if __name__ == '__main__':
    unittest.main()
