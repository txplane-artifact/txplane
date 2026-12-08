"""Protect exact-image attribution and dynamic caller phase accounting."""
import copy
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import e07_fixed_overhead as fixed


def loadable_elf(payload, *, address=0xfc000000, flags=5, memory_size=None):
    """Small ELF32 unit input, never a measured or historical Kernel artifact."""
    header = bytearray(52)
    header[:16] = b'\x7fELF\x01\x01\x01' + bytes(9)
    struct.pack_into('<HHIIIIIHHHHHH', header, 16,
                     2, 243, 1, address, 52, 0, 0, 52, 32, 1, 0, 0, 0)
    program = struct.pack('<8I', 1, 84, address, address, len(payload),
                          len(payload) if memory_size is None else memory_size, flags, 4)
    return bytes(header) + program + payload


def counted_fibonacci():
    """A complete small unit receipt/profile pair for the real count oracle."""
    observation = dict(host_work=dict(error=None), instruction_mix=dict(
        kernel_steps=3, user_steps_by_view={'100': 2}))
    receipt = dict(status='Committed', changed_objects=[], created_objects=[], deleted_objects=[],
                   returned_hex='37000000', events=[], native_instructions=5,
                   trace=['txplane-workload-observation-v1;' + json.dumps(observation)])
    raw = dict(operation=0, count=1, diagnostic=True, fallback_count=0,
               transactions=[dict(batch=0, receipt=receipt, after=[])])
    profiles = [dict(pre=[0xfc000000, 0, 0xfc000004], post=[0xfc000008], coin=[], user_steps=2)]
    return raw, profiles


class FixedOverheadTests(unittest.TestCase):
    def test_inlined_binding_wins_over_profile_caller(self):
        frames=[dict(function='core::ptr::read_volatile',location='core.rs:1'),
                dict(function='kernel_abi::l2::service_bindings::matches',location='service_bindings.rs:177'),
                dict(function='minikernel::execution_profile::bind_for_transaction',location='profile.rs:148')]
        self.assertEqual(fixed.source_tag(frames,'bind_for_transaction'),'service_binding_admission')

    def test_descriptor_validation_is_module_admission(self):
        frames=[dict(function='kernel_abi::l2::kernel_module_validation::validate_kernel_module_descriptor',location='validation.rs:35'),
                dict(function='minikernel::execution_profile::profile_fits_kernel',location='profile.rs:591'),
                dict(function='minikernel::execution_profile::bind_for_transaction',location='profile.rs:135')]
        self.assertEqual(fixed.source_tag(frames,'bind_for_transaction'),'module_descriptor_admission')

    def test_callee_inherits_callsite_and_return_restores_parent(self):
        tags={4096:'service_binding_admission',8192:None,8196:None,4100:None}
        instructions={4096:0x000010ef,8192:0x00000013,8196:0x00008067,4100:0x00000013}
        categories,_,_=fixed.classify_trace([4096,8192,8196,4100],tags,instructions)
        self.assertEqual(categories,dict(service_binding_admission=3,other_kernel_initialization_and_execution=1))

    def test_segment_boundary_clears_caller_context(self):
        tags={4096:'service_binding_admission',8192:None}
        instructions={4096:0x000010ef,8192:0x00000013}
        categories,_,_=fixed.classify_trace([4096,8192,0,8192],tags,instructions)
        self.assertEqual(categories,dict(service_binding_admission=2,other_kernel_initialization_and_execution=1))
        self.assertNotEqual(fixed.trace_hash([4096,8192,0,8192]),fixed.trace_hash([4096,8192,8192,0]))

    def test_nonidentical_debug_image_is_rejected(self):
        code = struct.pack('<II', 0x00100513, 0x00008067)
        original = loadable_elf(code)
        changes = {
            'loaded bytes': loadable_elf(struct.pack('<II', 0x00200513, 0x00008067)),
            'load address': loadable_elf(code, address=0xfc001000),
            'permissions': loadable_elf(code, flags=7),
            'memory extent': loadable_elf(code, memory_size=len(code) + 4),
        }
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            source = target/'source'; (source/'build/C').mkdir(parents=True)
            (source/'build/C/kernel.elf').write_bytes(original)
            debug = target/'C-limited-symbols.elf'
            debug.write_bytes(original)
            self.assertEqual(fixed.previous.loads(debug), fixed.previous.loads(source/'build/C/kernel.elf'))
            with patch.object(fixed, 'OUT', target), patch.object(fixed, 'SOURCE', source), \
                    patch.object(fixed.subprocess, 'check_output') as tool:
                for label, changed in changes.items():
                    with self.subTest(change=label):
                        debug.write_bytes(changed)
                        with self.assertRaisesRegex(AssertionError, 'debug PT_LOAD mismatch'):
                            fixed.symbolize('C', {0xfc000000})
                tool.assert_not_called()

    def test_missing_kernel_step_is_rejected(self):
        raw, profiles = counted_fibonacci()
        fixed.validate(raw, profiles)
        broken=copy.deepcopy(profiles);broken[0]['pre'].pop(0)
        with self.assertRaisesRegex(AssertionError,'kernel step conservation'):
            fixed.validate(raw,broken)


if __name__=='__main__':unittest.main()
