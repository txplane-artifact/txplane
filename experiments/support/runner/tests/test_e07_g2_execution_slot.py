"""Regression checks for file-backed code placement in the G2 paired sampler."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g2_execution_slot import ExecutionSlot, PAGE, command, paired_request_bytes, verify_binding


class ExecutionSlotTests(unittest.TestCase):
    def test_mechanism_labels_have_identical_requests_but_guest_inputs_remain_bound(self):
        copy = dict(sequence_id='b00-c00-copy', seed=4, size=65536)
        cow = dict(size=65536, seed=4, sequence_id='b00-c00-cow')
        self.assertEqual(paired_request_bytes(copy), paired_request_bytes(cow))
        self.assertNotEqual(paired_request_bytes(copy), paired_request_bytes(dict(cow, seed=5)))

    def test_static_bytes_one_inode_per_pair_and_resume(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            first, second = root/'copy', root/'cow'
            first.write_bytes(b'A'*PAGE + b'B'*PAGE + b'C'*PAGE)
            second.write_bytes(b'A'*PAGE + b'Z'*PAGE + b'C'*PAGE)
            digests = {p:hashlib.sha256(p.read_bytes()).hexdigest() for p in (first, second)}
            request, result = root/'input', root/'output'
            request.write_bytes(b'first call')
            staged = root/'trial'
            slot = ExecutionSlot(staged)
            seen = {}
            with slot.launch('pair 1', first, digests[first], request, result) as original:
                verify_binding(seen, 'pair 1', digests[first], original)
                self.assertEqual(original['changed_file_pages'], 3)
                self.assertFalse(slot.driver.samefile(first))
                (staged/'result.json').write_bytes(b'receipt 1')
            self.assertEqual(result.read_bytes(), b'receipt 1')
            result.unlink()
            resumed = ExecutionSlot(staged)
            with resumed.launch('pair 1', second, digests[second], request, result) as changed:
                verify_binding(seen, 'pair 1', digests[second], changed)
                self.assertEqual(changed['changed_file_pages'], 1)
                self.assertEqual(slot.driver.read_bytes(), second.read_bytes())
                self.assertEqual((staged/'request.json').read_bytes(), request.read_bytes())
            with resumed.launch('pair 2', second, digests[second], request, result) as next_pair:
                self.assertNotEqual(next_pair['generation'], original['generation'])
                self.assertEqual(next_pair['changed_file_pages'], 3)
                with self.assertRaises(ValueError):
                    verify_binding(seen, 'pair 1', digests[second], dict(next_pair,group='pair 1'))
            resumed.finish()
            self.assertFalse(staged.exists())
            self.assertEqual(hashlib.sha256(first.read_bytes()).hexdigest(), digests[first])
            self.assertEqual(hashlib.sha256(second.read_bytes()).hexdigest(), digests[second])

    def test_preserves_interrupted_response_and_checks_full_elf(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            binary, request, result = root/'elf', root/'request', root/'result'
            binary.write_bytes(b'elf')
            request.write_bytes(b'{}')
            slot = ExecutionSlot(root/'trial')
            leftover = slot.directory/'result.json'
            leftover.write_bytes(b'interrupted')
            with self.assertRaises(ValueError):
                with slot.launch('same', binary, 'wrong hash', request, result):
                    self.fail('unverified image executed')
            self.assertEqual([p.read_bytes() for p in (slot.directory/'interrupted').iterdir()], [b'interrupted'])
            self.assertEqual(command(slot.directory, 18)[6], str(slot.driver))
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            with self.assertRaises(RuntimeError):
                with slot.launch('same', binary, digest, request, result):
                    leftover.write_bytes(b'partial response')
                    raise RuntimeError('simulated interrupted child')
            self.assertEqual(result.read_bytes(), b'partial response')
