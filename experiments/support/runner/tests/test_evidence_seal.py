import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class EvidenceSealTests(unittest.TestCase):
    def setUp(self):
        import evidence_seal
        self.api = evidence_seal
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ('config', 'raw', 'events'): (self.root/name).mkdir()
        (self.root/'run.json').write_bytes(b'{}\n')
        (self.root/'config/input').write_bytes(b'abcd')

    def test_append_is_linear_and_legacy_full_integrity_accepts_final_seal(self):
        import main as lifecycle
        seal = self.api.EvidenceSeal(self.root)
        seal.checkpoint()
        # Model long sequences without sleeping: older files have passed the
        # timestamp ambiguity window before the next capture/checkpoint.
        future = self.api.time.time_ns()+2*10**9
        with patch.object(self.api.time, 'time_ns', return_value=future):
            for index in range(15):
                seal.verify()
                sample = self.root/'raw'/str(index); sample.mkdir()
                (sample/'sequence.json').write_bytes(b'x'*1024)
                seal.checkpoint()
        expected_bytes = 7+15*1024
        self.assertEqual(seal.hashed_bytes, expected_bytes)
        seal.checkpoint(full=True)
        self.assertEqual(seal.hashed_bytes, expected_bytes*2)
        lifecycle.integrity(self.root, readonly=True)

    def test_same_size_modification_replacement_and_deletion_are_not_resealed(self):
        for change in ('overwrite', 'replace', 'delete'):
            with self.subTest(change=change):
                path = self.root/'config/input'; path.write_bytes(b'abcd')
                seal = self.api.EvidenceSeal(self.root); seal.checkpoint()
                original = (self.root/'checksums.json').read_bytes(); info = path.stat()
                if change == 'replace':
                    replacement = self.root/'other'; replacement.write_bytes(b'wxyz'); replacement.replace(path)
                elif change == 'overwrite': path.write_bytes(b'wxyz')
                else: path.unlink()
                if path.exists(): os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
                with self.assertRaisesRegex(ValueError, 'changed|missing'):
                    seal.checkpoint()
                self.assertEqual((self.root/'checksums.json').read_bytes(), original)
                path.write_bytes(b'abcd')

    def test_full_finish_rejects_content_change_hidden_from_metadata_cache(self):
        seal = self.api.EvidenceSeal(self.root); seal.checkpoint()
        path = self.root/'config/input'; stamp = self.api.signature(path)
        real = self.api.signature
        path.write_bytes(b'wxyz')
        with patch.object(self.api, 'signature', side_effect=lambda p: stamp if p == path else real(p)), \
                patch.object(self.api.time, 'time_ns', return_value=stamp[4]+2*10**9):
            seal.verify()  # Metadata cache is explicitly not the final proof.
            with self.assertRaisesRegex(ValueError, 'changed'):
                seal.checkpoint(full=True)
        self.assertEqual(json.loads((self.root/'checksums.json').read_text())['files']['config/input'],
                         '88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589')

    def test_interrupted_new_capture_retained_and_next_process_has_no_cache(self):
        seal = self.api.EvidenceSeal(self.root); seal.checkpoint()
        (self.root/'raw/partial').write_bytes(b'incomplete raw')
        seal.checkpoint(full=True)
        restarted = self.api.EvidenceSeal(self.root, existing=True)
        self.assertEqual(restarted.hashed_bytes, 21)
        self.assertEqual((self.root/'raw/partial').read_bytes(), b'incomplete raw')
        self.assertEqual(restarted.expected, seal.expected)

    def test_seal_tampering_symlink_and_unexpected_append_fail_verification(self):
        seal = self.api.EvidenceSeal(self.root); seal.checkpoint()
        original = (self.root/'checksums.json').read_bytes()
        (self.root/'checksums.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'seal'): seal.verify()
        (self.root/'checksums.json').write_bytes(original)
        (self.root/'raw/extra').write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError, 'inventory'): seal.verify()
        (self.root/'raw/extra').unlink()
        (self.root/'raw/link').symlink_to(self.root/'config/input')
        with self.assertRaisesRegex(ValueError, 'symlink'): seal.checkpoint()


if __name__ == '__main__': unittest.main()
