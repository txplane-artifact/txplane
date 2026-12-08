"""Current TXAR fixture binding and malformed-record regression tests."""
import struct
import tempfile
import unittest
from pathlib import Path

import verify_t7_fixture as verifier


def artifact(module_id, hook_mask):
    # ModuleArtifactMetadataV2: 136 bytes; export row follows the fixed record.
    metadata = [2, module_id, 2, 0, 0x10007, 0x10006, 0x10002, 0x10008, 0x10005,
                0xffffffff, hook_mask, 1024, 1, 0, 176, 1, 16] + [0] * 17
    export = struct.pack('<4I', 0, 0x100, 0, 0)
    errors = b'' if module_id == 16 else struct.pack('<I', 77)
    if errors:
        metadata[23:26] = [192, 1, 4]
    metadata_bytes = struct.pack('<34I', *metadata) + export + errors
    payload = bytearray(52)
    payload[:6] = b'\x7fELF\x01\x01'
    struct.pack_into('<HHI', payload, 16, 3, 243, 1)
    struct.pack_into('<I', payload, 24, 0x100)
    payload_offset = 40 + len(metadata_bytes)
    header = struct.pack('<10I', int.from_bytes(b'TXAR', 'little'), 1, 1, 40,
                         payload_offset + len(payload), 40, len(metadata_bytes),
                         payload_offset, len(payload), 0)
    return bytearray(header + metadata_bytes + payload)


class T7FixtureTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name, (module_id, hook_mask) in verifier.EXPECTED_ARTIFACTS.items():
            (self.root / name).write_bytes(artifact(module_id, hook_mask))

    def mutate_word(self, word, value, metadata=True):
        path = self.root / 'decision_guard_allow.txar'
        data = bytearray(path.read_bytes())
        struct.pack_into('<I', data, (40 if metadata else 0) + word * 4, value)
        path.write_bytes(data)

    def test_current_metadata_v2_and_stable_abi_pass(self):
        verifier.validate_security_artifacts(self.root)

    def test_old_metadata_version_is_rejected(self):
        self.mutate_word(0, 1)
        with self.assertRaisesRegex(verifier.FixtureError, 'metadata v2'):
            verifier.validate_security_artifacts(self.root)

    def test_old_call_and_hook_versions_are_rejected(self):
        for word, old in [(5, 0x10004), (5, 0x10005), (7, 0x10005), (7, 0x10006), (7, 0x10007)]:
            with self.subTest(word=word, old=old):
                path = self.root / 'decision_guard_allow.txar'
                current = path.read_bytes()
                self.mutate_word(word, old)
                with self.assertRaisesRegex(verifier.FixtureError, 'Stable V1 ABI'):
                    verifier.validate_security_artifacts(self.root)
                path.write_bytes(current)

    def test_old_kernel_module_abi_is_rejected(self):
        self.mutate_word(8, 0x10004)
        with self.assertRaisesRegex(verifier.FixtureError, 'Stable V1 ABI'):
            verifier.validate_security_artifacts(self.root)

    def test_service_requirements_are_not_silently_ignored(self):
        # Even an in-bounds service table is not part of this SECURITY fixture.
        self.mutate_word(31, 176)
        self.mutate_word(32, 1)
        self.mutate_word(33, 16)
        with self.assertRaisesRegex(verifier.FixtureError, 'service'):
            verifier.validate_security_artifacts(self.root)

    def test_short_v2_metadata_is_rejected(self):
        self.mutate_word(6, 124, metadata=False)
        with self.assertRaisesRegex(verifier.FixtureError, 'shorter than ModuleArtifactMetadataV2'):
            verifier.load_txar(self.root / 'decision_guard_allow.txar')

    def test_export_cannot_overlap_new_service_table_fields(self):
        self.mutate_word(14, 164)
        with self.assertRaisesRegex(verifier.FixtureError, 'exports table is outside metadata'):
            verifier.load_txar(self.root / 'decision_guard_allow.txar')

    def test_module_and_hook_bindings_still_rejected(self):
        for word, value in ((1, 99), (10, 4)):
            with self.subTest(word=word):
                (self.root / 'decision_guard_allow.txar').write_bytes(artifact(16, 1))
                self.mutate_word(word, value)
                with self.assertRaisesRegex(verifier.FixtureError, 'module/hook mismatch'):
                    verifier.validate_security_artifacts(self.root)


if __name__ == '__main__':
    unittest.main()
