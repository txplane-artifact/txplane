"""Archive integrity must reject mutations before loading archived oracle code."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('closeout', Path(__file__).with_name('closeout.py'))
closeout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(closeout)


class ArchiveIntegrity(unittest.TestCase):
    def test_changed_missing_extra_and_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / 'raw.json'
            raw.write_text('{"measured": 100}\n')
            closeout.write(root / 'archive-manifest.json', dict(
                schema='txplane.e07.g1-archive.v1', files=closeout.inventory(root)))
            closeout.verify_inventory(root)
            saved = raw.read_bytes()
            raw.write_text('{"measured": 99}\n')
            with self.assertRaisesRegex(ValueError, 'inventory/hash'):
                closeout.verify_inventory(root)
            raw.unlink()
            with self.assertRaisesRegex(ValueError, 'inventory/hash'):
                closeout.verify_inventory(root)
            raw.write_bytes(saved)
            extra = root / 'unsealed.json'
            extra.write_text('{}')
            with self.assertRaisesRegex(ValueError, 'inventory/hash'):
                closeout.verify_inventory(root)
            extra.unlink()
            extra.symlink_to(raw)
            with self.assertRaisesRegex(ValueError, 'symlinks'):
                closeout.verify_inventory(root)
            extra.unlink()
            closeout.verify_inventory(root)


if __name__ == '__main__':
    unittest.main()
