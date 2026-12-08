from pathlib import Path
import tempfile
import unittest

from e07_g3_execution import relocated_reference
from e07_security import sha


class RealRulePortability(unittest.TestCase):
    def test_relocated_bytes_do_not_need_the_original_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root/'context/kernel.elf'
            target.parent.mkdir()
            target.write_bytes(b'independent test artifact')
            reference = dict(path='/absent/original/context/kernel.elf', sha256=sha(target))
            self.assertEqual(relocated_reference(reference, '/absent/original', root), target)
            target.write_bytes(b'changed bytes')
            with self.assertRaisesRegex(ValueError, 'digest differs'):
                relocated_reference(reference, '/absent/original', root)

    def test_original_scope_and_relocated_links_cannot_escape_the_package(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            package = root/'package'
            package.mkdir()
            outside = root/'outside'
            outside.write_bytes(b'ordinary test artifact')
            reference = dict(path='/original/outside', sha256=sha(outside))
            (package/'outside').symlink_to(outside)
            with self.assertRaisesRegex(ValueError, 'escapes evidence'):
                relocated_reference(reference, '/original', package)
            reference['path'] = '/unrelated/outside'
            with self.assertRaisesRegex(ValueError, 'outside original'):
                relocated_reference(reference, '/original', package)
            reference['path'] = '/original/../outside'
            with self.assertRaisesRegex(ValueError, 'invalid original'):
                relocated_reference(reference, '/original', package)


if __name__ == '__main__':
    unittest.main()
