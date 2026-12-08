"""Offline PGO identity corruption checks; fixtures are not training evidence."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import e09_pgo as pgo


class ProfileBinding(unittest.TestCase):
    def test_both_build_modes_freeze_source_before_any_native_command(self):
        import e01_build as build
        class FrozenBeforeNative(Exception):
            pass
        real_stat = Path.stat
        def stat(path, *args, **kwargs):
            value = real_stat(path, *args, **kwargs)
            if str(path) == '/':
                fields = list(value);fields[2] = -1
                return os.stat_result(fields)
            return value
        with tempfile.TemporaryDirectory() as temporary:
            for experiment, backend, selected in (('e01-functional', None, None),
                                                  ('e09-application', 'software-mmu', Path('profile'))):
                with self.subTest(experiment=experiment), mock.patch.dict(os.environ, {}, clear=True), \
                        mock.patch.object(Path, 'stat', stat), \
                        mock.patch.object(build, 'configured_options', side_effect=lambda root, options: options), \
                        mock.patch.object(pgo, 'select', return_value={'identity':{'enabled':True}}), \
                        mock.patch.object(build, 'identity', return_value={'source.rs':'a'*64}) as source, \
                        mock.patch.object(build, 'record_source', side_effect=FrozenBeforeNative):
                    with self.assertRaises(FrozenBeforeNative):
                        build._build(Path(temporary), Path(temporary), experiment, 'fixture', (),
                                     e08=False, backend=backend, pgo_build=selected)
                    source.assert_called_once_with(Path(temporary))

    def test_profile_source_and_training_inventory_are_bound_after_relocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def put(name, value):
                (root/name).write_text(json.dumps(value))
            (root/'pgo-profile.profdata').write_bytes(b'unit-fixture-only')
            digest = pgo.sha(root/'pgo-profile.profdata')
            put('pgo-protocol.json', dict(test_fixture=True))
            put('pgo-build.json', dict(variant='pgo-self', profile_sha256=digest))
            put('pgo-training.json', dict(track='self',merged_sha256=digest,
                training_cases=list(range(26)),training_rounds=3,
                raw_files={str(n):'a'*64 for n in range(78)}))
            binding = dict(schema='txplane.e09.production-pgo.v1',adapter_sources={'frontend.rs':'b'*64},
                training_sha256=pgo.sha(root/'pgo-training.json'),
                identity=dict(enabled=True,variant='pgo-self',experiment='/absent/original-training',
                    profile_sha256=digest,protocol_sha256=pgo.sha(root/'pgo-protocol.json'),
                    build_record_sha256=pgo.sha(root/'pgo-build.json')))
            put('pgo-binding.json', binding)
            source = dict(files={'frontend.rs':'b'*64})
            self.assertEqual(pgo.verify(root,binding,source)['status'],'PASS')
            for name in ('pgo-profile.profdata','pgo-protocol.json','pgo-build.json','pgo-training.json'):
                original = (root/name).read_bytes()
                (root/name).write_bytes(original+b' ')
                with self.subTest(name=name),self.assertRaises(ValueError):
                    pgo.verify(root,binding,source)
                (root/name).write_bytes(original)
            with self.assertRaisesRegex(ValueError,'frontend differs'):
                pgo.verify(root,binding,dict(files={'frontend.rs':'c'*64}))
            changed = deepcopy(binding);changed['identity']['enabled']=False
            put('pgo-binding.json',changed)
            with self.assertRaises(ValueError):pgo.verify(root,changed,source)


if __name__ == '__main__':
    unittest.main()
