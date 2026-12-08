import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from e08_group_build import reuse_build


class ReusedArtifacts(unittest.TestCase):
    def test_exact_current_source_bytes_and_probe_required_before_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);origin=root/'origin';origin.mkdir()
            data=b'fixture artifact';(origin/'kernel.elf').write_bytes(data)
            source=dict(base_commit='a'*40,files={'source.rs':'b'*64})
            manifest=dict(schema='txplane.e07.g4-build.v2',compiled_probe='off',source=source['files'],
                files={'kernel.elf':hashlib.sha256(data).hexdigest()})
            def put(value):(origin/'resolved.json').write_text(json.dumps(value))
            put(manifest)
            with patch('e08_group_build.verify_provenance',return_value=source):
                reuse_build(origin,root/'valid','G4','off',source)
                self.assertEqual((root/'valid/kernel.elf').read_bytes(),data)
                reuse_build(origin,root/'new-commit','G4','off',dict(source,base_commit='d'*40))
                reused=json.loads((root/'new-commit/reuse.json').read_text())
                self.assertEqual(reused['source_commit'],'a'*40)
                self.assertEqual(reused['consumer_commit'],'d'*40)
                for kind in ('source','probe','corruption','derivation','escape'):
                    changed=copy.deepcopy(manifest)
                    if kind=='source':changed['source']['source.rs']='c'*64
                    elif kind=='probe':changed['compiled_probe']='trace'
                    elif kind=='corruption':changed['files']['kernel.elf']='0'*64
                    elif kind=='derivation':changed['development_derivation']={}
                    else:changed['files']['../kernel.elf']=changed['files'].pop('kernel.elf')
                    put(changed)
                    with self.subTest(kind=kind),self.assertRaises(ValueError):
                        reuse_build(origin,root/kind,'G4','off',source)
                    self.assertFalse((root/kind).exists())


if __name__=='__main__':unittest.main()
