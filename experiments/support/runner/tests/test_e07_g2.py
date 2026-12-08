"""Compiler inputs and guest crate layout used by current experiment builds."""
from pathlib import Path
import unittest

from e07_g2_build import host_dependencies


class BuildInputs(unittest.TestCase):
    def test_local_cargo_registry_is_locked_and_cannot_hide_project_inputs(self):
        import hashlib,io,os,tarfile,tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);target=root/'target';deps=target/'release/deps';deps.mkdir(parents=True)
            (root/'vm').mkdir();(root/'vm/main.rs').write_text('project')
            cargo=root/'cache';source=cargo/'registry/src/index/sample-1.0.0/src/lib.rs'
            source.parent.mkdir(parents=True);source.write_bytes(b'locked dependency')
            archive=cargo/'registry/cache/index/sample-1.0.0.crate';archive.parent.mkdir(parents=True)
            with tarfile.open(archive,'w:gz') as bundle:
                info=tarfile.TarInfo('sample-1.0.0/src/lib.rs');info.size=source.stat().st_size
                bundle.addfile(info,io.BytesIO(source.read_bytes()))
            digest=hashlib.sha256(archive.read_bytes()).hexdigest()
            lock=root/'Cargo.lock';lock.write_text('[[package]]\nname="sample"\nversion="1.0.0"\nsource="registry+https://example.invalid/index"\nchecksum="'+digest+'"\n')
            inputs={'vm/main.rs':'hash','Cargo.lock':hashlib.sha256(lock.read_bytes()).hexdigest()}
            dep=deps/'vm.d';dep.write_text('target/release/vm: vm/main.rs '+str(source)+'\n')
            with patch.dict(os.environ,{'CARGO_HOME':str(cargo)}):
                record={}
                self.assertEqual(host_dependencies(root,target,inputs,registry_record=record),['vm/main.rs'])
                self.assertEqual(record['packages'][0]['archive_sha256'],digest)
                self.assertEqual(record['packages'][0]['files'],{'src/lib.rs':hashlib.sha256(source.read_bytes()).hexdigest()})
                with self.assertRaisesRegex(ValueError,'not locked'):
                    host_dependencies(root,target,{'vm/main.rs':'hash'})
                source.write_bytes(b'modified dependency')
                with self.assertRaisesRegex(ValueError,'differs from locked archive'):
                    host_dependencies(root,target,inputs)
                source.write_bytes(b'locked dependency')
                hidden=cargo/'project-include.rs';hidden.write_text('not a registry dependency')
                dep.write_text(dep.read_text().strip()+' '+str(hidden)+'\n')
                with self.assertRaisesRegex(ValueError,'project-include.rs'):
                    host_dependencies(root,target,inputs)

    def test_compiler_dependencies_reject_unrecorded_cross_directory_include(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);target=root/'target';deps=target/'release/deps';deps.mkdir(parents=True)
            (root/'vm').mkdir();(root/'kernel').mkdir()
            (root/'vm/main.rs').touch();(root/'kernel/seal.rs').touch()
            (deps/'vm.d').write_text('target/release/vm: vm/main.rs vm/../kernel/seal.rs\n')
            with self.assertRaisesRegex(ValueError,'kernel/seal.rs'):
                host_dependencies(root,target,{'vm/main.rs':'hash'})
            self.assertEqual(host_dependencies(root,target,{'vm/main.rs':'hash','kernel/seal.rs':'hash'}),
                             ['kernel/seal.rs','vm/main.rs'])

    def test_guest_abi_advertises_only_the_measured_entries_and_imports(self):
        from e07_build import tomllib
        root = Path(__file__).resolve().parents[4]/'contract-examples/txplane_ipc_object/modules'
        for member in ('ipc_a', 'ipc_b'):
            manifest = tomllib.loads((root/member/'Cargo.toml').read_text())
            abi = manifest['package']['metadata']['txplane']['contract_manifest']
            entries = [(e['name'], e['entry_id']) for e in abi['entries']]
            expected = [('scale_ro', 0), ('scale_rw', 1)]
            self.assertEqual(entries, expected if member == 'ipc_a' else [*expected, ('prepare', 2)])
            imports = [(e['import_id'], e['target_contract'], e['target_entry_id']) for e in abi.get('call_imports', [])]
            self.assertEqual(imports, [(0, 'self::ipc_b', 0), (1, 'self::ipc_b', 1)] if member == 'ipc_a' else [])

    def test_shared_guest_is_inside_each_module_cache_input_tree(self):
        root=Path(__file__).resolve().parents[4]
        for name in ('ipc_a','ipc_b'):
            path=root/'contract-examples/txplane_ipc_object/modules'/name/'src/transport.rs'
            self.assertTrue(path.is_file())
            self.assertEqual(path.read_bytes(),(root/'contract-examples/txplane_ipc_object/guest.rs').read_bytes())

if __name__=='__main__':unittest.main()
