import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import component_reuse as cache
import compiler_command

REPORT={'toolchains':{},'linker':{}}


class Components(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory();self.addCleanup(self.temporary.cleanup)
        self.base=Path(self.temporary.name);self.root=self.base/'repo';self.root.mkdir()
        subprocess.run(['git','init','-q',str(self.root)],check=True)
        (self.root/'Cargo.toml').write_text('[workspace]\nmembers=["unit"]\n')
        (self.root/'unit/src').mkdir(parents=True)
        (self.root/'unit/Cargo.toml').write_text('[package]\nname="unit"\nversion="0.1.0"\nedition="2021"\n')
        (self.root/'unit/src/lib.rs').write_text('pub fn answer()->u32 {42}\n')
        subprocess.run(['git','-C',str(self.root),'add','.'],check=True)
        subprocess.run(['git','-C',str(self.root),'-c','user.name=Test','-c','user.email=test@example.invalid',
                        'commit','-qm','initial'],check=True)
        self.environment=patch.dict(os.environ,TXPLANE_CACHE_ROOT=str(self.base/'cache'),
                                    TXPLANE_TIMING_LOG=str(self.base/'timing.md'))
        self.environment.start();self.addCleanup(self.environment.stop)
        self.product=self.base/'consumer/driver';self.calls=0

    def acquire(self,**options):
        def produce():
            self.calls+=1;self.product.parent.mkdir(exist_ok=True)
            self.product.write_text(str(self.calls));self.product.chmod(0o755)
        return cache.acquire(self.root,'unit',['unit/Cargo.toml'],options,{'driver':self.product},produce,report=REPORT)

    def test_git_docs_and_unrelated_files_do_not_recompile(self):
        first=self.acquire(backend='software')
        (self.root/'README.md').write_text('new report')
        (self.root/'irrelevant.rs').write_text('unrelated')
        subprocess.run(['git','-C',str(self.root),'add','.'],check=True)
        subprocess.run(['git','-C',str(self.root),'-c','user.name=Test','-c','user.email=test@example.invalid',
                        'commit','-qm','docs'],check=True)
        self.product.unlink()
        second=self.acquire(backend='software')
        self.assertTrue(second['hit']);self.assertEqual(first['key'],second['key'])
        self.assertEqual(self.calls,1);self.assertEqual(self.product.read_text(),'1')
        self.assertEqual(self.product.stat().st_mode&0o777,0o755)

    def test_source_flags_and_corrupt_artifacts_are_distinguished(self):
        first=self.acquire(backend='software')
        self.assertFalse(self.acquire(backend='host')['hit'])
        (self.root/'unit/src/lib.rs').write_text('pub fn answer()->u32 {43}\n')
        updated=self.acquire(backend='software');self.assertFalse(updated['hit'])
        self.assertEqual(updated['previous_key'], first['key'])
        self.assertEqual([(row['path'], row['change']) for row in updated['changes']],
                         [('unit/src/lib.rs', 'changed')])
        (Path(updated['origin'])/'driver').write_text('corrupt')
        with patch.dict(os.environ, TXPLANE_ARTIFACT_POLICY='reuse-only'):
            with self.assertRaisesRegex(ValueError, 'product changed'):
                self.acquire(backend='software')
        self.assertEqual(self.calls, 3)
        self.assertFalse(self.acquire(backend='software')['hit'])
        self.assertTrue(self.acquire(backend='software')['hit'])
        self.assertEqual(self.calls, 4)

    def test_extra_directory_filters_maintenance_and_keeps_explicit_generators(self):
        helper='experiments/support/runner/domain_build.py'
        paths={helper:'adapter', 'templates/README.md':'docs', 'templates/generate.py':'generator',
               'scripts/tests/test_build_vm.py':'tests'}
        for name,value in paths.items():
            p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(value)
        calls=[]
        def produce():
            calls.append('compiler');self.product.parent.mkdir(exist_ok=True);self.product.write_text('artifact')
        def acquire():
            return cache.acquire(self.root,'extra',['unit/Cargo.toml'],{}, {'driver':self.product},produce,
                                 report=REPORT,extra=('templates','scripts',helper))
        self.assertFalse(acquire()['hit'])
        for name in (helper,'templates/README.md','scripts/tests/test_build_vm.py'):
            (self.root/name).write_text('maintenance')
            self.assertTrue(acquire()['hit'])
        (self.root/'templates/generate.py').write_text('different generator')
        self.assertFalse(acquire()['hit']);self.assertEqual(len(calls),2)

    def test_legacy_component_with_broad_extra_inputs_is_imported_without_producer(self):
        from build_storage import cache_key, source_layout
        original=self.acquire()
        path=Path(original['origin']);record=json.loads((path/'component.json').read_text())
        (self.root/'README.md').write_text('unrelated report')
        value=record['identity'];value['inputs']['README.md']=cache.sha(self.root/'README.md')
        value['layout']=source_layout(self.root,value['inputs'])
        value['options']['build_helpers']={'domain_build.py':'old bookkeeping helper'}
        key=cache_key('experiment-component-v1',value['inputs'],value['tools'],
                      {k:value[k] for k in ('recipe','options','checkout')},value['layout'])
        record['key']=key;cache.write(path/'component.json',record)
        old=path.with_name(key);path.rename(old)
        before=cache.sha(old/'component.json');self.product.unlink()
        with patch.dict(os.environ,TXPLANE_ARTIFACT_POLICY='reuse-only'):
            result=self.acquire()
        self.assertTrue(result['hit']);self.assertEqual(self.calls,1)
        self.assertEqual(self.product.read_text(),'1')
        self.assertEqual(cache.sha(old/'component.json'),before)
        self.assertIn('compiler_reuse_origin',cache.check_cache(Path(result['origin'])))

    def test_failure_does_not_publish_and_measurement_cannot_compile(self):
        def fail():raise RuntimeError('compiler failed')
        with self.assertRaisesRegex(RuntimeError,'compiler failed'):
            cache.acquire(self.root,'unit',['unit/Cargo.toml'],{}, {'driver':self.product},fail,report=REPORT)
        with patch.dict(os.environ,TXPLANE_ARTIFACT_POLICY='reuse-only'),self.assertRaisesRegex(ValueError,'missing before measurement'):
            self.acquire()
        self.assertEqual(self.calls,0)

    def test_cargo_reuses_real_products_and_keeps_json_consumers_immutable(self):
        target=self.base/'target';target.mkdir();binary=target/'unit'
        argv=['cargo','build','--manifest-path',str(self.root/'unit/Cargo.toml'),'--target-dir',str(target),'--bin','unit']
        log=self.base/'build.log';calls=[]
        def execute(actual):
            calls.append(actual);binary.write_text('native product');binary.chmod(0o755)
            log.write_text(json.dumps(dict(reason='compiler-artifact',executable=str(binary),filenames=[str(binary)]))+'\n')
            return 0,.01,'finished'
        with patch.object(compiler_command,'preflight',return_value=REPORT):
            compiler_command.run(self.root,argv,self.root,{},[log],execute)
            binary.write_text('another feature');log.unlink()
            compiler_command.run(self.root,argv,self.root,{},[log],execute)
        self.assertEqual(len(calls),1)
        retained=Path(json.loads(log.read_text())['executable'])
        self.assertNotEqual(retained,binary);self.assertEqual(retained.read_text(),'native product')
        binary.write_text('concurrent writer')
        self.assertEqual(retained.read_text(),'native product')

    def test_metadata_diagnostics_do_not_change_the_backend_graph(self):
        from e01_build import read_backend_features
        cargo = self.base/'cargo'
        cargo.write_text('#!/bin/sh\nprintf "%s\\n" "Blocking waiting for file lock on package cache" >&2\n'
                         'printf "%s\\n" "$METADATA"\n')
        cargo.chmod(0o755)
        argv = [str(cargo), 'metadata', '--offline', '--locked', '--format-version', '1']
        crates = ['txplane-chain', 'riscv32_vm']
        data = dict(packages=[dict(id=n, name=n) for n in crates],
                    resolve=dict(nodes=[dict(id=n, features=['software-mmu', 'software-mmu-only']) for n in crates]))
        log = self.base/'metadata.log'
        for valid in (True, False):
            content = json.dumps(data) if valid else 'invalid stdout\n'+json.dumps(data)
            compiler_command.run_logged(self.root, argv, self.root, os.environ | {'METADATA':content}, log, timeout=5)
            self.assertEqual(log.with_suffix('.stderr').read_text().strip(), 'Blocking waiting for file lock on package cache')
            self.assertEqual(log.read_text().strip(), content)
            if valid:
                self.assertEqual(set(read_backend_features(log,'software-mmu')['resolved']), set(crates))
            else:
                with self.assertRaisesRegex(ValueError, 'invalid Cargo metadata in .*metadata.log'):
                    read_backend_features(log,'software-mmu')

    def test_two_stream_cache_never_restores_an_old_combined_log(self):
        target = self.base/'target'
        binary = target/'driver'
        target.mkdir()
        argv = ['cargo','build','--bin','unit','--target-dir',str(target),'-p','unit']
        log = self.base/'cargo.log'
        err = log.with_suffix('.stderr')
        calls = []
        def execute(_):
            calls.append(len(logs))
            binary.write_text('executable')
            row = json.dumps(dict(reason='compiler-artifact', executable=str(binary)))
            log.write_text((('old diagnostic\n' if len(logs)==1 else '') + row + '\n'))
            if len(logs)==2:
                err.write_text('cargo diagnostic: '+json.dumps(str(binary))+'\n')
            return 0, .1, 'finished'
        with patch.object(compiler_command, 'preflight', return_value=REPORT):
            for logs in ([log], [log,err], [log,err]):
                compiler_command.run(self.root,argv,self.root,{},logs,execute)
        self.assertEqual(calls, [1,2])
        self.assertEqual(json.loads(log.read_text())['reason'], 'compiler-artifact')
        self.assertEqual(err.read_text(), 'cargo diagnostic: '+json.dumps(str(binary))+'\n')

    def test_llvm_ir_passes_cargo_options_before_the_rustc_separator(self):
        target=self.base/'ir-target';ir=target/'release/deps/unit-test.ll'
        argv=['cargo','rustc','--release','-p','unit','--target-dir',str(target),'--lib','--','--emit=llvm-ir']
        log=self.base/'ir.log';calls=[]
        def execute(actual):
            calls.append(actual)
            self.assertLess(actual.index('--message-format=json-render-diagnostics'),actual.index('--'))
            ir.parent.mkdir(parents=True,exist_ok=True);ir.write_text('original IR')
            log.write_text(json.dumps(dict(reason='compiler-artifact',target=dict(name='unit',kind=['lib']),filenames=[]))+'\n')
            return 0,.01,'finished'
        with patch.object(compiler_command,'preflight',return_value=REPORT):
            compiler_command.run(self.root,argv,self.root,{},[log],execute)
            ir.unlink();log.unlink()
            compiler_command.run(self.root,argv,self.root,{},[log],execute)
        self.assertEqual(len(calls),1);self.assertEqual(ir.read_text(),'original IR')

    def test_concurrent_measurement_does_not_launch_a_compiler(self):
        import process_budget
        with patch.object(process_budget.subprocess,'Popen') as launch:
            with self.assertRaisesRegex(ValueError,'compiler invocation inside concurrent measurement'):
                process_budget.run(['cargo','test','--no-run'],cwd=self.root,timeout=10,
                                   env={'TXPLANE_ARTIFACT_POLICY':'reuse-only'})
            launch.assert_not_called()

    def test_test_harness_and_multiple_packages_use_cargo_dependency_fingerprints(self):
        for argv in (['cargo','test','--no-run'],['cargo','build','--test=integration'],
                     ['cargo','build','-p','one','-p','two']):
            calls=[]
            def execute(actual):calls.append(actual);return (0,.01,'finished')
            with patch.object(compiler_command,'preflight',side_effect=AssertionError('wrong production cache')):
                compiler_command.run(self.root,argv,self.root,{},[],execute)
            self.assertEqual(calls,[argv])

    def test_literal_include_changes_are_inputs_but_other_docs_are_not(self):
        (self.root/'unit/src/lib.rs').write_text('pub const DOC: &str = include_str!("../README.md");\n')
        (self.root/'unit/README.md').write_text('compiled documentation')
        first=self.acquire()
        (self.root/'unit/README.md').write_text('different compiled documentation')
        self.assertFalse(self.acquire()['hit'])
        (self.root/'unit/NOTES.md').write_text('maintenance only')
        self.assertTrue(self.acquire()['hit']);self.assertEqual(self.calls,2)

    def test_nested_recipe_tuples_survive_the_sealed_json_roundtrip(self):
        self.assertFalse(self.acquire(features=('a','b'),guards=[('guard',91,[77])])['hit'])
        self.assertTrue(self.acquire(features=('a','b'),guards=[('guard',91,[77])])['hit'])

    def test_original_compiler_stderr_is_preserved_with_command_audit(self):
        import base64
        directory=self.base/'logs';directory.mkdir()
        (directory/'commands.json').write_text('[]')
        def produce():
            (directory/'build.log').write_text('compiler stdout')
            (directory/'build.stderr').write_text('actual rustc flags')
            (directory/'commands.json').write_text(json.dumps([dict(log='build.log',exit_code=0)]))
        cache.record_commands(directory,'audit.json',produce)
        audit=json.loads((directory/'audit.json').read_text())
        self.assertEqual(base64.b64decode(audit['logs']['build.stderr']['base64']),b'actual rustc flags')

    def test_materialized_guest_reuses_across_output_directories_and_rechecks_sources(self):
        metadata=self.root/'sdk-and-tools/tools/source/gen_contract_meta'
        (metadata/'src').mkdir(parents=True)
        (metadata/'Cargo.toml').write_text('[package]\nname="gen_contract_meta"\nversion="0.1.0"\n')
        (metadata/'src/lib.rs').write_text('pub fn metadata() {}')
        template=self.root/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk'
        template.parent.mkdir(parents=True);template.write_text('artifacts:\n\t@true\n')
        calls=[]
        def build_at(number):
            workspace=self.base/f'generated-{number}';module=workspace/'modules/unit'
            (module/'src').mkdir(parents=True)
            (module/'src/lib.rs').symlink_to(self.root/'unit/src/lib.rs')
            (workspace/'Cargo.toml').write_text('[workspace]\nmembers=["modules/unit"]\n')
            (module/'Cargo.toml').write_bytes((self.root/'unit/Cargo.toml').read_bytes())
            argv=['make','-f',str(template),'PROJECT_NAME=unit',f'MAKEFILE_DIR={module}/','artifacts']
            log=workspace/'compiler.log'
            def execute(actual):
                calls.append(actual)
                for name in ('unit.so','unit.so.provenance.json','package.abi','unit_struct_layouts.yaml',
                             'txplane-depend-compile.toml','.cargo/libunit.so'):
                    path=module/'out'/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('built '+name)
                log.write_text('original compiler transcript');return 0,.01,'finished'
            compiler_command.run(self.root,argv,module,{},[log],execute)
            self.assertEqual((module/'out/unit.so').read_text(),'built unit.so')
            return json.loads(log.with_suffix('.reuse.json').read_text())
        with patch.object(cache,'preflight',return_value=REPORT):
            self.assertFalse(build_at(1)['hit']);self.assertTrue(build_at(2)['hit'])
            (self.root/'unit/src/lib.rs').write_text('pub fn answer()->u32 {43}')
            self.assertFalse(build_at(3)['hit'])
        self.assertEqual(len(calls),2)

    def test_kernel_hit_retains_matching_unstripped_symbols(self):
        kernel=self.root/'kernel';(kernel/'src').mkdir(parents=True)
        (kernel/'Cargo.toml').write_text('[package]\nname="kernel"\nversion="0.1.0"\n')
        (kernel/'src/lib.rs').write_text('pub fn boot() {}')
        target=self.base/'kernel-target';elf=self.base/'kernel.elf';log=self.base/'kernel.log'
        original=target/'riscv32im-unknown-none-elf/release-lto/minikernel'
        argv=['make','-C',str(kernel),'PROFILE=release-lto',f'CARGO_TARGET_DIR={target}',f'KERNEL_ELF={elf}','all']
        calls=[]
        def execute(actual):
            calls.append(actual);original.parent.mkdir(parents=True,exist_ok=True)
            original.write_text('matching symbols');elf.write_text('stripped image');log.write_text('actual compiler')
            return 0,.01,'finished'
        with patch.object(cache,'preflight',return_value=REPORT):
            compiler_command.run(self.root,argv,self.root,{},[log],execute)
            original.write_text('different feature symbols');elf.unlink();log.unlink()
            compiler_command.run(self.root,argv,self.root,{},[log],execute)
        self.assertEqual(len(calls),1)
        self.assertEqual(elf.with_name(elf.name+'.symbols.elf').read_text(),'matching symbols')
        self.assertEqual(original.read_text(),'different feature symbols')

    def test_frozen_registry_revalidates_registered_origins(self):
        from reuse_registry import lookup
        origin=self.base/'bundle';origin.mkdir();(origin/'raw').write_text('original')
        def verify(folder):
            if (folder/'raw').read_text()!='original':raise ValueError('original changed')
        with lookup(self.root,'fixture','key',verify) as (found,publish,decision):
            self.assertIsNone(found);publish(origin)
        with lookup(self.root,'fixture','key',verify) as (found,publish,decision):
            self.assertEqual(found,origin);self.assertTrue(decision['hit'])
        (origin/'raw').write_text('changed')
        with lookup(self.root,'fixture','key',verify) as (found,publish,decision):
            self.assertIsNone(found)
            self.assertFalse(decision['hit'])
            self.assertEqual(decision['rejected_reference']['reason'], 'original changed')
            with self.assertRaisesRegex(ValueError, 'original changed'):
                publish(origin)

    def test_partially_cleaned_bundle_can_be_rebuilt_and_reused(self):
        from reuse_registry import lookup
        old = self.base / 'old'
        new = self.base / 'new'
        def verify(folder):
            if (folder / 'manifest.json').read_bytes() != b'verified':
                raise ValueError('manifest changed')
        old.mkdir()
        (old / 'manifest.json').write_bytes(b'verified')
        with lookup(self.root, 'fixture', 'key', verify) as (_, publish, _):
            publish(old)
        (old / 'manifest.json').unlink()
        with lookup(self.root, 'fixture', 'key', verify, candidates=[old]) as (found, publish, decision):
            self.assertIsNone(found)
            self.assertEqual(decision['rejected_reference']['path'], str(old))
            new.mkdir()
            (new / 'manifest.json').write_bytes(b'verified')
            publish(new)
        with lookup(self.root, 'fixture', 'key', verify) as (found, _, decision):
            self.assertTrue(decision['hit'])
            self.assertEqual(found, new)
        self.assertFalse((old / 'manifest.json').exists())

    def test_invalid_index_is_repaired_only_from_a_verified_candidate(self):
        from reuse_registry import lookup
        index = cache.storage(self.root) / 'references/fixture/key.json'
        index.parent.mkdir(parents=True)
        index.write_text('{')
        new = self.base / 'verified'
        new.mkdir()
        (new / 'proof').touch()
        def verify(folder):
            (folder / 'proof').read_bytes()
        with lookup(self.root, 'fixture', 'key', verify, candidates=[self.base/'absent', new]) as (found, _, decision):
            self.assertEqual(decision['rejected_reference']['path'], str(index))
            self.assertEqual(found, new)
        self.assertEqual(json.loads(index.read_text()), dict(key='key', path=str(new)))


if __name__=='__main__':unittest.main()
