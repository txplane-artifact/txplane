"""Real cache/identity tests with fake compiler products, never E04 execution."""
from copy import deepcopy
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import control_mutant_build as build
from component_reuse import sha, write

REPORT={'toolchains':{},'linker':{}}


class MutantComponents(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name);self.root=self.base/'repo';self.root.mkdir()
        self.calls=[];self.number=0;self.fail=False
        subprocess.run(['git','init','-q',str(self.root)],check=True)
        (self.root/'Cargo.toml').write_text('[workspace]\nmembers=["kernel","'+build.DRIVER+'"]\n')
        for folder,name in ((build.DRIVER,'driver'),('kernel','kernel')):
            path=self.root/folder;(path/'src').mkdir(parents=True)
            (path/'Cargo.toml').write_text(f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2021"\n')
            (path/'src/lib.rs').write_text('pub fn original() {}\n')
        wrapper=self.root/build.WRAPPER;wrapper.parent.mkdir(parents=True);wrapper.write_text('# fixture wrapper\n')
        (self.root/'kernel/Makefile').write_text('# fixture makefile\n')
        self.commit('initial')
        self.safe=self.base/'safe';(self.safe/'artifacts/symbol-tools/bin').mkdir(parents=True)
        for name in ('symbol-tools/bin/llvm-nm','kernel.elf','kernel-symbols.txt'):
            (self.safe/'artifacts'/name).write_text('safe-'+name)
        self.overlay=dict(kind='fixture-mutation',changes=[
            dict(file=build.DRIVER+'/src/lib.rs',before='before-host',after='after-host'),
            dict(file='kernel/src/lib.rs',before='before-kernel',after='after-kernel')])
        for p in (patch.dict(os.environ,TXPLANE_CACHE_ROOT=str(self.base/'cache'),
                             TXPLANE_TIMING_LOG=str(self.base/'timing.md')),
                  patch.object(build,'configured_environment',side_effect=lambda root,argv,env:env),
                  patch.object(build,'run',side_effect=self.compile)):
            p.start();self.addCleanup(p.stop)

    def commit(self,message):
        subprocess.run(['git','-C',str(self.root),'add','.'],check=True)
        subprocess.run(['git','-C',str(self.root),'-c','user.name=Test','-c','user.email=test@example.invalid',
                        'commit','-qm',message],check=True)

    def compile(self,argv,**kwargs):
        self.calls.append(argv)
        if self.fail:return (1,.01,'finished')
        env=kwargs['env'];stream=kwargs['stdout']
        if argv[0]=='cargo':
            driver=Path(env['CARGO_TARGET_DIR'])/'release/txplane-control-driver'
            driver.parent.mkdir(parents=True,exist_ok=True);driver.write_text('fixture driver');driver.chmod(0o755)
        elif argv[0]=='make':
            values=dict(x.split('=',1) for x in argv if '=' in x)
            Path(values['KERNEL_ELF']).write_text('fixture kernel')
        elif Path(argv[0]).name=='llvm-nm':stream.write('fixture symbols\n')
        else:
            kwargs['stderr'].write('native driver diagnostic\n')
            stream.write(json.dumps(dict(mutations=[json.loads(Path(env['TXPLANE_E04_OVERLAY']).read_text())['kind']])))
        return (0,.01,'finished')

    def build(self,overlay=None,*,kernel_features='security-evidence'):
        self.number+=1;directory=self.base/f'consumer-{self.number}'
        overlay=deepcopy(overlay or self.overlay);write(directory/'overlay/overlay.json',overlay)
        result=build.build_components(self.root,self.safe,directory,self.base/'targets',overlay['kind'],overlay,
                                      REPORT,kernel_features=kernel_features)
        return result,directory

    def test_kernel_diagnostic_features_reach_compiler_and_cache_identity(self):
        self.build()
        kernel_command=next(argv for argv in self.calls if argv[0]=='make')
        self.assertIn('FEATURES=security-evidence',kernel_command)
        self.assertFalse(any('e07-stage-trace' in arg for arg in kernel_command))
        result,_=self.build(kernel_features='security-evidence,fixture-diagnostic')
        self.assertTrue(result['reuse']['host']['hit'])
        self.assertFalse(result['reuse']['kernel']['hit'])
        kernel_command=[argv for argv in self.calls if argv[0]=='make'][-1]
        self.assertIn('FEATURES=security-evidence,fixture-diagnostic',kernel_command)

    def test_new_git_docs_and_output_reuse_both_components_and_original_logs(self):
        first,original=self.build();self.assertEqual(len(self.calls),4)
        (self.root/'README.md').write_text('report update');self.commit('docs')
        second,current=self.build();self.assertEqual(len(self.calls),4)
        self.assertTrue(all(r['hit'] for r in second['reuse'].values()))
        self.assertEqual(first['commands'],second['commands'])
        self.assertEqual(sha(original/'artifacts/driver'),sha(current/'artifacts/driver'))
        self.assertEqual((current/'artifacts/driver').stat().st_mode&0o777,0o755)

    def test_kernel_patch_only_invalidates_kernel_and_target_identity(self):
        first,_=self.build();changed=deepcopy(self.overlay);changed['changes'][1]['after']='new-kernel-overlay'
        second,_=self.build(changed)
        self.assertTrue(second['reuse']['host']['hit']);self.assertFalse(second['reuse']['kernel']['hit'])
        self.assertEqual(len(self.calls),6)
        targets=[next(x for x in a if x.startswith('CARGO_TARGET_DIR=')) for a in self.calls if a[0]=='make']
        self.assertNotEqual(targets[0],targets[1])

    def test_host_source_wrapper_and_flags_are_effective_inputs(self):
        self.build()
        (self.root/build.DRIVER/'src/lib.rs').write_text('pub fn changed() {}\n')
        result,_=self.build();self.assertFalse(result['reuse']['host']['hit']);self.assertTrue(result['reuse']['kernel']['hit'])
        (self.root/build.WRAPPER).write_text('# changed wrapper\n')
        result,_=self.build();self.assertTrue(all(not r['hit'] for r in result['reuse'].values()))
        with patch.dict(os.environ,RUSTFLAGS='--cfg fixture'):
            result,_=self.build();self.assertTrue(all(not r['hit'] for r in result['reuse'].values()))

    def test_corrupt_cache_is_rejected_without_running_compiler(self):
        first,_=self.build();count=len(self.calls)
        (Path(first['reuse']['host']['origin'])/'driver').write_text('tampered')
        with patch.dict(os.environ, TXPLANE_ARTIFACT_POLICY='reuse-only'):
            with self.assertRaisesRegex(ValueError,'product changed'):self.build()
        self.assertEqual(len(self.calls),count)
        rebuilt, out = self.build()
        self.assertFalse(rebuilt['reuse']['host']['hit'])
        self.assertTrue(rebuilt['reuse']['kernel']['hit'])
        self.assertEqual((out/'artifacts/driver').read_text(), 'fixture driver')

    def test_failure_is_retained_and_not_published_as_a_cache_hit(self):
        self.fail=True
        with self.assertRaisesRegex(ValueError,'compiler failed'):self.build()
        self.assertTrue((self.base/'consumer-1/compiler/host/commands.json').is_file())
        self.assertFalse(list((self.base/'cache').rglob('component.json')))

    def test_unchanged_kernel_uses_verified_safe_products_without_compiling_it(self):
        overlay=deepcopy(self.overlay);overlay['changes']=overlay['changes'][:1]
        result,out=self.build(overlay)
        self.assertEqual(set(result['reuse']),{'host'});self.assertEqual(len(self.calls),2)
        self.assertEqual(sha(out/'artifacts/kernel.elf'),sha(self.safe/'artifacts/kernel.elf'))


@contextmanager
def fixture_lease(**kwargs):
    yield ()


class ParallelVariantBuild(unittest.TestCase):
    def test_real_workers_keep_variant_outputs_and_cpu_pools_separate(self):
        from contextlib import ExitStack
        import control_counterfactual as causal
        import component_reuse
        import intra_execution as intra
        cpus=intra.physical_cpus()[:4]
        if len(cpus)<4:self.skipTest('four physical cores required')
        pools=[cpus[:2],cpus[2:]]
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);safe=root/'safe';out=root/'built'
            source=dict(files={},layout={},patch_sha256='fixture')
            write(safe/'source.json',source);write(safe/'build.json',{})
            write(safe/'artifacts/manifest.json',dict(options={}))
            def overlay(repo,folder,kind,files):
                folder.mkdir(parents=True);(folder/'fixture.rs').write_text(kind)
                (folder/'mutation.patch').write_text('fixture patch')
                record=dict(kind=kind,changes=[dict(file='fixture.rs',before='fixture',after=sha(folder/'fixture.rs'))],
                            patch_sha256=sha(folder/'mutation.patch'))
                write(folder/'overlay.json',record);return record
            def component(repo,base,directory,target,kind,record,report,**kwargs):
                products=directory/'artifacts';products.mkdir()
                (products/'driver').write_text(kind)
                write(directory/'worker.json',dict(cpus=sorted(os.sched_getaffinity(0)),
                    jobs=os.environ['CARGO_BUILD_JOBS'],pid=os.getpid()))
                time.sleep(.06)
                return dict(capabilities=dict(mutations=[kind]),reuse={},commands=[])
            for p in (patch.object(causal,'check_build'),patch.object(causal,'source_identity',return_value={}),
                      patch.object(causal,'source_layout',return_value={}),
                      patch.object(causal,'configured_options',return_value={}),
                      patch.object(component_reuse,'resolve_context',return_value={'compiler_root':str(root/'targets')}),
                      patch.object(component_reuse,'preflight',return_value=REPORT),
                      patch.object(causal,'overlay',side_effect=overlay),
                      patch.object(build,'build_components',side_effect=component),
                      patch.object(causal,'exclusive',fixture_lease),patch.object(intra,'exclusive',fixture_lease),
                      patch.object(intra,'lease_environment',return_value={}),
                      patch.object(intra,'allocations',return_value=pools)):
                stack.enter_context(p)
            result=causal.build(root,safe,out)
            self.assertEqual(result['mutations'],list(causal.MUTATIONS))
            self.assertEqual(set(result['manifests']),set(causal.MUTATIONS))
            receipt=json.loads((out/'intra/E04-counterfactual-build/execution.json').read_text())
            rows=[r['value'] for r in receipt['results']]
            self.assertEqual({tuple(row['cpus']) for row in rows}, {tuple(pool) for pool in pools})
            for kind, row in zip(causal.MUTATIONS, rows, strict=True):
                worker=json.loads((out/kind/'worker.json').read_text())
                self.assertEqual(worker['cpus'],row['cpus']);self.assertEqual(worker['jobs'],'2')
                self.assertEqual((out/kind/'artifacts/driver').read_text(),kind)
            self.assertEqual(receipt['outcome'],'finished')
            self.assertLess(max(r['started_ns'] for r in rows[:2]),min(r['finished_ns'] for r in rows[:2]))
            for path in (out/'workspaces').glob('*.json'):
                record=json.loads(path.read_text())
                self.assertEqual(record['state'],'archived')
                self.assertFalse(Path(record['workspace']).exists())
                self.assertTrue(Path(record['workspace']).is_relative_to(root/'targets'))
            failed=root/'failed'
            with patch.object(build,'build_components',side_effect=ValueError('fixture compiler failure')):
                with self.assertRaisesRegex(ValueError,'incomplete'):
                    causal.build(root,safe,failed)
            self.assertFalse((failed/'build.json').exists())
            attempts=[json.loads(p.read_text()) for p in (failed/'workspaces').glob('*.json')]
            self.assertTrue(attempts)
            self.assertTrue(all(Path(r['workspace']).exists() for r in attempts))


if __name__=='__main__':unittest.main()
