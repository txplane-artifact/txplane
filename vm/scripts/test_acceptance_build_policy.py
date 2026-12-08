#!/usr/bin/env python3
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('policy',Path(__file__).with_name('acceptance-build-policy.py'))
policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(policy)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.repo=self.root/'repo';self.repo.mkdir()
        subprocess.run(['git','init','-q',str(self.repo)],check=True)
        (self.repo/'sub').mkdir()

    def resolve(self,name='source',**env):
        return policy.resolve(self.repo,self.root/'run',name,'software-mmu',env)

    def test_source_reuse_cold_are_orthogonal_to_source_strictness(self):
        for strict in ('0','1'):
            source=self.resolve(TXPLANE_STRICT_SOURCE=strict)
            reuse=self.resolve('reuse',TXPLANE_STRICT_SOURCE=strict)
            cold=self.resolve('cold',TXPLANE_STRICT_SOURCE=strict)
            self.assertEqual(source['artifact_cache'],'0')
            self.assertEqual(reuse['artifact_cache'],'1')
            self.assertEqual(reuse['source_strict'],int(strict))
            self.assertEqual(source['compiler_partition'],reuse['compiler_partition'])
            self.assertNotEqual(cold['compiler_partition'],source['compiler_partition'])
            self.assertEqual(cold['kernel_build_cache'],'0')

    def test_conflicting_legacy_options_and_relative_roots_fail(self):
        for mode,env in [('source',{'TXPLANE_ARTIFACT_CACHE':'1'}),('reuse',{'TXPLANE_ARTIFACT_CACHE':'0'}),
                         ('cold',{'TXPLANE_KERNEL_BUILD_CACHE':'1'}), ('cold',{'RUSTC_WRAPPER':'sccache'}),
                         ('source',{'TXPLANE_CACHE_ROOT':'relative'})]:
            with self.assertRaises(ValueError):self.resolve(mode,**env)

    def test_subdirectory_and_symlink_share_context(self):
        alias=self.root/'alias';alias.symlink_to(self.repo,target_is_directory=True)
        expected=policy.resolve_context(self.repo,{})
        self.assertEqual(expected,policy.resolve_context(self.repo/'sub',{}))
        self.assertEqual(expected,policy.resolve_context(alias,{}))
        self.assertEqual(expected['cache_root'],str(self.root/'.txplane-cache'))

    def test_overrides_and_backend_partition(self):
        value=self.resolve(TXPLANE_CACHE_ROOT=str(self.root/'cache'),TXPLANE_WORKSPACE_ROOT=str(self.root/'ignored'))
        self.assertEqual(value['cache_root'],str(self.root/'cache'))
        host=policy.resolve(self.repo,self.root/'run','source','host-mmu',{})
        self.assertNotEqual(host['compiler_partition'],self.resolve()['compiler_partition'])

    def test_exported_source_requires_explicit_cache_root(self):
        source=self.root/'exported';source.mkdir()
        with self.assertRaises(ValueError):policy.resolve_context(source,{})
        context=policy.resolve_context(source,{'TXPLANE_CACHE_ROOT':str(self.root/'shared')})
        self.assertEqual(context['source_root'],str(source))
        self.assertEqual(context['cache_root'],str(self.root/'shared'))

    def test_linked_worktree_shares_finished_cache_but_not_compiler_partition(self):
        subprocess.run(['git','-C',str(self.repo),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                        'commit','--allow-empty','-qm','fixture'],check=True)
        linked=self.root/'linked'
        subprocess.run(['git','-C',str(self.repo),'worktree','add','--detach',str(linked),'HEAD'],check=True,capture_output=True)
        original=self.resolve()
        other=policy.resolve(linked,self.root/'run2','source','software-mmu',{})
        self.assertEqual(original['artifact_root'],other['artifact_root'])
        self.assertNotEqual(original['compiler_partition'],other['compiler_partition'])


if __name__=='__main__':unittest.main()
