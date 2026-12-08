"""Dependency and native-evidence gates, without compilers or VM execution."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import source_applicability as policy
import reuse_registry


def source(texts, commit='a'):
    return dict(base_commit=commit*40,dirty=False,
                files={n:hashlib.sha256(t.encode()).hexdigest() for n,t in texts.items()},
                layout={n:dict(mode='100644',target=None) for n in texts})


class Applicability(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.texts={'vm/src/lib.rs':'fn execute() {}',
                    'vm/scripts/e2e-txplane-stable-v1.sh':'run_every_test',
                    'scripts/test-native.sh':'check_native',
                    'chain/txplane-chain/tests/core.rs':'#[test] fn required() {}',
                    'contract-examples/txplane_foundation_acceptance/guest.rs':'fn guest() {}',
                    'README.md':'original report',
                    'experiments/support/runner/tests/test_fixture.py':'# unit fixture'}
        self.old=source(self.texts)
        for n,t in self.texts.items():
            p=self.root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(t)

    def assess(self,changes,scope='strict-t1-t10'):
        return policy.assess(self.old,source(self.texts|changes,'b'),scope,root=self.root)

    def test_commit_documentation_unit_and_e04_only_fixture_are_not_strict_inputs(self):
        result=self.assess({'README.md':'updated report',
                           'experiments/support/runner/tests/test_fixture.py':'# revised unit fixture',
                           'contract-examples/txplane_control_security/business.rs':'fn e04_only() {}'})
        self.assertTrue(result['applicable'])
        self.assertEqual(len(result['unrelated_changes']),3)
        self.assertNotEqual(result['producer_commit'],result['consumer_commit'])

    def test_strict_protects_t9_workloads_but_not_their_documentation(self):
        for name in ('w-callback-v1.json', 'w-app-liquidation-v1.json'):
            path = 'experiments/workloads/' + name
            self.assertEqual(self.assess({path: '{"expected_outcome":"deny"}'})['changed_inputs'], [path])
        self.assertTrue(self.assess({'experiments/workloads/README.md': 'updated guide'})['applicable'])

    def test_native_test_definition_launcher_guest_and_system_changes_block(self):
        for name in list(self.texts)[:5]:
            with self.subTest(name=name):
                self.assertEqual(self.assess({name:'changed'})['changed_inputs'],[name])

    def test_relocated_and_historical_experiment_dependencies_block_reuse(self):
        for folder in ("scripts", "scripts/build_tools"):
            name = folder + "/native_build_policy.py"
            with self.subTest(name=name):
                self.assertEqual(self.assess({name:"changed"}, "E09")["changed_inputs"], [name])
        for folder in ("scripts", "scripts/acceptance"):
            for script in ("t9-type-evidence.py", "t9_suite_inventory.py"):
                name = folder + "/" + script
                with self.subTest(name=name):
                    self.assertEqual(self.assess({name:"changed"}, "E05")["changed_inputs"], [name])

    def test_all_scopes_bind_typed_project_config_and_replay_from_verified_bytes(self):
        name = 'txplane.toml'
        first = '[config]\nlimit = 1_024\nlabel = "value#1"\norder = [1, 2]\n'
        translated = '# translated\n[config]\norder=[1,2]\nlabel="value#1"\nlimit=1024 # note\n'
        original = source(self.texts | {name:first})
        for scope in policy.SCOPES:
            for updated, allowed in ((translated, True), (translated.replace('1024', '2048'), False),
                                     (translated.replace('1024', '1024.0'), False),
                                     (translated.replace('[1,2]', '[2,1]'), False),
                                     (translated.replace('value#1', 'value#2'), False)):
                consumer = source(self.texts | {name:updated}, 'b')
                witnesses = {name:{k:base64.b64encode(v.encode()).decode() for k, v in
                                   (('producer', first), ('consumer', updated))}}
                with self.subTest(scope=scope, updated=updated):
                    proof = policy.assess(original, consumer, scope, root=self.root, witnesses=witnesses)
                    self.assertEqual(proof['applicable'], allowed)
                    self.assertEqual(proof['changed_inputs'], [] if allowed else [name])
                    self.assertEqual(proof['configuration']['file_sha256'],
                                     dict(producer=original['files'][name], consumer=consumer['files'][name]))
                    if allowed:
                        self.assertEqual(policy.verify(proof, original, consumer, scope, root=self.root/'absent'), proof)
                        bad = copy.deepcopy(proof)
                        bad['code_witnesses'][name]['consumer'] = witnesses[name]['producer']
                        with self.assertRaises(ValueError):
                            policy.verify(bad, original, consumer, scope, root=self.root/'absent')

    def test_all_registered_scopes_ignore_unrelated_docs_and_unit_maintenance(self):
        changes={'README.md':'updated','experiments/support/runner/tests/test_fixture.py':'# revised'}
        for scope in policy.SCOPES:
            with self.subTest(scope=scope):self.assertTrue(self.assess(changes,scope)['applicable'])
        self.assertFalse(self.assess({'experiments/e02-authorization/contract.py':'new matrix'},'E02')['applicable'])

    def test_e10_inputs_do_not_depend_on_unrelated_native_tests(self):
        self.assertTrue(self.assess({'chain/txplane-chain/tests/core.rs':'new native test'},'e10-inputs')['applicable'])
        self.assertFalse(self.assess({'chain/txplane-chain/tests/core.rs':'new native test'},'e10-directed')['applicable'])

    def test_compiled_readme_and_link_modes_remain_dependencies(self):
        self.texts['vm/src/lib.rs']='const DOC: &str = include_str!("../../README.md");'
        (self.root/'vm/src/lib.rs').write_text(self.texts['vm/src/lib.rs'])
        self.old=source(self.texts)
        self.assertFalse(self.assess({'README.md':'changed compiled data'})['applicable'])
        new=copy.deepcopy(self.old);new['layout']['vm/src/lib.rs']['mode']='100755'
        self.assertFalse(policy.assess(self.old,new,'strict-t1-t10',root=self.root)['applicable'])

    def test_proof_is_bound_to_pair_scope_policy_and_recomputed_inputs(self):
        new=source(self.texts|{'README.md':'new'},'b')
        proof=policy.require_applicable(self.old,new,'strict-t1-t10',root=self.root)
        self.assertEqual(policy.verify(proof,self.old,new,'strict-t1-t10',root=self.root),proof)
        for key,value in [('consumer_commit','c'*40),('inputs',{}),('policy_sha256','0'*64)]:
            bad=copy.deepcopy(proof);bad[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                policy.verify(bad,self.old,new,'strict-t1-t10',root=self.root)
        with self.assertRaises(ValueError):policy.verify(proof,self.old,new,'e10-directed',root=self.root)

    def test_mixed_module_ignores_only_registered_validation_functions(self):
        name=policy.RUNNER+'e08_group_build.py'
        old='MODE="off"\ndef prepare():\n    return MODE\ndef verify():\n    return 1\n'
        new=old.replace('return 1','return 2')
        before=source(self.texts|{name:old});after=source(self.texts|{name:new},'b')
        witness={name:{'producer':base64.b64encode(old.encode()).decode(),
                       'consumer':base64.b64encode(new.encode()).decode()}}
        proof=policy.assess(before,after,'e08-G3-build',root=self.root,witnesses=witness)
        self.assertTrue(proof['applicable'])
        # Portable verification uses complete, hash-bound source witnesses.
        self.assertEqual(policy.verify(proof,before,after,'e08-G3-build',root=self.root/'absent'),proof)
        bad=copy.deepcopy(proof);bad['code_witnesses'][name]['consumer']=base64.b64encode(old.encode()).decode()
        with self.assertRaises(ValueError):policy.verify(bad,before,after,'e08-G3-build',root=self.root)
        for changed in (new.replace('MODE="off"','MODE="trace"'),new.replace('return MODE','return "other"'),
                        new+'\ndef new_recipe():\n    return 3\n'):
            altered=source(self.texts|{name:changed},'b')
            witness[name]['consumer']=base64.b64encode(changed.encode()).decode()
            self.assertFalse(policy.assess(before,altered,'e08-G3-build',root=self.root,witnesses=witness)['applicable'])

    def test_e04_build_scheduling_maintenance_does_not_hide_definition_or_oracle_changes(self):
        name=policy.RUNNER+'control_counterfactual.py'
        old='MODE="safe"\ndef build():\n    return 1\ndef replacements():\n    return MODE\ndef verify():\n    return True\n'
        before=source(self.texts|{name:old})
        for new,applicable in ((old.replace('return 1','return 2'),True),
                               (old.replace('"safe"','"changed"'),False),
                               (old.replace('return MODE','return None'),False),
                               (old.replace('return True','return False'),False)):
            after=source(self.texts|{name:new,policy.RUNNER+'control_mutant_build.py':'# build adapter'},'b')
            witness={name:{'producer':base64.b64encode(old.encode()).decode(),
                           'consumer':base64.b64encode(new.encode()).decode()}}
            proof=policy.assess(before,after,'E04',root=self.root,witnesses=witness)
            self.assertEqual(proof['applicable'],applicable)

    def test_g2_dependency_policy_keeps_old_inventory_replay(self):
        from e07_g2_isolated_build import input_names
        names={'vm/src/lib.rs','vm/README.md','scripts/test-unit.sh',
               'experiments/support/runner/g2_static_transport.rs'}
        self.assertEqual(set(input_names(names,legacy=True)),names)
        self.assertEqual(set(input_names(names)),{'vm/src/lib.rs','experiments/support/runner/g2_static_transport.rs'})

    def test_g1_completion_repairs_preserve_reuse_but_not_changed_sampling_or_statistics(self):
        collector=policy.RUNNER+'e07_experiment.py'
        adapter=policy.RUNNER+'e07_r06.py'
        statistics=policy.RUNNER+'e07_stats.py'
        originals={collector:'BLOCKS=10\ndef execute():\n    return BLOCKS\ndef collect():\n    return 1\n',
                   adapter:'import subprocess\ndef finish():\n    return "original"\n',
                   statistics:'def interval():\n    return "native"\n'}
        repaired=originals | {collector:originals[collector].replace('return 1','return 2'),
                              adapter:'import sys\n'+originals[adapter],
                              policy.RUNNER+'e07_plot_support.py':'# hash-bound plotting imports'}
        before=source(self.texts|originals)
        def check(texts,scope):
            witnesses={name:dict(producer=base64.b64encode(originals[name].encode()).decode(),
                                 consumer=base64.b64encode(texts[name].encode()).decode())
                       for name in (collector,adapter)}
            after=source(self.texts|texts,'b')
            result=policy.assess(before,after,scope,root=self.root,witnesses=witnesses)
            if result['applicable']:
                self.assertEqual(policy.verify(result,before,after,scope,root=self.root/'absent'),result)
            return result
        for scope in ('E07','e07-G1-evidence'):
            with self.subTest(scope=scope):
                proof=check(repaired,scope)
                self.assertTrue(proof['applicable'])
                self.assertEqual(set(proof['unrelated_changes']),{collector,adapter,policy.RUNNER+'e07_plot_support.py'})
                for name,changed in (
                        (collector,repaired[collector].replace('BLOCKS=10','BLOCKS=9')),
                        (collector,repaired[collector].replace('return BLOCKS','return 1')),
                        (collector,repaired[collector]+'\ndef new_sampler():\n    return 1\n'),
                        (adapter,repaired[adapter].replace('"original"','"changed"')),
                        (adapter,repaired[adapter].replace('import sys','import sys as altered')),
                        (adapter,repaired[adapter]+'import random\n'),
                        (statistics,'def interval():\n    return "changed"\n')):
                    with self.subTest(scope=scope,name=name,changed=changed):
                        self.assertFalse(check(repaired|{name:changed},scope)['applicable'])

    def test_registry_discovers_deep_bundles_without_scanning_raw_or_links(self):
        results=self.root/'experiments/results'
        good=results/'worktree/validation/release/prerequisites/inputs'
        bad=results/'other/raw/deep'
        for p in (good,bad):p.mkdir(parents=True);(p/'schedule.json').write_text('{}')
        (results/'shortcut').symlink_to(good,target_is_directory=True)
        before=sorted(str(p) for p in self.root.rglob('*'))
        with patch.dict(os.environ,TXPLANE_REUSE_ROOTS=''):
            found=list(reuse_registry.candidates(self.root,'schedule.json'))
        self.assertEqual(found,[good])
        decision=reuse_registry.inspect([bad,good],lambda p: {} if p==good else (_ for _ in ()).throw(ValueError('wrong profile')))
        self.assertTrue(decision['hit']);self.assertEqual(decision['rejected'][0]['reason'],'wrong profile')
        self.assertEqual(before,sorted(str(p) for p in self.root.rglob('*')))


if __name__=='__main__':unittest.main()
