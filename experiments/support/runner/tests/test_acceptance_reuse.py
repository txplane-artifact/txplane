"""Real Git identities and native strict evidence; fixtures are not paper data."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import acceptance_reuse as reuse
from build_storage import record_source
import control_strict
import domain_acceptance


class MaintenanceReuse(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.root = self.home / 'source'
        self.root.mkdir()
        self.git('init', '-q')
        self.put('vm/core.rs', 'fn execute() {}\n')
        checker = Path(reuse.__file__).resolve().parents[3] / 'vm/scripts/e2e-txplane-stable-v1.sh'
        self.put('vm/scripts/e2e-txplane-stable-v1.sh', checker.read_text())
        self.put('experiments/workloads/domain-tradeoff/plan.json', '{"samples":50}\n')
        self.put('experiments/support/runner/domain_experiment.py', '# frozen measurement\n')
        self.put('experiments/support/runner/tests/test_fixture.py', '# old tests\n')
        self.put('docs/guide.md', 'old documentation\n')
        for name in ('acceptance_reuse.py', 'domain_acceptance.py', 'control_strict.py'):
            self.put('experiments/support/runner/' + name, (Path(reuse.__file__).parent / name).read_text())
        release = 'common/txplane_abi/releases/stable-v1'
        for name in ('abi-lock.toml', 'wire-manifest.txt', 'profile-vectors.txt'):
            self.put(release + '/' + name, (Path(reuse.__file__).resolve().parents[3] / release / name).read_text())
        self.original_commit = self.commit()
        self.bundle = self.home / 'bundle'
        self.original = record_source(self.root, self.bundle)
        (self.bundle / 'source-files.json').write_bytes(reuse.encoded(self.original['files']))
        (self.bundle / 'build.json').write_bytes(reuse.encoded(dict(source_commit=self.original_commit)))

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], stderr=subprocess.PIPE, text=True).strip()

    def put(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self):
        self.git('add', '--all')
        self.git('-c', 'user.name=Reuse test', '-c', 'user.email=reuse@test.invalid', 'commit', '-qm', 'fixture')
        return self.git('rev-parse', 'HEAD')

    def maintenance(self):
        self.put('experiments/support/runner/tests/test_fixture.py', '# repaired local tests\n')
        self.put('docs/guide.md', 'new documentation\n')
        self.commit()
        return reuse.create(self.bundle, self.root)

    def test_reuses_measured_source_and_requires_only_changed_test_scope(self):
        before = {p.name: p.read_bytes() for p in self.bundle.iterdir()}
        record = self.maintenance()
        audit = reuse.verify(record, original=self.original, source=self.root)
        self.assertEqual(audit['required_fresh_test_kinds'], ['runner'])
        self.assertFalse(audit['strict_rerun_required'])
        reuse.check_test_origin(record, 'protocol', record['original'])
        reuse.check_test_origin(record, 'runner', record['validation'])
        with self.assertRaisesRegex(ValueError, 'fresh'):
            reuse.check_test_origin(record, 'runner', record['original'])
        proof = domain_acceptance.check_source(self.root, self.bundle, reuse=record)
        self.assertEqual(proof['measurement_commit'], self.original_commit)
        self.assertNotEqual(proof['validation_commit'], self.original_commit)
        self.assertEqual(proof['source_files'], self.original['files'])
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.bundle.iterdir()})

    def test_rejects_system_workload_timer_suite_and_unknown_changes(self):
        for name in ('vm/core.rs', 'experiments/workloads/domain-tradeoff/plan.json',
                     'experiments/support/runner/domain_experiment.py',
                     'vm/scripts/e2e-txplane-stable-v1.sh', 'unclassified.py'):
            with self.subTest(name=name):
                self.git('reset', '--hard', self.original_commit)
                self.git('clean', '-fd')
                self.put(name, 'changed\n')
                self.commit()
                record = reuse.create(self.bundle, self.root)
                with self.assertRaisesRegex(ValueError, 'inputs changed'):
                    reuse.verify(record)
                record['assessment']['measurement_inputs_unchanged'] = True
                with self.assertRaisesRegex(ValueError, 'classification'):
                    reuse.verify(record)

    def test_removing_docs_preserves_measured_inputs(self):
        self.put('docs/extra.md', '# Guide\n')
        self.commit()
        original = self.home / 'docs-bundle'
        record_source(self.root, original)
        (self.root / 'docs/extra.md').unlink()
        self.commit()
        assessment = reuse.verify(reuse.create(original, self.root))
        self.assertTrue(assessment['measurement_inputs_unchanged'])
        self.assertEqual({row['path'] for row in assessment['changes']}, {'docs/extra.md'})
        self.assertEqual(reuse.category('experiments/workloads/other/input.md'), 'measurement')
        self.assertEqual(reuse.category('README.md'), 'measurement')

    def test_link_layout_changes_are_not_hidden_by_identical_bytes(self):
        self.put('vm/same.rs', 'fn execute() {}\n')
        (self.root / 'vm/selected.rs').symlink_to('core.rs')
        self.commit()
        original = self.home / 'linked-bundle'
        record_source(self.root, original)
        (self.root / 'vm/selected.rs').unlink()
        (self.root / 'vm/selected.rs').symlink_to('same.rs')
        self.commit()
        record = reuse.create(original, self.root)
        with self.assertRaisesRegex(ValueError, 'vm/selected.rs'):
            reuse.verify(record)

    def test_dirty_source_changed_proof_and_forged_git_equivalence_fail(self):
        self.put('docs/dirty.md', 'uncommitted\n')
        with self.assertRaisesRegex(ValueError, 'clean'):
            reuse.create(self.bundle, self.root)
        self.commit()
        record = reuse.create(self.bundle, self.root)
        record['policy_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'policy'):
            reuse.verify(record)
        self.put('vm/core.rs', 'fn execute() { panic!(); }\n')
        self.commit()
        with self.assertRaisesRegex(ValueError, 'Git source trees differ'):
            reuse.git_equivalence(self.root, self.original_commit, self.git('rev-parse', 'HEAD'))

    def test_cli_records_assessment_and_preserves_existing_receipts(self):
        self.maintenance()
        output = self.home / 'assessment.json'
        command = [sys.executable, '-B', reuse.__file__, '--bundle', str(self.bundle),
                   '--source', str(self.root), '--output', str(output)]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        before = output.read_bytes()
        self.assertTrue(json.loads(before)['assessment']['measurement_inputs_unchanged'])
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        self.assertEqual(output.read_bytes(), before)
        self.put('vm/core.rs', 'fn changed() {}\n')
        self.commit()
        command[-1] = str(self.home / 'blocked.json')
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2, result.stderr)
        assessment = json.loads(Path(command[-1]).read_text())['assessment']
        self.assertEqual(assessment['blocked_paths'], ['vm/core.rs'])
        self.assertIsNone(assessment['strict_rerun_required'])

    def test_config_comments_reuse_original_strict_and_real_value_change_blocks(self):
        import test_control_strict as fixtures
        import reviewer_materials
        original_text = '[build]\nworkers = 2 # workers\n'
        self.put('txplane.toml', original_text)
        producer = self.commit()
        fixture = fixtures.StrictGateTests('test_non_e04_build_reuses_complete_strict_oracle')
        with patch.object(fixtures, 'COMMIT', producer):
            fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        cache = self.root / 'experiments/results/strict' / producer / 'software-mmu'
        self.put('.git/info/exclude', '/experiments/results/\n')
        cache.mkdir(parents=True)
        original_run = cache / fixture.run.name
        shutil.copytree(fixture.run, original_run)
        self.put('txplane.toml', original_text.replace('# workers', '# translated comment'))
        consumer = self.commit()
        source = record_source(self.root, self.home / 'comment-build')
        for scope in ('all', 'strict-t1-t10'):
            proof = reuse.create_for_source(producer, source, self.root, scope=scope)
            self.assertTrue(reuse.verify(proof)['measurement_inputs_unchanged'])
            self.assertNotEqual(proof['original']['files']['txplane.toml'], proof['validation']['files']['txplane.toml'])
        meta = self.home / 'comment-admission'
        meta.mkdir()
        reviewer_materials.strict_receipt(self.root, meta, consumer)
        verified = json.loads((meta / 'strict-verification.json').read_text())
        self.assertEqual((verified['source_commit'], verified['validation_source_commit']), (producer, consumer))
        self.assertEqual((meta / 'strict-run').resolve(), original_run)
        self.put('txplane.toml', original_text.replace('workers = 2', 'workers = 3'))
        self.commit()
        changed = record_source(self.root, self.home / 'value-build')
        for scope in ('all', 'strict-t1-t10'):
            with self.assertRaisesRegex(ValueError, 'txplane.toml'):
                reuse.create_for_source(producer, changed, self.root, scope=scope)
        with self.assertRaisesRegex(ValueError, 'txplane.toml'):
            control_strict.verify_build(original_run, self.home / 'value-build', source_repo=self.root)

    def test_native_strict_record_can_cross_maintenance_commit_without_relabeling(self):
        import test_control_strict as fixture_module
        fixture = fixture_module.StrictGateTests('test_non_e04_build_reuses_complete_strict_oracle')
        with patch.object(fixture_module, 'COMMIT', self.original_commit):
            fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        record = self.maintenance()
        receipt = self.home / 'reuse.json'
        receipt.write_bytes(reuse.encoded(record))
        current = self.home / 'current-build'
        record_source(self.root, current)
        # Only locate the fixture's real Git database; the entire native strict
        # checker and all child evidence execute normally.
        with patch.object(control_strict, '__file__', str(self.root / 'experiments/support/runner/control_strict.py')):
            result = control_strict.verify_build(fixture.run, current, reuse=receipt)
            self.assertEqual(result['source_commit'], self.original_commit)
            self.assertEqual(result['validation_source_commit'], record['validation']['base_commit'])
            self.assertEqual(result['memory_backend'], 'software-mmu')
            (fixture.run / 'components.log').write_text('PASS\n')
            with self.assertRaises(ValueError):
                control_strict.verify_build(fixture.run, current, reuse=receipt)

    def test_native_strict_automatically_reuses_complete_original_on_applicable_commit(self):
        import test_control_strict as fixture_module
        fixture=fixture_module.StrictGateTests('test_non_e04_build_reuses_complete_strict_oracle')
        with patch.object(fixture_module,'COMMIT',self.original_commit):fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.put('experiments/support/runner/tests/test_fixture.py','# maintained unit fixture\n')
        self.put('contract-examples/txplane_control_security/business.rs','fn e04_only() {}\n')
        self.commit()
        current=self.home/'consumer';record_source(self.root,current)
        before={str(p.relative_to(fixture.run)):reuse.sha(p) for p in fixture.run.rglob('*') if p.is_file()}
        with patch.object(control_strict,'__file__',str(self.root/'experiments/support/runner/control_strict.py')):
            first=control_strict.verify_build(fixture.run,current)
            second=control_strict.verify_build(fixture.run,current,reuse=first['reuse_assessment'])
            self.assertEqual(first,second)
            self.assertEqual(first['source_commit'],self.original_commit)
            self.assertEqual(first['reuse_assessment']['applicability_scope'],'strict-t1-t10')
            self.assertEqual(first['components'],14)
            self.assertEqual(first['memory_backend'],'software-mmu')
            bad=dict(first['reuse_assessment'],applicability_scope='e10-inputs')
            with self.assertRaises(ValueError):control_strict.verify_build(fixture.run,current,reuse=bad)
        self.assertEqual(before,{str(p.relative_to(fixture.run)):reuse.sha(p) for p in fixture.run.rglob('*') if p.is_file()})
        self.put('vm/core.rs','fn execute() { panic!(); }\n');self.commit()
        changed=self.home/'changed';record_source(self.root,changed)
        with patch.object(control_strict,'__file__',str(self.root/'experiments/support/runner/control_strict.py')):
            with self.assertRaisesRegex(ValueError,'inputs changed'):
                control_strict.verify_build(fixture.run,changed)

    def test_diagnostic_derivation_reuses_base_but_freezes_full_live_snapshot(self):
        from source_applicability import live_build
        self.maintenance()
        files,proof=live_build(self.bundle,self.root,'e07-g3-build',self.original['files'])
        self.assertTrue(proof['applicable'])
        self.assertNotEqual(files['docs/guide.md'],self.original['files']['docs/guide.md'])
        with self.assertRaisesRegex(ValueError,'manifest and original'):
            live_build(self.bundle,self.root,'e07-g3-build',dict(self.original['files'],fake='0'*64))
        self.put('vm/core.rs','fn execute() { panic!(); }')
        with self.assertRaisesRegex(ValueError,'relevant source inputs differ'):
            live_build(self.bundle,self.root,'e07-g3-build',self.original['files'])

    def test_v3_offline_acceptance_retains_native_strict_and_test_origins(self):
        import test_control_strict as fixture_module
        from test_domain_acceptance import acceptance_fixture
        fixture = fixture_module.StrictGateTests('test_non_e04_build_reuses_complete_strict_oracle')
        with patch.object(fixture_module, 'COMMIT', self.original_commit):
            fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        (fixture.run / 'component-gate-oracles.log').write_text('Ran 1 tests in 0.001s\n\nOK\n' * 4)
        proof = self.maintenance()
        run, bundle = acceptance_fixture(self.home / 'admission')
        for name in ('source.json', 'source.patch', 'source-files.json'):
            shutil.copy2(self.bundle / name, bundle / name)
        validation = run / 'validation'
        shutil.rmtree(validation / 'strict')
        (validation / 'strict').mkdir()
        for path in fixture.run.iterdir():
            if path.is_file() and path.suffix in ('.log', '.txt', '.tsv'):
                shutil.copy2(path, validation / 'strict' / path.name)
        shutil.copy2(self.root / domain_acceptance.CHECKER, validation / 'strict-checker.sh')
        domain_acceptance.retain_reused_strict(fixture.run, validation, self.original_commit)
        source = domain_acceptance.check_source(self.root, self.bundle, reuse=proof)
        (validation / 'source-proof.json').write_bytes(reuse.encoded(source))
        record = json.loads((validation / 'record.json').read_text())
        record.update(schema=domain_acceptance.REUSE_SCHEMA,
                      source_files_sha256=reuse.sha(bundle / 'source-files.json'))
        for name, row in record['tests'].items():
            row.update(source_files_sha256=record['source_files_sha256'],
                       source_commit=proof['validation' if name == 'runner' else 'original']['base_commit'])
        record['files'] = domain_acceptance._inventory(validation)
        (validation / 'record.json').write_bytes(reuse.encoded(record))
        # No live source or original strict directory remains available.
        shutil.rmtree(self.root)
        shutil.rmtree(fixture.run)
        self.assertTrue(domain_acceptance.optional(run, bundle)['engineering_complete'])
        record['tests']['runner']['source_commit'] = self.original_commit
        (validation / 'record.json').write_bytes(reuse.encoded(record))
        with self.assertRaisesRegex(ValueError, 'fresh'):
            domain_acceptance.optional(run, bundle)
        record['tests']['runner']['source_commit'] = proof['validation']['base_commit']
        native = validation / 'strict-original' / fixture.run.name
        (native / 'components.log').write_text('PASS\n')
        record['files'] = domain_acceptance._inventory(validation)
        (validation / 'record.json').write_bytes(reuse.encoded(record))
        with self.assertRaises(ValueError):
            domain_acceptance.optional(run, bundle)

    def third_source_strict_fixture(self):
        """Three real commits and native child fixtures, never product evidence."""
        import test_control_strict as fixture_module
        from test_domain_acceptance import acceptance_fixture
        fixture = fixture_module.StrictGateTests('test_non_e04_build_reuses_complete_strict_oracle')
        with patch.object(fixture_module, 'COMMIT', self.original_commit):
            fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        (fixture.run / 'component-gate-oracles.log').write_text('Ran 1 tests in 0.001s\n\nOK\n' * 4)
        self.put('docs/guide.md', 'measurement source has documentation maintenance\n')
        measured_commit = self.commit()
        measured_bundle = self.home / 'measured-build'
        measured = record_source(self.root, measured_bundle)
        (measured_bundle / 'source-files.json').write_bytes(reuse.encoded(measured['files']))
        (measured_bundle / 'build.json').write_bytes(reuse.encoded(dict(source_commit=measured_commit)))
        original_files = {str(p.relative_to(fixture.run)): reuse.sha(p)
                          for p in fixture.run.rglob('*') if p.is_file()}
        # The validator's own location is not a repository. The named Git
        # database must still prove the exact original/measurement source pair.
        with patch.object(control_strict, '__file__', str(self.home / 'retained/validator/control_strict.py')):
            verified = control_strict.verify_build(fixture.run, measured_bundle, source_repo=self.root)
        self.assertEqual(verified['source_commit'], self.original_commit)
        self.assertEqual(verified['validation_source_commit'], measured_commit)
        self.assertEqual(original_files, {str(p.relative_to(fixture.run)): reuse.sha(p)
                         for p in fixture.run.rglob('*') if p.is_file()})
        self.put('experiments/support/runner/tests/test_fixture.py', '# repaired validation tests\n')
        validation_commit = self.commit()
        maintenance = reuse.create(measured_bundle, self.root, scope='E03')
        run, bundle = acceptance_fixture(self.home / 'three-source-admission')
        for name in ('source.json', 'source.patch', 'source-files.json'):
            shutil.copy2(measured_bundle / name, bundle / name)
        validation = run / 'validation'
        shutil.rmtree(validation / 'strict')
        (validation / 'strict').mkdir()
        for path in fixture.run.iterdir():
            if path.is_file() and path.suffix in ('.log', '.txt', '.tsv'):
                shutil.copy2(path, validation / 'strict' / path.name)
        domain_acceptance.retain_reused_strict(fixture.run, validation, self.original_commit)
        source = domain_acceptance.check_source(self.root, measured_bundle, reuse=maintenance)
        (validation / 'source-proof.json').write_bytes(reuse.encoded(source))
        applicability = dict(schema=domain_acceptance.STRICT_APPLICABILITY_SCHEMA,
            strict_commit=self.original_commit, measurement_commit=measured_commit, verification=verified)
        (validation / 'strict-applicability.json').write_bytes(reuse.encoded(applicability))
        record = json.loads((validation / 'record.json').read_text())
        record.update(schema=domain_acceptance.REUSE_SCHEMA,
            source_files_sha256=reuse.sha(bundle / 'source-files.json'),
            strict_applicability_sha256=reuse.sha(validation / 'strict-applicability.json'))
        for name, row in record['tests'].items():
            row.update(source_files_sha256=record['source_files_sha256'],
                       source_commit=validation_commit if name == 'runner' else measured_commit)
        record['files'] = domain_acceptance._inventory(validation)
        (validation / 'record.json').write_bytes(reuse.encoded(record))
        self.assertEqual(len({self.original_commit, measured_commit, validation_commit}), 3)
        return run, bundle, fixture

    def test_e03_retains_older_strict_for_new_measurement_and_third_validator(self):
        run, bundle, fixture = self.third_source_strict_fixture()
        shutil.rmtree(self.root)
        shutil.rmtree(fixture.run)
        self.assertTrue(domain_acceptance.optional(run, bundle)['engineering_complete'])

    def test_e03_rejects_rebound_or_narrowed_strict_applicability(self):
        run, bundle, _ = self.third_source_strict_fixture()
        validation = run / 'validation'
        path = validation / 'strict-applicability.json'
        original = json.loads(path.read_text())
        for mutation in ('measurement', 'scope', 'verdict'):
            with self.subTest(mutation=mutation):
                value = json.loads(json.dumps(original))
                if mutation == 'measurement':
                    value['measurement_commit'] = self.original_commit
                elif mutation == 'scope':
                    value['verification']['reuse_assessment']['applicability_scope'] = 'E03'
                else:
                    value['verification']['status'] = 'FAIL'
                path.write_bytes(reuse.encoded(value))
                record = json.loads((validation / 'record.json').read_text())
                record['strict_applicability_sha256'] = reuse.sha(path)
                record['files'] = domain_acceptance._inventory(validation)
                (validation / 'record.json').write_bytes(reuse.encoded(record))
                with self.assertRaises(ValueError):
                    domain_acceptance.optional(run, bundle)

    def test_e03_rejects_corrupt_original_strict_even_with_new_inventory(self):
        run, bundle, fixture = self.third_source_strict_fixture()
        validation = run / 'validation'
        (validation / 'strict-original' / fixture.run.name / 'components.log').write_text('PASS\n')
        record = json.loads((validation / 'record.json').read_text())
        record['files'] = domain_acceptance._inventory(validation)
        (validation / 'record.json').write_bytes(reuse.encoded(record))
        with self.assertRaises(ValueError):
            domain_acceptance.optional(run, bundle)


if __name__ == '__main__':
    unittest.main()
