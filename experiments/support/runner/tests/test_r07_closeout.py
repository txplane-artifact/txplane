"""Exercise offline proof transport, R00 bindings and immutable measurements using tiny fixtures."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import r07_closeout as closeout
import release_index as index


class LateEngineeringProof(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)/'checkout'
        policy = self.root/index.POLICY
        policy.parent.mkdir(parents=True)
        shutil.copyfile(Path(index.__file__).resolve().parents[3]/index.POLICY, policy)
        self.base = 'a' * 40
        self.relative = 'experiments/results/E03/paper/original'
        self.parent = self.root/self.relative
        tools = self.parent/'build/inputs/experiments/support/runner'
        tools.mkdir(parents=True)
        run = self.parent/'measurement'
        run.mkdir()
        index.write(self.parent/'source.json', dict(base_commit=self.base, dirty=False))
        (self.parent/'source.patch').write_bytes(b'')
        index.write(self.parent/'build/build.json', dict(source_commit=self.base, source_dirty=False))
        index.write(run/'run.json', dict(profile='paper', build_sha256=index.sha(self.parent/'build/build.json')))
        self.measurement = dict(profile='paper', matrix_complete=True, failures=[], stopping=dict(action='stop-valid'),
                                number=1000, engineering_complete=False, e03_complete=False, e03_pending=['engineering'])
        index.write(run/'population.json', self.measurement)
        # The test oracle writes into its own run. A real production freeze
        # supplies domain_acceptance and domain_experiment from its build.
        (tools/'domain_acceptance.py').write_text("""
import json
def capture(run, build, strict, tests, replay, *, source_dir, return_summary):
    assert return_summary and (strict/'ok').is_file() and source_dir.is_dir()
    (run/'validation').mkdir()
    (run/'validation/source-proof.json').write_text(json.dumps({'validation_commit':'a'*40}))
    (run/'private-write').write_text('only in temporary measurement')
    from domain_experiment import collect
    return collect(run)
""")
        (tools/'domain_experiment.py').write_text("""
import json
def collect(run):
    assert (run/'validation/source-proof.json').is_file()
    data=json.loads((run/'population.json').read_text())
    return dict(data, engineering_complete=True, engineering_validation={'status':'validated'},e03_complete=True,e03_pending=[])
""")
        index.write(self.parent/'completion.json', dict(group='E03', action='all', status='COMPLETED',
                    formal_sampling=True, functional_verified=True, result=dict(measurement=self.measurement,pilot={})))
        ref = dict(path=self.relative+'/completion.json', sha256=index.sha(self.parent/'completion.json'))
        entry = index.template('E03', closeout.CASE, 'paper', 'original', self.relative)
        for role in index.ROLES:
            entry['evidence'][role] = dict(state='recorded', files=[ref])
        entry.update(source=dict(commit=self.base,dirty=False), design_version='OPT-012', contract_version='E03',
                     configuration=dict(sha256=ref['sha256'], flags=[], features=[]), toolchain=dict(version='test'),
                     pgo=dict(mode='off',profile_id=None), oracle_version='test-domain', statistics_version='test-paired',
                     local_acceptance=dict(status='pass',scope='sampled'),
                     external_gates=[dict(id='E03-local-acceptance',status='pending',reason='engineering'),
                                     dict(id='portable-archive',status='pending',reason='retrieval')],
                     raw=index.inventory(self.root, self.relative))
        index.init(self.root, 'parent')
        index.add(self.root, 'parent', entry)
        self.strict = self.root/'strict'
        self.strict.mkdir()
        (self.strict/'ok').touch()
        self.proof = self.root/'evidence.json'
        index.write(self.proof, dict(tests={}, replay={}))

    def capture(self, **args):
        options = dict(parent_release='parent', parent_run='original', release='release', run_id='late',
                       paper_base=self.base, strict=self.strict, source=self.root, evidence=self.proof)
        return closeout.capture(self.root, **dict(options, **args))

    def test_native_replay_uses_private_files_and_relocates_without_original_release(self):
        before = index.inventory(self.root, self.relative)
        old_index = index.index_path(self.root,'parent').read_bytes()
        self.assertTrue(self.capture()['e03_complete'])
        self.assertEqual(index.inventory(self.root, self.relative), before)
        self.assertEqual(index.index_path(self.root,'parent').read_bytes(), old_index)
        child = self.parent.parent/'late'
        self.assertFalse((child/'measurement').exists())
        self.assertEqual(index.verify(self.root,'release',require_complete=True)['entry_count'], 2)
        target = self.root.parent/'retrieved'
        shutil.copytree(self.root, target)
        # Only the new release and its two entries are needed for replay.
        shutil.rmtree(index.index_path(target, 'parent').parent)
        shutil.rmtree(target/'strict')
        (target/'evidence.json').unlink()
        self.assertTrue(closeout.verify(target, target/child.relative_to(self.root))['engineering_complete'])
        with self.assertRaises(FileExistsError):
            self.capture()

    def test_mismatched_source_or_changed_original_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'PAPER_BASE'):
            self.capture(paper_base='b'*40)
        (self.parent/'measurement/population.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'raw inventory mismatch'):
            self.capture()
        self.assertFalse((self.parent.parent/'late').exists())

    def test_new_statistics_cannot_replace_the_original_measurement(self):
        changed = dict(self.measurement, engineering_complete=True, engineering_validation=dict(status='validated'), number=17)
        with self.assertRaisesRegex(ValueError, 'changed measurement'):
            closeout.finish_record(self.measurement, changed)

    def test_failed_engineering_attempt_is_preserved_without_changing_parent(self):
        self.proof.unlink()
        with self.assertRaises(FileNotFoundError):
            self.capture()
        entry, _, _ = closeout.lookup(self.root, 'release', 'late')
        self.assertEqual(entry['local_acceptance']['status'], 'fail')
        self.assertIn('failure.json', entry['raw']['files'])
        self.assertNotIn('validation', {p.name for p in (self.parent/'measurement').iterdir()})

    def test_scratch_inside_parent_is_rejected_before_writing_to_the_original(self):
        before = index.inventory(self.root, self.relative)
        with self.assertRaisesRegex(ValueError, 'scratch must be outside'):
            self.capture(scratch=self.parent/'measurement')
        self.assertEqual(index.inventory(self.root, self.relative), before)

    def test_maintenance_validator_is_separate_and_replays_after_relocation(self):
        from build_storage import record_source
        import acceptance_reuse
        def git(*args):
            return subprocess.check_output(['git', '-C', str(self.root), *args], text=True, stderr=subprocess.PIPE).strip()
        def commit():
            git('add', '--all')
            git('-c', 'user.name=Closeout test', '-c', 'user.email=closeout@test.invalid', 'commit', '-qm', 'fixture')
            return git('rev-parse', 'HEAD')
        (self.root / '.gitignore').write_text('/experiments/results/\n/strict/\n/evidence.json\n')
        git('init', '-q')
        source_tools = self.root / 'experiments/support/runner'
        source_tools.mkdir(parents=True)
        tools = self.parent / 'build/inputs/experiments/support/runner'
        for name in ('acceptance_reuse.py', 'control_strict.py', 'source_applicability.py', 'compile_policy.py',
                     'strict_artifacts.py', 'workspace_paths.py'):
            shutil.copy2(Path(acceptance_reuse.__file__).parent / name, source_tools / name)
        shutil.copy2(Path(acceptance_reuse.__file__).parent / 'build_storage.py', tools / 'build_storage.py')
        shutil.copy2(tools / 'build_storage.py', source_tools / 'build_storage.py')
        shutil.copy2(tools / 'domain_acceptance.py', source_tools / 'domain_acceptance.py')
        # Tiny measurement oracle models a frozen population. Native v3 source,
        # test-origin and strict-child validation are exercised separately.
        collector = (tools / 'domain_experiment.py').read_text().replace(
            "    data=json.loads", "    proof=json.loads((run/'validation/source-proof.json').read_text())\n"
            "    if 'reuse' in proof:\n        from acceptance_reuse import verify\n        verify(proof['reuse'])\n"
            "    data=json.loads")
        (tools / 'domain_experiment.py').write_text(collector)
        (source_tools / 'domain_experiment.py').write_text(collector)
        self.base = commit()
        for name in ('source.json', 'source.patch'):
            (self.parent / name).unlink()
        record_source(self.root, self.parent)
        provenance = record_source(self.root, self.parent / 'build')
        index.write(self.parent / 'build/source-files.json', provenance['files'])
        index.write(self.parent / 'build/build.json', dict(source_commit=self.base, source_dirty=False))
        index.write(self.parent / 'measurement/run.json', dict(profile='paper', build_sha256=index.sha(self.parent / 'build/build.json')))
        # A previous failed/complete validation may exist; its bytes stay put.
        (self.parent / 'measurement/validation').mkdir()
        (self.parent / 'measurement/validation/old-attempt.log').write_text('retained previous attempt\n')
        parent, _, _ = closeout.lookup(self.root, 'parent', 'original')
        parent.update(source=dict(commit=self.base, dirty=False), raw=index.inventory(self.root, self.relative))
        index.init(self.root, 'parent-real', paper_base=self.base)
        index.add(self.root, 'parent-real', parent)
        (source_tools / 'domain_acceptance.py').write_text("""
import json
def capture(run, build, strict, tests, replay, *, source_dir, return_summary, reuse):
    from pathlib import Path
    import build_storage, workspace_paths
    assert Path(build_storage.__file__).parent == Path(__file__).parent
    assert Path(workspace_paths.__file__).parent == Path(__file__).parent
    from acceptance_reuse import verify
    verify(reuse, original=json.loads((build/'source.json').read_text()), source=source_dir)
    assert (strict/'ok').is_file()
    (run/'validation').mkdir()
    (run/'validation/source-proof.json').write_text(json.dumps(dict(
        validation_commit=reuse['validation']['base_commit'], reuse=reuse)))
    from domain_experiment import collect
    return collect(run)
""")
        validation_commit = commit()
        before = index.inventory(self.root, self.relative)
        self.assertTrue(self.capture(parent_release='parent-real', reuse_maintenance=True)['e03_complete'])
        self.assertEqual(index.inventory(self.root, self.relative), before)
        out = self.parent.parent / 'late'
        binding = index.read(out / 'closeout.json')
        self.assertEqual(binding['paper_base'], self.base)
        self.assertEqual(binding['validation_commit'], validation_commit)
        self.assertEqual((out / 'validator/workspace_paths.py').read_bytes(),
                         (source_tools / 'workspace_paths.py').read_bytes())
        retrieved = self.root.parent / 'maintenance-retrieved'
        shutil.copytree(self.root, retrieved)
        for name in ('.git', 'strict', 'experiments/support'):
            shutil.rmtree(retrieved / name)
        (retrieved / 'evidence.json').unlink()
        moved = retrieved / out.relative_to(self.root)
        self.assertTrue(closeout.verify(retrieved, moved)['engineering_complete'])
        helper = moved / 'validator/workspace_paths.py'
        helper_bytes = helper.read_bytes()
        helper.unlink()
        with self.assertRaises(ValueError):
            closeout.verify(retrieved, moved)
        helper.write_bytes(helper_bytes)
        with (moved / 'validator/domain_acceptance.py').open('a') as stream:
            stream.write('# post-seal edit\n')
        with self.assertRaises(ValueError):
            closeout.verify(retrieved, moved)
