from contextlib import ExitStack
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import e10_experiment
from e10_contract import CASES, plan
from e10_native import write
from e10_provenance import read, sha
import e10_release
import r11
import release_index as index


class SourceBoundRegistration(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(TemporaryDirectory()))
        self.out = self.root/'experiments/results/E10/paper/new-run'
        self.sampler = self.out/'measurement-source'
        self.sampler.mkdir(parents=True)
        policy = self.root/index.POLICY
        policy.parent.mkdir(parents=True)
        shutil.copyfile(Path(__file__).resolve().parents[4]/index.POLICY, policy)
        self.base = '1'*40
        for directory in (self.out, self.sampler):
            (directory/'source.patch').write_bytes(b'')
            write(directory/'source.json', dict(schema='txplane.source-provenance.v1', files={'a.py': 'f'*64},
                  layout={'a.py': {'mode': '100644', 'target': None}}, dirty=False, base_commit=self.base,
                  patch_sha256=sha(directory/'source.patch')))
        protocol = plan('paper')
        write(self.out/'protocol.json', protocol)
        write(self.out/'configuration.json', {})
        write(self.out/'completion.json', dict(status='COMPLETED', formal_sampling=True, functional_verified=True))
        self.result = dict(schema='txplane.e10.statistics.v1', status='PASS', profile='paper', formal_sampling=True,
                           samples=len(protocol['jobs']), statistics=protocol['bootstrap'])
        write(self.out/'summary.json', self.result)
        write(self.out/'measurement-host.json', dict(host_policy=protocol['host_policy'], runtime_commit=self.base,
              sampler_commit=self.base, source_sha256=sha(self.sampler/'source.json'),
              protocol_sha256=sha(self.out/'protocol.json')))
        stack.enter_context(patch.object(e10_release, 'verify_phases'))
        self.replay = stack.enter_context(patch.object(e10_experiment, 'collect', return_value=self.result))

    def test_native_index_binds_source_and_its_acceptance_is_consumable_by_r11(self):
        e10_release.register(self.root, self.out)
        self.replay.assert_called_once_with(self.root, self.out, persist=False)
        release, = e10_release.registered_releases(self.root, self.out)
        document = index.read(index.index_path(self.root, release))
        self.assertEqual(document['paper_base'], self.base)
        self.assertEqual({entry['case_id'] for entry in document['entries']}, set(CASES))
        self.assertFalse(index.index_path(self.root, 'r10-paper').exists())
        selected, assertions = {}, []
        for entry in document['entries']:
            case = entry['case_id']
            selected[case] = entry
            ref = next(ref for ref in entry['evidence']['acceptance']['files'] if ref['path'].endswith('/summary.json'))
            assertions.append(dict(id=case, run=case, file=ref, selector={'kind': 'json', 'pointer': '/formal_sampling'},
                                   equals=True))
        r11.check_assertions(self.root, assertions, selected)
        self.assertEqual(r11.run_role(selected['E10-SCALING']), 'formal-performance')
        self.assertEqual(r11.run_role(selected['E10-EQUIVALENCE']), 'functional')
        e10_release.register(self.root, self.out, verified_result=self.result)
        self.replay.assert_called_once()
        self.assertEqual(index.read(index.index_path(self.root, release)), document)
        with self.assertRaisesRegex(ValueError, 'R00 archive or evidence is incomplete'):
            r11.frozen_release(self.root, release, self.base)

    def test_different_sampler_retains_historical_identity(self):
        path = self.out/'measurement-host.json'
        write(path, dict(read(path), sampler_commit='2'*40))
        e10_release.register(self.root, self.out)
        self.replay.assert_not_called()
        self.assertEqual(e10_release.registered_releases(self.root, self.out), {'r10-paper'})
        self.assertIsNone(index.read(index.index_path(self.root, 'r10-paper'))['paper_base'])

    def test_failed_paper_and_quick_remain_in_their_original_indexes(self):
        quick = self.out.parents[1]/'quick'/'dev-run'
        shutil.copytree(self.out, quick)
        (quick/'measurement-host.json').unlink()
        write(quick/'completion.json', dict(status='COMPLETED', functional_verified=True, formal_sampling=False))
        write(self.out/'completion.json', dict(status='FAIL', formal_sampling=False))
        for run, release in ((quick,'r10-development'), (self.out,'r10-paper')):
            with self.subTest(release=release):
                e10_release.register(self.root, run)
                self.assertEqual(e10_release.registered_releases(self.root,run), {release})
                self.assertIsNone(index.read(index.index_path(self.root,release))['paper_base'])
        self.replay.assert_not_called()

    def test_dirty_or_incomplete_evidence_cannot_gain_a_source_bound_index(self):
        source = self.sampler/'source.json'
        clean = read(source)
        write(source, dict(clean,dirty=True))
        with self.assertRaisesRegex(ValueError, 'same clean runtime'):
            e10_release.register(self.root, self.out)
        write(source, clean)
        with self.assertRaisesRegex(ValueError, 'statistics were not verified'):
            e10_release.register(self.root, self.out, verified_result=dict(self.result,samples=419))
        self.assertEqual(e10_release.registered_releases(self.root, self.out), set())

    def test_missing_directory_still_belongs_to_its_registered_identity(self):
        e10_release.register(self.root, self.out, verified_result=self.result)
        shutil.rmtree(self.out)
        self.assertEqual(len(e10_release.registered_releases(self.root, self.out)), 1)
        from types import SimpleNamespace
        from result_layout import ID
        args = SimpleNamespace(profile='paper', action='prepare', run_id=self.out.name, resume=False,
                               skip_existing=False, dry_run=False, case=None, batch_id=None, e10_config='new.json')
        runner = SimpleNamespace(ROOT=self.root, ID=ID, run_path=lambda *_: self.out)
        with self.assertRaisesRegex(ValueError, 'already indexed'):
            e10_experiment.lifecycle(args, runner)
        self.assertFalse(self.out.exists())
