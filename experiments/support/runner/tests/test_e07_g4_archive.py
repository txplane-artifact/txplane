"""Reused artifact evidence must reject tampering and escaping dependencies."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import e07_g4_archive as archive


class R05ArchiveTests(unittest.TestCase):
    def test_index_distinguishes_preparation_failure_and_verified_paper(self):
        from contextlib import ExitStack
        for action, status, qualified, expected in [('prepare','COMPLETED',False,'not_run'),
                ('sample','FAIL',False,'fail'),('sample','COMPLETED',True,'pass')]:
            with self.subTest(status=status, action=action), tempfile.TemporaryDirectory() as temp, ExitStack() as mocks:
                root=Path(temp);run=root/'experiments/results/E07/paper/fixture'
                samples=run/'samples';samples.mkdir(parents=True)
                commit='a'*40
                for path,value in ((run/'completion.json',dict(status=status,action=action,formal_sampling=qualified)),
                                   (run/'source.json',dict(base_commit=commit,dirty=False))):
                    path.write_text(json.dumps(value))
                if qualified:
                    for name in ('admission-input.json','plan.json','verification.json','statistics.json'):
                        (samples/name).write_text('{}')
                mocks.enter_context(patch.object(archive,'ROOT',root))
                proof=mocks.enter_context(patch.object(archive,'formal_sampling_evidence'))
                mocks.enter_context(patch('e07_r06_contract.opt012_design_version',return_value='design'))
                freeze=mocks.enter_context(patch('release_index.init'))
                mocks.enter_context(patch('release_index.add',side_effect=lambda root,release,entry:entry))
                entry=archive.register(run)
                self.assertEqual(entry['local_acceptance']['status'],expected)
                clean_pending=any(g['id']=='clean-PAPER_BASE' for g in entry['external_gates'])
                self.assertEqual(clean_pending,not qualified)
                self.assertEqual(proof.called,qualified)
                self.assertEqual(freeze.call_args.kwargs['paper_base'],commit if qualified else None)
                if qualified:
                    self.assertIn('verification.json',{Path(r['path']).name for r in entry['evidence']['acceptance']['files']})
                    self.assertEqual(entry['evidence']['statistics']['state'],'recorded')

    def test_paper_registration_requires_matching_native_replay_and_clean_source(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);run=root/'paper/batch';sample=run/'samples';sample.mkdir(parents=True)
            (run/'source.patch').write_bytes(b'')
            build=root/'off';trace=root/'trace';source=dict(dirty=False)
            config=dict(trace_build=str(trace),sampling_revision=2);admission={'strict':'verified'}
            stats=dict(profile='paper',status='PASS',formal_timing_eligible=True)
            completion=dict(status='COMPLETED',action='sample',result=stats)
            verification=dict(cells=1560,status='PASS')
            def put(name, data): (sample/name).write_text(json.dumps(data))
            put('admission-input.json',config);put('verification.json',verification);put('statistics.json',stats)
            put('plan.json',dict(build=str(build),profile='paper',sampling_revision=2,admission=admission))
            with patch('build_storage.verify_provenance',return_value=source), \
                    patch('e07_g4_sampling.verify_admission',return_value=admission) as gates, \
                    patch('e07_g4_sampling.verify_sample',return_value=verification) as replay:
                archive.formal_sampling_evidence(run,source,completion,[trace,build])
                gates.assert_called_once_with(build,config);replay.assert_called_once_with(build,sample)
                put('verification.json', dict(cells=0,status='PASS'))
                with self.assertRaisesRegex(ValueError,'differs from raw replay'):
                    archive.formal_sampling_evidence(run,source,completion,[trace,build])
                with self.assertRaisesRegex(ValueError,'dependency differs'):
                    archive.formal_sampling_evidence(run,source,completion,[build])
                for changed in (dict(status='FAIL'),dict(action='prepare')):
                    with self.assertRaisesRegex(ValueError,'completed clean paper'):
                        archive.formal_sampling_evidence(run,source,completion|changed,[trace,build])
                (run/'source.patch').write_text('dirty')
                with self.assertRaisesRegex(ValueError,'completed clean paper'):
                    archive.formal_sampling_evidence(run,source,completion,[trace,build])

    def fixture(self, root):
        run=root/'experiments/results/E07/quick/new';run.mkdir(parents=True)
        build=root/'experiments/results/E07/quick/old/build';build.mkdir(parents=True)
        (build/'kernel.elf').write_bytes(b'frozen fixture, not executable')
        manifest=dict(schema='txplane.e07.g4-build.v1',files={
            'kernel.elf':hashlib.sha256((build/'kernel.elf').read_bytes()).hexdigest()})
        (build/'resolved.json').write_text(json.dumps(manifest))
        return run,build

    def test_changed_manifest_or_artifact_cannot_acquire_a_new_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);run,build=self.fixture(root)
            with patch.object(archive,'ROOT',root):
                archive.record_build_dependencies(run,[build,build])
                self.assertEqual(archive.dependency_builds(run),[build])
                original=(build/'resolved.json').read_bytes()
                (build/'resolved.json').write_bytes(original+b'\n')
                with self.assertRaisesRegex(ValueError,'changed'):archive.dependency_builds(run)
                (build/'resolved.json').write_bytes(original)
                (build/'kernel.elf').write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError,'artifact changed'):archive.dependency_builds(run)

    def test_cross_checkout_and_path_escape_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);run,build=self.fixture(root)
            with patch.object(archive,'ROOT',root):
                with self.assertRaisesRegex(ValueError,'this checkout'):
                    archive.record_build_dependencies(run,[root.parent/'other/build'])
                archive.record_build_dependencies(run,[build])
                path=run/'artifact-dependencies.json';document=json.loads(path.read_text())
                document['builds'][0]['directory']='../other/build'
                path.write_text(json.dumps(document))
                with self.assertRaisesRegex(ValueError,'escapes'):archive.dependency_builds(run)


if __name__=='__main__':unittest.main()
