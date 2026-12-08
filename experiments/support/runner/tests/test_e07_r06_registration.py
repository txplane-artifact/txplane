import json
from contextlib import ExitStack
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from e07_r06 import publication_state


class Registration(unittest.TestCase):
    def test_g6_native_boolean_follows_clean_source_calibration_and_full_population(self):
        import e07_g6_closeout as g6
        with tempfile.TemporaryDirectory() as temp, ExitStack() as mocks:
            batch = Path(temp)
            for name in ('source','fixture'):
                (batch/name).mkdir(); (batch/name/('source.json' if name=='source' else 'manifest.json')).write_text('{}')
            manifest = dict(schema='txplane.e07-g6.build.v3', profile='paper',
                source_sha256=g6.sha(batch/'source/source.json'),fixture_manifest_sha256=g6.sha(batch/'fixture/manifest.json'))
            (batch/'manifest.json').write_text(json.dumps(manifest))
            source = mocks.enter_context(patch.object(g6,'verify_provenance',return_value={'dirty':False}))
            calibration = mocks.enter_context(patch.object(g6,'verify_calibration',return_value={'status':'PASS'}))
            native = mocks.enter_context(patch.object(g6,'verify_native',return_value={'status':'PASS'}))
            mocks.enter_context(patch.object(g6,'check_host'))
            mocks.enter_context(patch.object(g6.legacy,'collect',return_value={'status':'PASS'}))
            self.assertIs(g6.verify(batch)['formal_sampling_qualified'],True)
            self.assertIs(g6.verify(batch,functional_only=True)['formal_sampling_qualified'],False)
            for dependency, changed in ((source, {'dirty':True}), (calibration, {'status':'HOLD'}), (native, {'status':'FAIL'})):
                previous = dependency.return_value
                dependency.return_value = changed
                self.assertIs(g6.verify(batch)['formal_sampling_qualified'],False)
                dependency.return_value = previous

    def test_verified_group_registers_its_paper_base_and_native_files(self):
        import e07_r06 as runner
        with tempfile.TemporaryDirectory() as temp, ExitStack() as mocks:
            root = Path(temp); out = root/'experiments/results/E07/paper/fixture'
            batch=out/'batch'; batch.mkdir(parents=True)
            native=dict(paper_sampling_qualified=True); commit='a'*40
            records={'source.json':dict(dirty=False,base_commit=commit),'configuration.json':{},
                'completion.json':dict(status='COMPLETED',action='all',functional_verified=True,formal_sampling=True,result=native),
                'strict-verification.json':dict(strict='/registered',verification={'scope':'strict'}),'batch/summary.json':native,
                'batch/statistics.json':{'comparisons':[]}}
            for name,value in records.items():(out/name).write_text(json.dumps(value))
            (out/'source.patch').write_bytes(b'')
            mocks.enter_context(patch.object(runner,'ROOT',root))
            mocks.enter_context(patch.object(runner,'opt012_design_version',return_value='design'))
            mocks.enter_context(patch('control_strict.verify_build',return_value={'scope':'strict'}))
            freeze=mocks.enter_context(patch('release_index.init'))
            mocks.enter_context(patch('release_index.add',side_effect=lambda root,release,entry:entry))
            entry=runner.register(out,'G1')
            self.assertEqual(freeze.call_args.kwargs['paper_base'],commit)
            self.assertEqual([g['id'] for g in entry['external_gates']],['portable-archive'])
            self.assertEqual([Path(r['path']).name for r in entry['evidence']['statistics']['files']],['statistics.json'])
            self.assertIn('summary.json',{Path(r['path']).name for r in entry['evidence']['acceptance']['files']})

    def test_each_group_binds_its_own_native_qualification_and_statistics(self):
        from e07_r06 import formal_outputs
        with tempfile.TemporaryDirectory() as temp:
            out=Path(temp)
            cases=(('G1','batch/summary.json','batch/statistics.json','paper_sampling_qualified',True),
                   ('G5','batch/samples-paper/statistics.json','batch/samples-paper/statistics.json','formal_sampling',True),
                   ('G6','batch/closeout.json','batch/result.json','formal_sampling_qualified',True),
                   ('G7','measurement/summary.json','measurement/statistics.json','performance_accepted',True))
            for group,path,stats,field,value in cases:
                with self.subTest(group=group):
                    decision=out/path; statistics=out/stats
                    decision.parent.mkdir(parents=True,exist_ok=True)
                    statistics.write_text('{}')
                    native={field:value};decision.write_text(json.dumps(native))
                    result={'measurement':native} if group in ('G2','G5','G7') else native
                    self.assertEqual(formal_outputs(out,group,result),(decision,statistics))
                    native[field]=False;decision.write_text(json.dumps(native))
                    with self.assertRaisesRegex(ValueError,'decision or statistics incomplete'):
                        formal_outputs(out,group,result)

    def test_g2_cannot_register_a_retired_matrix_as_paper(self):
        from e07_r06 import formal_outputs
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            record = out/'batch/paper/verification.json'
            record.parent.mkdir(parents=True)
            native = {'formal_sampling': True}
            record.write_text(json.dumps(native))
            with self.assertRaisesRegex(ValueError, 'registered object studies'):
                formal_outputs(out, 'G2', {'measurement': native})

    def test_current_g2_requires_both_registered_reports(self):
        from e07_r06 import plan
        from e07_g2_scale_main import study_statistics
        self.assertEqual([r['timed_warm_transactions'] for r in plan()['G2']['paper']], [3600,5160])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                study_statistics(Path(tmp),'paper')

    def test_g2_nonpositive_ordering_survives_native_formal_registration(self):
        from e07_g2_statistics import measurement_status, ordering_summary
        from e07_r06 import formal_outputs, sha
        point=dict(study='full-read',semantic='rw',size=65536,calls=1,write_bytes=65536,blocks=12)
        for saving in (-1.0, 0.0):
            with self.subTest(saving=saving), tempfile.TemporaryDirectory() as temporary:
                out=Path(temporary);folder=out/'batch/paper';folder.mkdir(parents=True)
                pairs=[dict(point,baseline=a,target=b,saving_pct=value) for a,b,value in
                       [('copy','handoff',2.0),('cow','handoff',3.0),('copy','cow',saving)]]
                ordering=ordering_summary(pairs)
                statistics={'write-locality':{'sha256':'a'*64},'full-read':{'sha256':'b'*64}}
                stats=folder/'statistics.json';stats.write_text(json.dumps(statistics))
                native=dict(schema='txplane.r06.g2-object-studies.v1',status=measurement_status(ordering),
                            formal_sampling=True,common_core_ordering=ordering,
                            ordering_hypothesis_supported=False,statistics_sha256=sha(stats))
                decision=folder/'verification.json';decision.write_text(json.dumps(native))
                self.assertEqual(native['status'],'PASS')
                self.assertEqual(ordering['status'],'FAIL')
                with patch('e07_g2_scale_main.study_statistics',return_value=statistics):
                    self.assertEqual(formal_outputs(out,'G2',{'measurement':native}),(decision,stats))
                    # Persistence must preserve the measured value, not merely its sign or verdict.
                    native['common_core_ordering']['nonpositive'][0]['saved_pct']-=1
                    with self.assertRaisesRegex(ValueError,'native decision differs'):
                        formal_outputs(out,'G2',{'measurement':native})

    def test_r00_failure_reaches_caller_and_preserves_prior_operation_failure(self):
        import e07_r06 as runner
        for failed_operation in (False, True):
            with self.subTest(failed_operation=failed_operation), tempfile.TemporaryDirectory() as temp, ExitStack() as mocks:
                root = Path(temp)
                out = root/'experiments/results/E07/quick/fixture'
                owner = root/'owner.json'
                owner.write_text(json.dumps({'activity_lock': str(root/'lock')}))
                mocks.enter_context(patch.object(runner, 'ROOT', root))
                mocks.enter_context(patch.dict(os.environ, TXPLANE_CACHE_ROOT=str(root/'cache')))
                for name, value in (('require_released', {}), ('record_source', {'files': {},'dirty':True}),
                                    ('source_identity', {}), ('plan', {}),
                                    ('freeze_opt012_design', None), ('seal_inputs', None)):
                    mocks.enter_context(patch.object(runner, name, return_value=value))
                mocks.enter_context(patch('configured_build.options', return_value={}))
                mocks.enter_context(patch('e07_experiment.prepare', side_effect=ValueError('prepare failed') if failed_operation else None))
                mocks.enter_context(patch.object(runner, 'register', side_effect=ValueError('index failed')))
                with self.assertRaisesRegex(ValueError, 'prepare failed' if failed_operation else 'index failed'):
                    runner.run('G1', out, owner, 'prepare')
                self.assertEqual(json.loads((out/'completion.json').read_text())['status'], 'FAIL' if failed_operation else 'COMPLETED')
                self.assertEqual(json.loads((out/'registration-error.json').read_text())['error'], 'index failed')

    def test_prepare_and_development_do_not_claim_paper(self):
        for action, functional, status in [('prepare',False,'not_run'),('all',True,'pass')]:
            got, gates = publication_state(Path('/example/quick/run'), {'dirty':True},
                dict(status='COMPLETED',action=action,functional_verified=functional,formal_sampling=False))
            self.assertEqual(got,status)
            self.assertEqual([g['id'] for g in gates],['clean-PAPER_BASE','portable-archive'])

    def test_paper_rechecks_original_strict_before_clearing_only_clean_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            out=Path(temporary)/'paper/run';out.mkdir(parents=True)
            (out/'source.patch').write_bytes(b'')
            (out/'strict-verification.json').write_text(json.dumps(dict(strict='/strict/original',verification={'proof':'frozen'})))
            completion=dict(status='COMPLETED',action='all',functional_verified=True,formal_sampling=True)
            with patch('control_strict.verify_build',return_value={'proof':'frozen'}) as oracle:
                got,gates=publication_state(out,{'dirty':False},completion)
                oracle.assert_called_once_with(Path('/strict/original'),out)
                self.assertEqual(got,'pass')
                self.assertEqual([g['id'] for g in gates],['portable-archive'])
            with patch('control_strict.verify_build',return_value={'proof':'changed'}):
                with self.assertRaisesRegex(ValueError,'strict proof changed'):
                    publication_state(out,{'dirty':False},completion)
            with self.assertRaisesRegex(ValueError,'completed clean paper'):
                publication_state(out,{'dirty':True},completion)
            (out/'source.patch').write_bytes(b'uncommitted patch')
            with self.assertRaisesRegex(ValueError,'completed clean paper'):
                publication_state(out,{'dirty':False},completion)


if __name__ == '__main__':unittest.main()
