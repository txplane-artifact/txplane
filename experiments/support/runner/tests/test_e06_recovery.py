"""Window recovery must preserve old seals and cannot relabel complete captures."""
import copy
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from t6_scan import encoded, read, sha, write_new
import e06_parallel as parallel
from test_e06_parallel import request, entries, environment


class RecoveryTests(unittest.TestCase):
    def api(self):
        import importlib.util
        self.assertIsNotNone(importlib.util.find_spec('e06_recovery'), 'window recovery is missing')
        import e06_recovery
        return e06_recovery

    def campaign(self):
        req = request(); req['deadline_unix_ns'] = time.time_ns()-10**12
        spec = {'schema':'txplane.e06-campaign-spec.v2', 'execution':req}
        return {'schema':'txplane.e06-campaign.v2', 'spec':spec, 'entries':entries(),
                'execution':parallel.execution_config(req, entries(), [environment(2),environment(4)])}

    def window(self, campaign):
        return {'schema':'txplane.e06-window-authorization.v1', 'campaign_sha256':sha(encoded(campaign)),
                'starts_unix_ns':time.time_ns()-10**9, 'deadline_unix_ns':time.time_ns()+10**12,
                'cpus':campaign['execution']['cpus'], 'exclusive_smt':True,
                'authorization':'user confirmed exclusive CPUs and end time', 'science_pass':False}

    def partial(self, root, *, failed=False):
        import main
        campaign = self.campaign()
        binding = {'entry':0,'attempt':0,'cpu':2}
        write_new(root/'run.json', {'campaign_sha256':sha(encoded(campaign)), 'campaign_execution':binding})
        write_new(root/'config/selection.json', {'jobs':[{}, {}, {}]})
        write_new(root/'raw/0000/attempt.json', {'index':0,'returncode':0,'outcome':'finished'})
        main.seal(root)
        write_new(root/'raw/0001/request.json', {'request':'in flight'})
        if failed: write_new(root/'raw/0001/attempt.json', {'index':1,'returncode':-15,'outcome':'interrupted'})
        start = {**binding, 'started_unix_ns':1, 'pid':123}
        return campaign, start

    def test_authorized_window_extends_controller_only_and_rejects_drift(self):
        api=self.api(); campaign=self.campaign(); old=encoded(campaign); window=self.window(campaign)
        self.assertEqual(api.window_deadline(campaign,window), window['deadline_unix_ns']-120*10**9)
        self.assertEqual(encoded(campaign),old)
        for key,value in [('campaign_sha256','wrong'),('cpus',[4,2]),('exclusive_smt',False),
                          ('deadline_unix_ns',1),('starts_unix_ns',time.time_ns()+10**12)]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                api.window_deadline(campaign,{**window,key:value})

    def test_recovery_seal_retains_unfinished_raw_without_rewriting_original_seal(self):
        api=self.api()
        for failed in (False,True):
            with self.subTest(failed=failed),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);campaign,start=self.partial(root,failed=failed)
                before=(root/'checksums.json').read_bytes()
                with patch('stage_experiment.check_campaign_binding'):
                    record=api.capture_snapshot(root,campaign,start,stop_sha256='stop',finished_unix_ns=10)
                    write_new(root/api.CAPTURE_RECORD,record)
                    row={**{k:start[k] for k in ('entry','attempt','cpu')},'campaign_sha256':sha(encoded(campaign)),
                         'capture':'INCOMPLETE','interruption_sha256':sha(encoded(record))}
                    api.verify_capture(root,row)
                self.assertEqual((root/'checksums.json').read_bytes(),before)
                self.assertIn('raw/0001/request.json',record['files'])
                self.assertEqual(record['capture'],'INCOMPLETE')
                (root/'raw/0001/request.json').write_text('changed')
                with patch('stage_experiment.check_campaign_binding'),self.assertRaises(ValueError):
                    api.verify_capture(root,row)

    def test_modified_previously_sealed_content_and_complete_samples_cannot_be_recovered(self):
        api=self.api()
        for change in ('old_bytes','complete','fatal'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);campaign,start=self.partial(root)
                if change=='old_bytes': (root/'raw/0000/attempt.json').write_text('{}')
                if change=='complete':
                    for i in (1,2):write_new(root/f'raw/{i:04}/attempt.json',{'index':i,'returncode':0,'outcome':'finished'})
                if change=='fatal':
                    write_new(root/'raw/0001/attempt.json',{'index':1,'returncode':1,'outcome':'finished'})
                with patch('stage_experiment.check_campaign_binding'),self.assertRaises(ValueError):
                    api.capture_snapshot(root,campaign,start,stop_sha256='stop',finished_unix_ns=10)

    def test_prepare_preserves_stop_and_late_result_then_reenters_and_detects_tampering(self):
        api=self.api()
        self.assertTrue(callable(getattr(api,'prepare',None)), 'missing interruption reconciliation')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            campaign,start=self.partial(root/'000-probe-count',failed=True)
            write_new(root/'campaign.json',campaign)
            write_new(root/'starts/000-00.json',start)
            stop={'error':api.WINDOW_STOPS[0], 'attempts':[]}
            write_new(root/'interrupted.json',stop)
            write_new(root/'progress.json',{'status':'STOPPED_NOT_ADMITTED','active':[],
                      'results':[], 'updated_unix_ns':10})
            original=(root/'interrupted.json').read_bytes(); seal=(root/'000-probe-count/checksums.json').read_bytes()
            window=self.window(campaign)
            with patch('stage_experiment.check_campaign_binding'):
                record=api.prepare(root,campaign,window)
                self.assertEqual(api.prepare(root,campaign,window),record)
                self.assertEqual(api.verify_recovery(root,campaign,root/'interrupted.json'),record)
                row=read(root/'attempts/000-00.json')
                parallel.check_capture(root/row['run'],row)
            self.assertEqual(row['capture'],'INCOMPLETE')
            self.assertEqual((root/'interrupted.json').read_bytes(),original)
            self.assertEqual((root/'000-probe-count/checksums.json').read_bytes(),seal)
            (root/'starts/000-00.json').write_text('{}')
            with self.assertRaises(ValueError):api.verify_recovery(root,campaign,root/'interrupted.json')

    def test_existing_late_incomplete_result_is_preserved_without_rewriting(self):
        api=self.api()
        self.assertTrue(callable(getattr(api,'prepare',None)), 'missing interruption reconciliation')
        with tempfile.TemporaryDirectory() as tmp:
            import main
            root=Path(tmp); campaign,start=self.partial(root/'000-probe-count',failed=True)
            main.seal(root/'000-probe-count')
            write_new(root/'campaign.json',campaign);write_new(root/'starts/000-00.json',start)
            write_new(root/'interrupted.json',{'error':api.WINDOW_STOPS[0],'attempts':[]})
            write_new(root/'progress.json',{'status':'STOPPED_NOT_ADMITTED','active':[], 'results':[], 'updated_unix_ns':10})
            row={**{k:start[k] for k in ('entry','attempt','cpu')}, 'campaign_sha256':sha(encoded(campaign)),
                 'capture':'INCOMPLETE','run':'000-probe-count','started_unix_ns':1,'finished_unix_ns':9}
            write_new(root/'attempts/000-00.json',row); old=(root/'attempts/000-00.json').read_bytes()
            with patch('stage_experiment.check_campaign_binding'):record=api.prepare(root,campaign,self.window(campaign))
            self.assertEqual(record['added_results'],[row])
            self.assertEqual((root/'attempts/000-00.json').read_bytes(),old)

    def test_recovery_enters_continuation_chain_and_binds_window_without_changing_campaign(self):
        import e06_continuation as continuation
        api=self.api()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); campaign,start=self.partial(root/'000-probe-count',failed=True)
            write_new(root/'campaign.json',campaign);write_new(root/'starts/000-00.json',start)
            write_new(root/'interrupted.json',{'error':api.WINDOW_STOPS[0],'attempts':[]})
            write_new(root/'progress.json',{'status':'STOPPED_NOT_ADMITTED','active':[], 'results':[], 'updated_unix_ns':10})
            old=(root/'campaign.json').read_bytes();window=self.window(campaign)
            with patch('stage_experiment.check_campaign_binding'):
                api.prepare(root,campaign,window)
                changed_window={**window,'deadline_unix_ns':window['deadline_unix_ns']+10**12}
                with self.assertRaisesRegex(ValueError,'window'):
                    continuation.audit(root,campaign,window=changed_window)
                checked=continuation.audit(root,campaign,window=window)
                token=continuation.begin(root,checked,controller_sha256='controller')
                continuation.verify(root,campaign)
            self.assertNotIn(0,checked['pending_entries'])
            self.assertEqual(checked['results'][0]['capture'],'INCOMPLETE')
            self.assertEqual(read(token)['window'],window)
            self.assertEqual((root/'campaign.json').read_bytes(),old)
            changed=read(token);changed['window']['deadline_unix_ns']+=10**12;token.write_bytes(encoded(changed))
            with self.assertRaises(ValueError):continuation.verify(root,campaign)

    def test_first_window_recovery_history_replays_after_archive_relocation(self):
        import e06_acceptance as acceptance
        import e06_continuation as continuation
        import shutil
        api=self.api()
        self.assertTrue(callable(getattr(acceptance,'copy_continuation_history',None)),
                        'archive omits first-window recovery proof')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'source';root.mkdir()
            campaign,start=self.partial(root/'000-probe-count',failed=True)
            write_new(root/'campaign.json',campaign);write_new(root/'starts/000-00.json',start)
            write_new(root/'interrupted.json',{'error':api.WINDOW_STOPS[0],'attempts':[]})
            write_new(root/'progress.json',{'status':'STOPPED_NOT_ADMITTED','active':[], 'results':[], 'updated_unix_ns':10})
            window=self.window(campaign)
            with patch('stage_experiment.check_campaign_binding'):
                api.prepare(root,campaign,window)
                checked=continuation.audit(root,campaign,window=window)
                continuation.begin(root,checked,controller_sha256='controller')
            archive=Path(tmp)/'archive';archive.mkdir()
            acceptance.copy_continuation_history(root,archive)
            retained=archive/'unselected/000-00';shutil.copytree(root/'000-probe-count',retained)
            shutil.rmtree(root)
            continuation.verify(archive,campaign,run_roots={'000-probe-count':retained})
            (archive/'interrupted-progress.json').write_text('{}')
            with self.assertRaises(ValueError):
                continuation.verify(archive,campaign,run_roots={'000-probe-count':retained})

    def test_expired_campaign_resumes_whole_attempt_on_original_cpu_with_new_window(self):
        import performance_host
        api=self.api()
        if not {0,2,4}.issubset(os.sched_getaffinity(0)):self.skipTest('needs CPUs 0,2,4')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); campaign,start=self.partial(root/'000-probe-count',failed=True)
            write_new(root/'campaign.json',campaign);write_new(root/'starts/000-00.json',start)
            write_new(root/'interrupted.json',{'error':api.WINDOW_STOPS[0],'attempts':[]})
            write_new(root/'progress.json',{'status':'STOPPED_NOT_ADMITTED','active':[], 'results':[], 'updated_unix_ns':10})
            window=self.window(campaign);spawned=[]
            with patch('stage_experiment.check_campaign_binding'):api.prepare(root,campaign,window)
            def spawn(campaign_path,output,index,attempt,lease):
                spawned.append((index,attempt,campaign['execution']['entry_cpus'][index]))
                row={'entry':index,'attempt':attempt,'cpu':campaign['execution']['entry_cpus'][index],
                     'run':str(parallel.destination(root,index,campaign['entries'][index],attempt).relative_to(root)),
                     'campaign_sha256':sha(encoded(campaign)), 'capture':'COMPLETE',
                     'started_unix_ns':time.time_ns(), 'finished_unix_ns':time.time_ns()+1}
                write_new(root/'attempts'/f'{index:03}-{attempt:02}.json',row)
                return subprocess.Popen([sys.executable,'-c','pass'],start_new_session=True)
            with patch.object(performance_host,'lock_paths',return_value=(root/'l1',root/'l2')),\
                 patch.object(parallel,'check_capture'),patch.object(parallel,'_spawn',side_effect=spawn):
                parallel.execute(campaign,root,resume=True,window=window)
            self.assertNotIn((0,0,2),spawned);self.assertIn((0,1,2),spawned)
            self.assertEqual(len(spawned),len(campaign['entries']))
            self.assertEqual(read(root/'completed.json')['selected_attempts'][0],1)
            self.assertEqual(read(root/'campaign.json'),campaign)


if __name__=='__main__':unittest.main()
