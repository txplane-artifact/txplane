import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path
import json
import signal

import script_test_paths
from e06 import e06_operator_handoff as handoff
from e06.e06_operator_handoff import ready


class BoundaryTests(unittest.TestCase):
    def test_resume_command_binds_handoff_request_without_changing_other_options(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'request.json';path.write_text('{}\n')
            config={'prior_operator':'/old', 'handoff_request':str(path), 'handoff_request_sha256':handoff.digest(path)}
            unit='[Service]\nExecStart=/python /old/e06_continue.py resume --operator /old --store /old-store --audit-workers 4\nRestart=no\n'
            result=handoff.resume_command(unit,config,Path('/new'),Path('/store'))
            self.assertIn('ExecStart=/python /new/e06_continue.py resume --operator /new --store /store --audit-workers 4 --handoff-request ',result)
            self.assertTrue(result.endswith('\nRestart=no\n'))
            self.assertIn('--handoff-request-sha256 '+config['handoff_request_sha256'], result)
            path.write_text('{"changed":true}')
            with self.assertRaisesRegex(ValueError,'request changed'):
                handoff.resume_command(unit,config,Path('/new'),Path('/store'))

    def test_only_new_completed_maintenance_with_same_published_store_is_eligible(self):
        p={'status':'STORAGE_PAUSED','active':[]};pointer={'store':'new'}
        record={'result':{'store':'new'}}
        clock={'armed_ns':100*10**9,'record_ns':200*10**9,'now_ns':210*10**9}
        self.assertTrue(ready(p,pointer,record,**clock))
        for progress in ({'status':'RUNNING','active':[]},{'status':'STORAGE_PAUSED','active':[{'pid':1}]}):
            self.assertFalse(ready(progress,pointer,record,**clock))
        self.assertFalse(ready(p,{'store':'old'},record,**clock))
        for change in ({'record_ns':99*10**9},{'record_ns':211*10**9},{'now_ns':300*10**9}):
            self.assertFalse(ready(p,pointer,record,**{**clock,**change}))

    def test_active_without_new_preflight_then_failed_is_not_success(self):
        with tempfile.TemporaryDirectory() as t:
            log=Path(t)/'log';log.write_text('CONTINUATION_PREFLIGHT_PASS\n')
            offset=log.stat().st_size
            with patch.object(handoff,'startup_snapshot',side_effect=[('active',123,b'/new/e06_continue.py'),('failed',0,b'')]), patch.object(handoff.time,'sleep'):
                with self.assertRaisesRegex(RuntimeError,'startup failed'):
                    handoff.wait_started('test',Path('/new'),log,offset,'seal',timeout=5)

    def test_new_matching_preflight_and_live_process_confirm_start(self):
        with tempfile.TemporaryDirectory() as t:
            log=Path(t)/'log';log.write_text('old log\n');offset=log.stat().st_size
            def append(_):
                with log.open('a') as stream:
                    stream.write(json.dumps({'status':'CONTINUATION_PREFLIGHT_PASS','operator_sha256':'seal'})+'\n')
            with patch.object(handoff,'startup_snapshot',return_value=('active',123,b'/new/e06_continue.py')), patch.object(handoff.time,'sleep',side_effect=append):
                self.assertEqual(handoff.wait_started('test',Path('/new'),log,offset,'seal',timeout=5),123)

    def test_group_deployment_waits_for_request_and_continuation_audit(self):
        with tempfile.TemporaryDirectory() as t:
            log=Path(t)/'log'
            log.write_text(json.dumps({'status':'CONTINUATION_PREFLIGHT_PASS','operator_sha256':'seal'})+'\n')
            events=[
                {'event':'GROUP_HANDOFF_REQUEST','request_sha256':'canonical-json-sha',
                 'request_file_sha256':'request','status':'APPLIED'},
                {'status':'CONTINUATION_CAPTURE_READY','operator_sha256':'seal'}]
            def append(_):
                with log.open('a') as stream: stream.write(json.dumps(events.pop(0))+'\n')
            with patch.object(handoff,'startup_snapshot',return_value=('active',123,b'/new/e06_continue.py')), patch.object(handoff.time,'sleep',side_effect=append) as sleep:
                self.assertEqual(handoff.wait_started('test',Path('/new'),log,0,'seal',request_sha256='request',timeout=5),123)
                self.assertEqual(sleep.call_count,2)

    def test_preflight_without_applied_request_does_not_confirm_group_deployment(self):
        with tempfile.TemporaryDirectory() as t:
            log=Path(t)/'log'
            log.write_text(json.dumps({'status':'CONTINUATION_PREFLIGHT_PASS','operator_sha256':'seal'})+'\n')
            with patch.object(handoff,'startup_snapshot',side_effect=[('active',123,b'/new/e06_continue.py'),('failed',0,b'')]), patch.object(handoff.time,'sleep'):
                with self.assertRaisesRegex(RuntimeError,'startup failed'):
                    handoff.wait_started('test',Path('/new'),log,0,'seal',request_sha256='request',timeout=5)

    def test_marker_for_other_operator_does_not_confirm_start(self):
        with tempfile.TemporaryDirectory() as t:
            log=Path(t)/'log';log.write_text(json.dumps({'status':'CONTINUATION_PREFLIGHT_PASS','operator_sha256':'wrong'})+'\n')
            with patch.object(handoff,'startup_snapshot',side_effect=[('active',123,b'/new/e06_continue.py'),('failed',0,b'')]), patch.object(handoff.time,'sleep'):
                with self.assertRaisesRegex(RuntimeError,'startup failed'):
                    handoff.wait_started('test',Path('/new'),log,0,'seal',timeout=5)

    def test_sigterm_raises_through_finally(self):
        cleaned=[]
        with self.assertRaises(handoff.Cancelled):
            try:handoff.cancel(15,None)
            finally:cleaned.append(True)
        self.assertEqual(cleaned,[True])

    def test_cancellation_after_stop_signal_still_resumes_coordinator(self):
        with patch.object(handoff.os,'pidfd_open',return_value=42):
            coordinator=handoff.Coordinator(123)
        with patch.object(handoff.signal,'pidfd_send_signal',side_effect=[handoff.Cancelled(),None]) as send:
            with self.assertRaises(handoff.Cancelled):
                try:coordinator.pause()
                finally:coordinator.resume()
            self.assertEqual([c.args for c in send.call_args_list],[(42,signal.SIGSTOP),(42,signal.SIGCONT)])

    def test_cancellation_after_term_retains_stop_requested_for_recovery(self):
        with patch.object(handoff.os,'pidfd_open',return_value=42):
            coordinator=handoff.Coordinator(123)
        coordinator.paused=True
        with patch.object(handoff.signal,'pidfd_send_signal',side_effect=[handoff.Cancelled(),None]):
            with self.assertRaises(handoff.Cancelled):
                try:coordinator.stop()
                finally:coordinator.resume()
        self.assertTrue(coordinator.stop_requested)
        self.assertFalse(coordinator.paused)


if __name__=='__main__':unittest.main()
