import fcntl
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g4_catalog import registration, synthetic_scenarios, coin_scenarios, roles
from e07_g4_model import data_objects, payload, expected_result, tokens, resource_preflight, coin_preflight, negative_failure
from e07_g4_resource_gate import check_coordination, terminal_status, require_released
from e07_g4_resource_gate import audit_after_reboot, capture


class R05PreparationTests(unittest.TestCase):
    def test_catalog_retains_endpoints_and_exact_rotation_population(self):
        plan=registration()
        self.assertEqual((len(coin_scenarios()),len(synthetic_scenarios())),(14,38))
        self.assertEqual(len(roles('paper')),103)
        self.assertEqual(plan['independent_blocks'],10)
        self.assertEqual(len(plan['diagnostic_points']),6)
        self.assertEqual(len(plan['comparisons']),3)
        self.assertEqual(plan['planned_timing_transactions'],35880)
        self.assertFalse(plan['formal_timing_eligible'])
        self.assertEqual(max(p['N'] for p in synthetic_scenarios()),64)
        self.assertEqual(max(p['S'] for p in synthetic_scenarios()),1048576)

    def test_expected_uses_every_word_and_the_previous_result(self):
        data=[struct.pack('<4I',1,2,3,4)]*4
        # Expand the recurrence independently of compute() for this golden case.
        x=(40 ^ 17 ^ 9 ^ 1)+0x7f4a7c15
        golden=(((x<<7)|(x>>25))&0xffffffff)^0x85ebca6b
        self.assertEqual(tokens(data,1,1,17,9),[golden])
        first=tokens(data,1,8,17,9)
        changed=list(data);changed[-1]=changed[-1][:-4]+struct.pack('<I',0xffffffff)
        self.assertNotEqual(tokens(changed,1,8,17,9),first)
        self.assertNotEqual(tokens(data,1,8,17,10),first)

    def test_fixed_small_controls_and_full_independent_oracle(self):
        for s in (64,1024,1048576):
            data=data_objects(s,3)
            control=payload(data,2,8,3)
            self.assertEqual(len(control),280)
            result=expected_result(data,control)
            self.assertEqual(struct.unpack('<4I',result)[1:],(8,8,1))
            corrupt=bytearray(control);corrupt[144]^=1
            with self.assertRaisesRegex(ValueError,'oracle tokens'):
                expected_result(data,bytes(corrupt))

    def test_common_capacity_is_not_increased_or_relabelled_success(self):
        abi={key:1000000 for key in ('protocol.objects.grant_history_rows',
            'protocol.execution.max_frame_history_rows','protocol.execution.max_active_slots',
            'protocol.objects.max_distinct_objects_per_tx','protocol.objects.max_write_epochs',
            'protocol.abi.max_call_bytes','protocol.abi.max_return_bytes')}
        abi.update({'protocol.objects.grant_history_rows':256,
            'protocol.objects.max_distinct_objects_per_tx':64})
        self.assertEqual(resource_preflight(abi,n=50)['status'],'PASS')
        self.assertEqual(resource_preflight(abi,n=64)['checks']
            ['protocol.objects.max_write_epochs']['required'],193)
        for n in (51,64):
            gate=resource_preflight(abi,n=n)
            self.assertEqual(gate['status'],'CAPACITY_BOUNDARY')
            self.assertFalse(gate['successful_tps_eligible'])
        self.assertEqual(coin_preflight(abi,'split',64)['status'],'CAPACITY_BOUNDARY')
        self.assertEqual(coin_preflight(abi,'merge',64)['status'],'CAPACITY_BOUNDARY')
        self.assertEqual(coin_preflight(abi,'transfer',64)['status'],'CAPACITY_BOUNDARY')
        self.assertEqual(coin_preflight(abi,'transfer',64)['initial_imported_objects'],65)
        self.assertEqual(coin_preflight(abi,'merge',64)['initial_imported_objects'],66)

    def test_rejection_identity_is_the_last_b_frame_not_an_early_failure(self):
        semantic=dict(kind=3,contract=1,frame=8,code=91,message=[])
        self.assertEqual(negative_failure(6,8),semantic)
        self.assertEqual(negative_failure(5,1)['code'],0x434f1002)
        panic=negative_failure(11,8)
        self.assertEqual((panic['kind'],panic['code'],bytes(panic['message'])),(1,996,b'G4 SyntheticFunction'))
        with self.assertRaises(ValueError):negative_failure(0,8)

    def test_strict_failure_interruption_and_partial_pass_are_distinct(self):
        prefix='TXPLANE_E2E_SUMMARY '
        complete='scope=stable-v1-t1-t10 mode=run status=PASS suite_id=7 source_strict=1 stages_fail=0 stable_kind=final t9_performance=PASS stable_final=PASS'
        self.assertEqual(terminal_status(prefix+complete)[0],'PASS')
        self.assertEqual(terminal_status(prefix+complete.replace('status=PASS','status=FAIL'))[0],'FAIL')
        self.assertEqual(terminal_status('')[0],'INTERRUPTED_OR_INCOMPLETE')
        self.assertEqual(terminal_status(prefix+complete.replace('stable_final=PASS','stable_final=FAIL'))[0],'INCOMPLETE_OR_NONFINAL')
        self.assertNotEqual(terminal_status(prefix+complete+'\n'+prefix+complete)[0],'PASS')

    def test_another_run_review_or_busy_lock_cannot_release_the_gate(self):
        owner=dict(run='/fixture/current')
        review=dict(source_run='/fixture/previous',acceptance_status='FAIL',reason='compile',r05_action='reviewed')
        completed=dict(owner_terminated=True,lock_available=True,status='FAIL')
        with patch('e07_g4_resource_gate.observe',return_value=completed):
            with self.assertRaises(ValueError):require_released(owner,review)
            review['source_run']=owner['run']
            self.assertEqual(require_released(owner,review)['status'],'FAIL')
        with patch('e07_g4_resource_gate.observe',return_value=dict(completed,lock_available=False,status='PASS')):
            with self.assertRaisesRegex(ValueError,'active'):require_released(owner,review)

    def test_strict_timing_appends_preserve_captured_lock_identity(self):
        capture = 'activity_wait_seconds=1\nactivity_lock=/original\ncheckout_activity_lock=/checkout\n'
        preflight = 'input_preflight_seconds=4\n'
        compiler = 'compiler_wait_and_setup_seconds=0\n'
        for original in (capture, capture + preflight, capture + preflight + compiler):
            check_coordination(original, capture + preflight + compiler)
        for changed in (capture.replace('/original', '/other'), capture[:-1],
                        capture + 'activity_lock=/other\n', capture + compiler + compiler,
                        capture + preflight + 'input_preflight_seconds=5\n',
                        capture + 'input_preflight_seconds=partial\n', capture + compiler.rstrip()):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                check_coordination(capture, changed)

    def test_previous_boot_requires_verified_strict_evidence_and_the_original_free_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            batch = Path(tmp)
            run = batch / 'strict-t1-t10/software-mmu/run-test'
            run.mkdir(parents=True)
            lock = batch / 'activity.lock'
            lock.touch()
            (run / 'coordination.txt').write_text(f'activity_lock={lock}\n')
            summary = run / 'summary.txt'
            summary.write_text('TXPLANE_E2E_SUMMARY scope=stable-v1-t1-t10 mode=run status=PASS '
                               'suite_id=7 source_strict=1 stages_fail=0 stable_kind=final '
                               't9_performance=PASS stable_final=PASS\n')
            os.utime(summary, (1, 1))
            current = capture(run, [os.getpid()])
            previous = dict(current, boot_id='previous-boot')
            with self.assertRaisesRegex(ValueError, 'requires a fresh audit'):
                require_released(previous)
            with self.assertRaisesRegex(ValueError, 'previous boot'):
                audit_after_reboot(current, batch)
            with self.assertRaisesRegex(ValueError, 'outside the source batch'):
                audit_after_reboot(previous, batch / 'other')
            with patch('control_strict.verify', return_value={'status': 'PASS', 'source_commit': 'a' * 40}) as verify:
                audited = audit_after_reboot(previous, batch)
                self.assertEqual(require_released(audited)['status'], 'PASS')
                verify.assert_called_with(run, batch)
                with lock.open('rb') as held:
                    fcntl.flock(held, fcntl.LOCK_EX)
                    with self.assertRaisesRegex(ValueError, 'active'):
                        require_released(audited)
                with self.assertRaisesRegex(ValueError, 'original run or lock'):
                    require_released(dict(audited, activity_lock=str(batch / 'other.lock')))
                with self.assertRaisesRegex(ValueError, 'differs from the audit'):
                    require_released(dict(audited, strict_verification={}))
            with patch('control_strict.verify', side_effect=ValueError('failed strict evidence')):
                with self.assertRaisesRegex(ValueError, 'failed strict evidence'):
                    require_released(audited)
            os.utime(summary, None)
            with self.assertRaisesRegex(ValueError, 'predate this boot'):
                audit_after_reboot(previous, batch)

if __name__=='__main__':unittest.main()
