"""Adversarial oracle checks using frozen real Depth2 (N=3, D=2) receipts."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g5_p3_oracle import verify_effect_rows, verify_row, final_material, words
from e07_g5_scenarios import scene, validate_scene, coverage
from e07_g5_historical import frames


class G5P3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f=json.loads((Path(__file__).parent/'fixtures/e07_g5_p3_Depth2-N3-D2.json').read_text())

    def data(self,decision='allow'):
        return json.loads(zlib.decompress(bytes.fromhex(self.f['rows'][decision]['json_zlib_hex'])))

    def check(self,data,decision='allow'):
        return verify_row(data['sequence'],data['row'],data['step'],self.f['symbols'],self.f['budget'],
                          'retain',decision,'frozen actual guest correctness regression',historical=True)

    def test_current_effects_require_deployment_proof_before_reading_historical_rows(self):
        data=self.data()
        sequence=dict(data['sequence'],activation=dict(active_hex='aa',final_hex='aa'),
                      transactions=[{},data['row']])
        args=(sequence,[data['step']],self.f['symbols'],self.f['budget'],'retain','allow',['frozen row'])
        with self.assertRaisesRegex(ValueError,'missing deployment configuration proof'):
            verify_effect_rows(*args)

    def test_current_run_rejects_an_obsolete_build_before_writing_results(self):
        from e07_g5_p3 import run, verify_run
        with tempfile.TemporaryDirectory() as temp:
            build = Path(temp)
            output = build / "Depth2-N3-D2-run"
            (build / "p3-workload-contract.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "registered-type workload build"):
                run(output, build)
            self.assertFalse(output.exists())
            output.mkdir()
            for version in ("v1", "v2"):
                (output / "plan.json").write_text(json.dumps({"schema": "txplane.e07.g5.p3-run." + version}))
                with self.subTest(version=version), self.assertRaisesRegex(ValueError, "P3 plan drift"):
                    verify_run(output)

    def test_current_policy_rejects_the_historical_bare_type_vector(self):
        data=self.data();obs=data['row']['receipt']['workload_observation']
        with self.assertRaisesRegex(ValueError,'object type/length'):
            final_material(obs,frames(obs))

    def test_current_policy_uses_separate_definers_and_only_b_write_epoch(self):
        data=self.data();obs=data['row']['receipt']['workload_observation'];history=frames(obs)
        hook=obs['security_invocations']['calls'][0];raw=bytearray.fromhex(hook['input_hex'])
        h=words(raw,0,11);payload=words(raw,h[4],8);effect=words(raw,payload[0],12)
        for i in range(effect[3]):
            at=payload[0]+effect[2]+i*40
            row=words(raw,at,10)
            struct.pack_into('<I',raw,at+8,0x80000000 if row[1]==2 else 0x80000001)
            if row[1]==2:
                struct.pack_into('<II',raw,at+20,row[5]+1,1)
        hook['input_hex']=raw.hex()
        self.assertEqual(final_material(obs,history)['update_epochs'],[(1,1)])

    def test_actual_allow_and_final_deny(self):
        for decision in ('allow','deny'):
            with self.subTest(decision=decision):
                result=self.check(self.data(decision),decision)
                self.assertEqual(result['scene']['name'],'Depth2 (N=3, D=2)')
                self.assertEqual(result['lineage']['update_source_frame'],1)

    def test_old_effect_cannot_be_retagged_to_later_same_contract_frame(self):
        data=self.data();obs=data['row']['receipt']['workload_observation'];history=frames(obs)
        hook=obs['security_invocations']['calls'][0];raw=bytearray.fromhex(hook['input_hex'])
        h=words(raw,0,11);payload=words(raw,h[4],8);effect=words(raw,payload[0],12)
        # The later B Frame 3 has the SAME contract handle but a different life.
        self.assertEqual(history[1][1],history[3][1])
        struct.pack_into('<I',raw,payload[0]+effect[4]+8+4,3)
        hook['input_hex']=raw.hex()
        with self.assertRaisesRegex(ValueError,'retagged|LINEAGE'):
            final_material(obs,history,historical=True)

    def test_old_event_cannot_be_retagged_to_later_same_contract_frame(self):
        data=self.data();obs=data['row']['receipt']['workload_observation'];history=frames(obs)
        hook=obs['security_invocations']['calls'][0];raw=bytearray.fromhex(hook['input_hex'])
        h=words(raw,0,11);payload=words(raw,h[4],8);effect=words(raw,payload[0],12)
        struct.pack_into('<I',raw,payload[0]+effect[8],3);hook['input_hex']=raw.hex()
        with self.assertRaisesRegex(ValueError,'event source'):
            final_material(obs,history,historical=True)

    def test_final_policy_must_observe_all_frames_returned(self):
        data=self.data();obs=data['row']['receipt']['workload_observation'];history=frames(obs)
        hook=obs['security_invocations']['calls'][0];raw=bytearray.fromhex(hook['input_hex'])
        h=words(raw,0,11);payload=words(raw,h[4],8)
        struct.pack_into('<I',raw,payload[2]+3*20+16,0);hook['input_hex']=raw.hex()
        with self.assertRaisesRegex(ValueError,'history differs|before all frames'):
            final_material(obs,history,historical=True)

    def test_final_deny_cannot_commit_any_old_update_or_root_create(self):
        for kind in ('update','create'):
            with self.subTest(kind=kind):
                data=self.data('deny')
                if kind=='update':data['row']['objects_after'][0]['version']+=1
                else:data['row']['objects_after'].append({'id':98})
                with self.assertRaisesRegex(ValueError,'leaked business effects'):
                    self.check(data,'deny')

    def test_allow_cannot_lose_old_update_or_root_create(self):
        for kind in ('update','create'):
            with self.subTest(kind=kind):
                data=self.data()
                if kind=='update':data['row']['objects_after'][0]['data_hex']='00'*4096
                else:data['row']['objects_after'].pop()
                with self.assertRaisesRegex(ValueError,'not committed exactly'):
                    self.check(data)

    def test_rejection_still_requires_actual_fee_settlement(self):
        data=self.data('deny');data['row']['fee_settlement']['fee_amount']-=1
        with self.assertRaisesRegex(ValueError,'Gas/Fee'):
            self.check(data,'deny')

    def test_depth4_argument_is_n3_d4_and_coverage_includes_uncovered(self):
        value=scene('04000000')
        self.assertEqual((value['scene'],value['N'],value['D']),('Depth4',3,4))
        c=coverage([{'scene':scene('03000000')}])
        self.assertEqual([s['name'] for s in c['covered']],['Depth2 (N=3, D=2)'])
        self.assertEqual(len(c['uncovered']),4)

    def test_display_name_cannot_hide_wrong_actual_n_or_d(self):
        data=self.data();r=data['row']['receipt'];h=frames(r['workload_observation'])
        for payload in ('04000000','08000000'):
            with self.subTest(payload=payload),self.assertRaisesRegex(ValueError,'scene [ND] differs'):
                validate_scene({'payload_hex':payload},r,h)

    def test_scene_rejects_unknown_or_malformed_guest_arguments(self):
        for payload in ('02000000','03','0300000000'):
            with self.subTest(payload=payload),self.assertRaises(ValueError):scene(payload)


if __name__=='__main__':unittest.main()
