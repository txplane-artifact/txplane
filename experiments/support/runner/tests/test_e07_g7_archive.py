from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import subprocess

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e05_experiment import inventory, write
from e07_g7_archive import ACCEPTANCE_SCHEMA, audit, eligible, verify_receipt_schema


class ArchiveGateTests(unittest.TestCase):
    def test_portable_archive_receipt_versions(self):
        current = dict(schema=ACCEPTANCE_SCHEMA, status='PASS')
        for summary in ({}, {'measurement_disclosure': {'status': 'disclosed'}}):
            verify_receipt_schema(current, summary)
        with self.assertRaisesRegex(ValueError, 'legacy publication field'):
            verify_receipt_schema(dict(current, paper_ready=True), {})

        for version, summary in ((1, {}), (2, {'measurement_disclosure': {'status': 'disclosed'}})):
            legacy = dict(schema=f'txplane.e07.g7.archive-acceptance.v{version}', status='PASS')
            with self.subTest(version=version):
                verify_receipt_schema(dict(legacy, paper_ready=True), summary)
                for invalid in (legacy, dict(legacy, paper_ready=False), dict(legacy, paper_ready=1)):
                    with self.assertRaisesRegex(ValueError, 'legacy archive qualification'):
                        verify_receipt_schema(invalid, summary)
                wrong_source = {} if summary else {'measurement_disclosure': {'status': 'disclosed'}}
                with self.assertRaisesRegex(ValueError, 'legacy archive qualification'):
                    verify_receipt_schema(dict(legacy, paper_ready=True), wrong_source)

    def test_quick_hold_or_incomplete_sampling_cannot_receive_paper_qualification(self):
        summary=dict(profile='paper',status='PASS',implementation_accepted=True,
            semantic_accepted=True,performance_accepted=True,executed_sequences=480)
        statistics=dict(timer_qualified=True,paper_sampling_complete=True,distributions=[{'successful':48000}])
        eligible(summary,statistics)
        for key,value in (('profile','quick'),('status','HOLD'),('semantic_accepted',False),
                          ('performance_accepted',False),('executed_sequences',479)):
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'complete paper'):
                eligible(summary|{key:value},statistics)
        for key,value in (('timer_qualified',False),('paper_sampling_complete',False),
                          ('distributions',[{'successful':47999}])):
            with self.subTest(key=key),self.assertRaises(ValueError):eligible(summary,statistics|{key:value})

    def test_failed_tamper_audit_restores_exact_raw_and_record_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);run=root/'run';raw=run/'raw/one';raw.mkdir(parents=True)
            write(run/'run.json',{'plan':{'jobs':[{'id':'one'}]}})
            write(raw/'result.json',{'request_sha256':'original','transactions':[]})
            record=run/'records/one.json';write(record,{'files':inventory(raw)})
            before=(raw/'result.json').read_bytes(),record.read_bytes()
            # A verifier incorrectly accepting the first tampered result must
            # abort the archive and leave the copied raw exactly restored.
            with patch('e07_g7_archive.subprocess.run',return_value=subprocess.CompletedProcess([],0)):
                with self.assertRaisesRegex(ValueError,'request-binding'):audit(run,root/'audit')
            self.assertEqual(before,((raw/'result.json').read_bytes(),record.read_bytes()))


if __name__=='__main__':unittest.main()
