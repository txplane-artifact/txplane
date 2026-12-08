"""R02 ordering and evidence accounting must not grant coverage from labels."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from control_r02 import Evidence, DENOMINATORS, ledger, policy, schedule
from control_workloads import draft_plan
from control_closeout import directed_output


class R02Tests(unittest.TestCase):
    def test_directed_test_accepts_complete_backend_interleaving_without_losing_failures(self):
        diagnostic = ('TXPLANE_MEMORY_BACKEND transaction_id=3 requested=software-mmu actual=software-mmu '
                      'ready=1 compiled_policy=software-mmu-only pid=123\n')
        summary = '\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out; finished in 0.1s\n'
        for status in ('ok', 'FAILED', 'ignored'):
            row = 'test fixture::boundary ... ' + status + '\n'
            for position in range(len(row)):
                with self.subTest(status=status, position=position):
                    output = 'running 1 test\n' + row[:position] + diagnostic + row[position:] + summary
                    if status == 'ok':
                        directed_output(output, 'fixture::boundary')
                    else:
                        with self.assertRaises(ValueError):
                            directed_output(output, 'fixture::boundary')

    def test_directed_test_uses_exact_show_output_success_with_other_diagnostics(self):
        output = ('running 1 test\ntest fixture::boundary ... diagnostic output\nok\n\n'
                  'successes:\n\nsuccesses:\n    fixture::boundary\n\n'
                  'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out; finished in 0.1s\n')
        directed_output(output, 'fixture::boundary')
        for bad in (output.replace('    fixture::boundary', '    fixture::retired_boundary'),
                    output.replace('    fixture::boundary\n', '    fixture::boundary\n    fixture::boundary\n'),
                    output.replace('\nok\n', '\nFAILED\n'), output.replace('1 passed', '0 passed'),
                    output.replace('0 failed', '1 failed'), output.replace('0 ignored', '1 ignored'),
                    output.replace('running 1 test', 'running 0 tests'), output + output):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                directed_output(bad, 'fixture::boundary')

    def test_directed_test_rejects_similar_names_duplicates_and_incomplete_output(self):
        row = 'test fixture::boundary ... ok\n'
        output = ('running 1 test\n' + row + '\ntest result: ok. 1 passed; 0 failed; 0 ignored; '
                  '0 measured; 12 filtered out; finished in 0.1s\n')
        directed_output(output, 'fixture::boundary')
        for bad in (output.replace('fixture::boundary', 'fixture::boundary_extra'),
                    output.replace(row, row + row), output.split('test result:')[0],
                    output.replace(' ... ok', ' ... FAILED')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                directed_output(bad, 'fixture::boundary')

    def test_priorities_keep_all_seed_groups_and_required_applications(self):
        rows=schedule({'seeds':[0,1,2]})
        self.assertEqual(len(rows),15)
        self.assertEqual([row['suite'] for row in rows[:9]],['normal']*3+['attack']*3+['application']*3)
        self.assertEqual([row['suite'] for row in rows[9:]],['history']*3+['cache']*3)
        self.assertEqual(policy()['applications'],{'APP-SWAP':'required','APP-LIQUIDATION':'required'})

    def fixture(self):
        targets=draft_plan('paper')['case_targets']
        return dict(status='INCOMPLETE',strict_t1_t10=dict(status='INCOMPLETE'),
                    cases={case:dict(required=len(rows),covered_targets=[],unknown=list(rows))
                           for case,rows in targets.items()})

    def test_missing_evidence_stays_unverified_with_all_fixed_denominators(self):
        with tempfile.TemporaryDirectory() as home:
            report=ledger(self.fixture(),Evidence(home))
        self.assertEqual(report['denominators'],DENOMINATORS)
        self.assertEqual(len(report['targets']),399)
        self.assertTrue(all(row['status']=='unverified' and row['gap'] for row in report['targets']))

    def test_pass_label_without_attributable_proof_is_rejected(self):
        result=self.fixture();row=result['cases']['E04-ATTACK']
        row['covered_targets'].append(row['unknown'].pop())
        with tempfile.TemporaryDirectory() as home:
            with self.assertRaisesRegex(ValueError,'no attributable proof'):
                ledger(result,Evidence(home))

    def test_deleted_and_duplicate_targets_are_rejected(self):
        for duplicate in (False,True):
            result=self.fixture();row=result['cases']['E04-COVER']
            row['unknown'].pop()
            if duplicate:row['unknown'].append(row['unknown'][0])
            with tempfile.TemporaryDirectory() as home:
                with self.assertRaisesRegex(ValueError,'duplicated or reduced'):
                    ledger(result,Evidence(home))

    def test_evidence_uses_relative_content_identity_and_cannot_escape(self):
        with tempfile.TemporaryDirectory() as home:
            root=Path(home);raw=root/'raw.json';raw.write_text('{"actual":true}')
            collector=Evidence(root)
            collector.add(['target'],'independent.predicate',[raw],kind='directed-production-test')
            record=collector.targets['target'][0]['files'][0]
            self.assertEqual(record['path'],'raw.json')
            self.assertEqual(len(record['sha256']),64)
            with self.assertRaisesRegex(ValueError,'escapes'):
                collector.file(__file__)


if __name__=='__main__':unittest.main()
