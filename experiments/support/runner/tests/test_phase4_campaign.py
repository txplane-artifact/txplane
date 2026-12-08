from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase4_campaign import schedule, validate_order, check, run, historical_id
from long_run import file_sha, TAIL_POLICY
from t6_scan import write_new
import performance_host


class CampaignTests(unittest.TestCase):
    def test_history_identity_distinguishes_cycles_and_survives_relocation(self):
        first = {"created_unix_ns": 1, "cases": [{"id": "same"}]}
        second = {**first, "created_unix_ns": 2}
        self.assertNotEqual(historical_id(first, "same"), historical_id(second, "same"))
        self.assertEqual(historical_id(first, "same"), historical_id(dict(first), "same"))
        self.assertNotEqual(historical_id(first, "same"), historical_id(first, "other"))

    def test_preregistered_counterbalanced_separate_populations(self):
        cases = schedule(7, 10000, 900000)
        self.assertEqual(len(cases), 30)
        self.assertEqual(len({c['id'] for c in cases}), 30)
        for arm in ('mixed', 'zero-failure'):
            self.assertEqual([c['repetition'] for c in cases if c['kind'] == 'mixed' and c['arm'] == arm], list(range(7)))
        self.assertEqual([c['arm'] for c in cases[:2]], ['zero-failure', 'mixed'])
        self.assertEqual([c['arm'] for c in cases[4:6]], ['mixed', 'zero-failure'])
        for budget in (2, 4):
            self.assertEqual(len([c for c in cases if c.get('budget') == budget]), 7)
        self.assertEqual([c['kind'] for c in cases[-2:]], ['soak', 'soak'])

    def test_invalid_repetition_workload_or_duration(self):
        for values in ((6,10000,900000), (7,7999,900000), (7,8001,900000), (7,10000,1)):
            with self.assertRaises(ValueError): schedule(*values)

    def test_missing_reordered_overlapping_and_partial_runs_rejected(self):
        campaign = {'created_unix_ns':10, 'cases':[{'plan_sha256':'a'}, {'plan_sha256':'b'}]}
        good = [dict(plan_sha256='a', exit_code=0, interrupted=None, started_unix_ns=11, ended_unix_ns=12),
                dict(plan_sha256='b', exit_code=0, interrupted=None, started_unix_ns=13, ended_unix_ns=14)]
        validate_order(campaign, good)
        for bad in (good[:1], list(reversed(good)), [good[0], good[1] | {'started_unix_ns':11}],
                    [good[0] | {'started_unix_ns':9}, good[1]],
                    [good[0] | {'exit_code':1}, good[1]],
                    [good[0] | {'interrupted':'timeout'}, good[1]]):
            with self.assertRaises(ValueError): validate_order(campaign, bad)

    def test_manifest_change_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_new(root/'campaign.json', {'schema':'txplane.phase4.campaign.v1','tail_policy':TAIL_POLICY,'cases':[]})
            write_new(root/'campaign-seal.json', {'campaign_sha256':file_sha(root/'campaign.json')})
            self.assertEqual(check(root)['cases'], [])
            with (root/'campaign.json').open('a') as handle: handle.write(' ')
            with self.assertRaises(ValueError): check(root)

    def test_no_automatic_retry_of_started_campaign(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root/'runs'/'partial').mkdir(parents=True)
            with patch('phase4_campaign.check', return_value={'cases':[]}), patch('phase4_campaign.command') as command:
                with self.assertRaises(ValueError): run(root)
                command.assert_not_called()

    def test_nested_archives_use_the_workspace_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'chain/txplane-chain').mkdir(parents=True)
            (root/'Cargo.toml').touch()
            (root/'chain/txplane-chain/Cargo.toml').touch()
            for path in ('experiments/support/runner/performance_host.py',
                         'target/campaign/plans/repeat/tools/performance_host.py',
                         'target/report/g5-g6/tools/performance_host.py'):
                self.assertEqual(performance_host.repository_root(root/path), root)
            self.assertIsNone(performance_host.repository_root(root.parent/'outside/tools/host.py'))
        with patch.object(performance_host, 'ROOT', None):
            with self.assertRaises(ValueError):
                with performance_host.exclusive(): pass
