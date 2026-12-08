import unittest
from unittest.mock import patch

import script_test_paths
from performance import quick_perf_cpu as cpu


class SelectionTests(unittest.TestCase):
    def test_busy_cpu_and_sibling_avoided(self):
        samples = [{0:(0,0),1:(0,0),2:(0,0),3:(0,0)},
                   {0:(100,0),1:(100,100),2:(100,100),3:(100,0)}]
        rows = cpu.rank_samples(samples, {0,1,2}, {0:[0],1:[1,3],2:[2]})
        self.assertEqual(rows[0]['cpu'], 2)
        self.assertEqual(rows[1]['core_busy_peak'], 1)

    def test_spike_not_hidden_by_average(self):
        samples = [{0:(0,0),1:(0,0)}, {0:(100,0),1:(100,60)}, {0:(200,100),1:(200,120)}]
        self.assertEqual(cpu.rank_samples(samples,{0,1},{0:[0],1:[1]})[0]['cpu'],1)

    def test_invalid_or_missing_counters_excluded(self):
        self.assertEqual(cpu.rank_samples([{0:(10,4)},{0:(9,4)}],{0},{0:[0]}), [])
        self.assertEqual(cpu.rank_samples([{0:(0,0)},{0:(10,10)}],{0},{0:[0,2]}), [])

    def test_explicit_skips_detection_and_checks_affinity(self):
        with patch.object(cpu.os,'sched_getaffinity',return_value={2}), patch.object(cpu,'counters') as read:
            self.assertEqual(cpu.select_cpu(2)[0],2)
            read.assert_not_called()
            with self.assertRaises(ValueError): cpu.select_cpu(0)

    def test_allowed_only_and_deterministic_tie(self):
        samples=[{0:(0,0),2:(0,0),4:(0,0)},{0:(100,100),2:(100,100),4:(100,100)}]
        self.assertEqual([r['cpu'] for r in cpu.rank_samples(samples,{2,4},{2:[2],4:[4]})],[2,4])

    def test_auto_records_selection(self):
        import sys
        sys.path.insert(0,str(script_test_paths.ROOT/'experiments/support/runner'))
        samples=[{2:(i*100,i*95)} for i in range(4)]
        with patch.object(cpu.os,'sched_getaffinity',return_value={2}), patch.object(cpu,'counters',side_effect=samples), patch.object(cpu.time,'sleep'), patch('performance_host.optional_text',return_value='2'):
            selected,record=cpu.select_cpu()
        self.assertEqual(selected,2)
        self.assertEqual(record['mode'],'auto-load')
        self.assertEqual(len(record['candidates']),1)
        self.assertIsNone(record['warning'])


if __name__ == '__main__':
    unittest.main()
