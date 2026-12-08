import json
from pathlib import Path
import tempfile
import unittest

from branch_report import timings


class PilotProtocols(unittest.TestCase):
    def test_parallel_wall_span_is_not_sum_of_job_durations(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);out=root/'report';out.mkdir()
            plan=dict(jobs=[dict(id='a',timing_group='E07',cpus=[0]),dict(id='b',timing_group='E07',cpus=[1])])
            state=dict(elapsed_seconds=9,completed={})
            for name,start,end in [('a',0,5),('b',2,6)]:
                d=root/'jobs'/name;d.mkdir(parents=True)
                (d/'launch.json').write_text(json.dumps(dict(started_utc=f'2026-11-17T00:00:0{start}+00:00',
                    wait_from_campaign_start_seconds=start)))
                state['completed'][name]=dict(state='EXECUTED',elapsed_seconds=end-start,
                    finished_utc=f'2026-11-17T00:00:0{end}+00:00',returncode=0,outcome='finished')
            actual=timings(root,plan,state,out)[0]
            self.assertEqual(actual['accumulated_job_seconds'],9)
            self.assertEqual(actual['wall_span_seconds'],6)
            self.assertEqual(actual['allocated_core_seconds'],9)


if __name__=='__main__':unittest.main()
