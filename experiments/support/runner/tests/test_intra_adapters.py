"""Exercise real adapter loops with a synthetic native-process boundary only."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import e07_build
import e07_experiment as g1
import intra_execution as intra
import performance_host
from component_reuse import sha


class AdapterIntegrationTests(unittest.TestCase):
    def test_g1_keeps_comparison_arms_sequential_on_one_assigned_core(self):
        from domain_execution import discover_topology
        topology=discover_topology(2)
        if len(topology['cpus'])<2:self.skipTest('two LLC domains required')
        cpu=topology['cpus'][0]
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            out=Path(tmp); variants={}
            for name in ('full-off','dirty-off'):
                driver=out/'build/variants'/name/'driver';driver.parent.mkdir(parents=True)
                driver.write_bytes(b'fixture executable identity '+name.encode())
                variants[name]=dict(driver=str(driver.relative_to(out/'build')),sha256=sha(driver))
            guest={}
            for name in ('private-reset.bpa','kernel.elf'):
                path=out/'build/guest'/name;path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(b'fixture guest identity');guest[name]=str(path.relative_to(out/'build'))
            jobs=[]
            for block in range(4):
                for variant in (('full-off','dirty-off') if block%2==0 else ('dirty-off','full-off')):
                    jobs.append(dict(id=f'{block}-{variant}',group='ablation',block=block,variant=variant,
                        path='resident',business_pages=16,scenario='normal',workload='private-reset',
                        warmup_transactions=0,measured_transactions=1))
            metadata=dict(profile='quick',jobs=jobs,cpu=cpu,
                host=dict(machine_id=sha('/etc/machine-id'),topology=performance_host.topology(cpu)))
            def native(argv,**kwargs):
                # Real fork/affinity/lease and adapter filesystem writes remain.
                self.assertEqual(os.sched_getaffinity(0),{int(argv[2])})
                time.sleep(.015)
                Path(argv[-1]).write_text(json.dumps(dict(transactions=[dict(role='measure',service_ns=100)])))
                return 0,.015,'finished'
            for target,value in [('prepared',metadata),('verify_provenance',dict(files={},layout={})),
                                 ('source_identity',{}),('source_layout',{})]:
                stack.enter_context(patch.object(g1,target,return_value=value))
            stack.enter_context(patch.object(e07_build,'check_build',return_value=dict(variants=variants,guest=dict(artifacts=guest))))
            stack.enter_context(patch('process_budget.run',side_effect=native))
            stack.enter_context(patch.object(performance_host,'lock_paths',return_value=(out/'l1',out/'l2')))
            stack.enter_context(patch.dict(os.environ,TXPLANE_INTRA_MODE='control-parallel',
                TXPLANE_INTRA_MEASUREMENT_WORKERS='2',TXPLANE_TIMING_LOG=str(out/'timing.md')))
            g1.execute(out,out)
            schedule=intra.read_plan(out,'E07-G1-all')
            self.assertTrue(schedule['concurrent'])
            self.assertEqual(len(schedule['units']),4)
            intervals=[]
            for index,group in enumerate(schedule['units']):
                observations=[json.loads((out/'raw'/job['id']/'attempt.json').read_text()) for job in group]
                self.assertEqual([o['job']['variant'] for o in observations],[j['variant'] for j in group])
                self.assertEqual({o['cpu'] for o in observations},{schedule['cpus'][index]})
                self.assertLess(observations[0]['host_after']['unix_ns'],observations[1]['host_before']['unix_ns'])
                intervals.append((observations[0]['host_before']['unix_ns'],observations[-1]['host_after']['unix_ns']))
            self.assertLess(max(intervals[0][0],intervals[1][0]),min(intervals[0][1],intervals[1][1]))
            self.assertEqual(len(list((out/'records').glob('*.json'))),8)


if __name__=='__main__':unittest.main()
