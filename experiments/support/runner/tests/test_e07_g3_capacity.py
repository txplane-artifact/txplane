"""Capacity certificate mutation tests; fixtures are not VM measurements."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import e07_g3_capacity as capacity
import e07_g3_sampling as sampling
import e07_g3_r04 as entry
import e07_g3_r04_admission as admission
from test_e07_g3_r04_admission import statistics_fixture, admission_fixture


class CapacityTests(unittest.TestCase):
    def config(self):
        return dict(protocol_version=3,mode='four-positions',capacity_policy=deepcopy(capacity.POLICY))

    def test_last_child_grants_depend_on_where_denial_runs(self):
        rows = [{}, {'executions': [{'execution': {}} for _ in range(3)]}]
        with tempfile.TemporaryDirectory() as temporary:
            self.check_legacy_grant_peaks(Path(temporary), rows)

    def check_legacy_grant_peaks(self, build, rows):
        # This fixture explicitly selects the retained pre-defined-writer protocol.
        (build/'resolved.json').write_text(json.dumps(dict(implementation=dict(capacity_certificate='grant-history-v1'))))
        with patch.object(capacity, 'transcript', return_value=(rows, {})), \
             patch.object(capacity, 'request', return_value={}), patch.object(capacity, 'require_same_request'), \
             patch.object(capacity, 'verify_mixed', return_value={'results': [
                 {'allowed': True}, {'allowed': False}, {'allowed': True}]}):
            for placement in capacity.PLACEMENTS:
                for n in (49, 50):
                    success = 5 * (n + 1)
                    before_last = 5 * n
                    denied = success if placement == 'contract-static' else before_last
                    for actual in (before_last, success):
                        peaks = [success, actual, success]
                        with self.subTest(placement=placement, n=n, peaks=peaks), patch.object(
                                capacity, 'grant_counts', side_effect=[{'peak': v} for v in peaks]):
                            if actual == denied:
                                result = capacity.verify_control(build, build, placement, n, 'trace')
                                self.assertEqual(result['observed_grant_peaks'], peaks)
                            else:
                                with self.assertRaisesRegex(ValueError, 'Grant workload'):
                                    capacity.verify_control(build, build, placement, n, 'trace')

    def test_registered_denominator_keeps_n64_without_successful_timing(self):
        config=self.config();plan=entry.registration(config)
        self.assertEqual(len(plan['matrix']),45)
        self.assertEqual(plan['timing_scenario_count'],44)
        self.assertEqual(plan['planned_successful_steady_transactions'],211200)
        self.assertEqual(plan['planned_timing_transactions'],217536)
        self.assertEqual(plan['capacity_scenarios'][0]['scenario']['id'],capacity.SCENARIO)
        self.assertIsNone(plan['capacity_scenarios'][0]['successful_tps'])
        self.assertEqual(len(sampling.selected_scenarios(config)),45)
        self.assertEqual(len(sampling.timing_scenarios(config)),44)
        self.assertEqual(len(sampling.timing_scenarios(dict(protocol_version=3))),45)

    def test_no_arbitrary_exclusion_or_historical_relabel(self):
        for key,value in [('scenarios',['MIX-1024-1-48']),('resource','gas'),('treatment','skip')]:
            config=self.config();config['capacity_policy'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):sampling.timing_scenarios(config)
        config=self.config();config['protocol_version']=2
        with self.assertRaises(ValueError):sampling.timing_scenarios(config)

    def test_calibration_keeps_all_four_real_rule_points(self):
        config=self.config();config['mode']='unbound-calibration'
        self.assertEqual(len(sampling.selected_scenarios(config)),4)
        self.assertEqual(sampling.timing_scenarios(config),sampling.selected_scenarios(config))
        self.assertEqual(sampling.capacity_rows(config),[])
        cells=[dict(scenario=s.id,block=block,placement=place,status='PASS',
                    steady_ms=2.,cold_ms=3.,records=[dict(role=role) for role in sampling.roles()])
               for s in sampling.timing_scenarios(config) for block in range(12)
               for place in sampling.positions(config,block)]
        gates=admission_fixture(version=3);gates['capacity_policy']=config['capacity_policy']
        stats=sampling.finalize_statistics(cells,config,dict(r04_admission=gates))
        import e07_g3_report as report
        report.validate_statistics(json.loads(json.dumps(stats)), 'unbound-calibration')
        self.assertEqual(stats['registered_scenario_count'],4)
        self.assertEqual(stats['steady_sample_count'],9600)
        self.assertFalse(stats['formal_timing_eligible'])

    def test_formal_coverage_requires_bound_policy_and_all_remaining_points(self):
        config=self.config();stats=statistics_fixture(version=3);admitted=admission_fixture(version=3)
        stats.update(scenario_count=44,cell_count=2112,steady_sample_count=211200,
                     cold_sample_count=2112,warmup_sample_count=4224,
                     registered_scenario_count=45,capacity_policy=config['capacity_policy'],
                     capacity_scenarios=sampling.capacity_rows(config))
        stats['results']=[row for row in stats['results'] if row['scenario']['id']!=capacity.SCENARIO]
        self.assertFalse(admission.finalize(admitted,stats)['formal_timing_eligible'])
        admitted['capacity_policy']=config['capacity_policy']
        self.assertTrue(admission.finalize(admitted,stats)['formal_timing_eligible'])
        for mutate in ('missing-capacity','missing-point','capacity-tps','capacity-gate-fail'):
            bad,gate=deepcopy(stats),deepcopy(admitted)
            if mutate=='missing-capacity':bad['capacity_scenarios']=[]
            elif mutate=='missing-point':bad['results'].pop()
            elif mutate=='capacity-tps':bad['capacity_scenarios'][0]['successful_tps']=123.0
            else:gate['gates']['mixed-capacity']='FAIL'
            with self.subTest(mutate=mutate):self.assertFalse(admission.finalize(gate,bad)['formal_timing_eligible'])

    def test_statistics_reject_missing_or_extra_timing_cells(self):
        config=self.config();cells=[]
        for scenario in sampling.timing_scenarios(config):
            for block in range(12):
                for place in sampling.PLACEMENTS:
                    cells.append(dict(scenario=scenario.id,block=block,placement=place,status='PASS',
                        steady_ms=2.0,cold_ms=3.0,records=[dict(role=role) for role in sampling.roles()]))
        with patch.object(sampling,'paired_ci',return_value=dict(estimate=0)):
            result=sampling.summarize(cells,config)
            self.assertEqual(result['steady_sample_count'],211200)
            self.assertEqual(result['registered_scenario_count'],45)
            self.assertEqual(len(result['capacity_scenarios']),1)
            with self.assertRaises(ValueError):sampling.summarize(cells[:-1],config)
            with self.assertRaises(ValueError):sampling.summarize(cells+[dict(cells[0],scenario=capacity.SCENARIO)],config)

    def test_actual_count_is_bound_to_kernel_and_cannot_skip_rows(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);base=0x1000;size=256*52+8;address=base+size-4
            binary=bytearray(128);binary[:7]=b'\x7fELF\x01\x01\x01'
            struct.pack_into('<I',binary,28,52);struct.pack_into('<HH',binary,42,32,1)
            struct.pack_into('<8I',binary,52,1,128,base,base,0,size,6,4)
            (root/'kernel-builtin.elf').write_bytes(binary)
            (root/'kernel-builtin-symbols.txt').write_text(f'{base:08x} {size:08x} b minikernel::grant::TABLE\n')
            (root/'build-options.json').write_text(json.dumps(dict(configuration=dict(projections=dict(abi={capacity.RESOURCE:256})))))
            watch=dict(tag=15,symbol='minikernel::grant::TABLE',symbol_address=base,symbol_size=size,
                address=address,length=4,initial=[0]*4,capacity=256,row_bytes=52,schema='txplane.g3-grant-count-watch.v1')
            events=[dict(sequence=n,kind='KernelMemoryWrite',mode='Kernel',
                write=dict(tag=15,address=address,offset=0,bytes=list(n.to_bytes(4,'little')))) for n in range(1,257)]
            execution=dict(observations=dict(vm=events));vector=dict(watches=[watch])
            result=capacity.grant_counts(execution,vector,root,'kernel-builtin')
            self.assertEqual(result['peak'],256)
            widths = [1] * 5 + [1, 5] * 2
            wanted = (1, 2, 3, 4, 5, 6, 11, 12, 17)
            atomic = dict(observations=dict(vm=[events[n-1] for n in wanted]))
            self.assertEqual(capacity.grant_counts(atomic, vector, root, 'kernel-builtin',
                publication_widths=widths)['values'], list(wanted))
            for missing in (5, 6, 11, 12, 17):
                subset = dict(observations=dict(vm=[events[n-1] for n in wanted if n != missing]))
                with self.subTest(missing=missing), self.assertRaises(ValueError):
                    capacity.grant_counts(subset, vector, root, 'kernel-builtin', publication_widths=widths)
            for fault in ('missing','skipped','wrong-address','wrong-mode','fake-watch'):
                bad,v=deepcopy(execution),deepcopy(vector)
                if fault=='missing':bad['observations']['vm']=[]
                elif fault=='skipped':bad['observations']['vm'].pop(70)
                elif fault=='wrong-address':bad['observations']['vm'][0]['write']['address']+=4
                elif fault=='wrong-mode':bad['observations']['vm'][0]['mode']='User'
                else:v['watches'][0]['capacity']=512
                with self.subTest(fault=fault),self.assertRaises(ValueError):
                    capacity.grant_counts(bad,v,root,'kernel-builtin')


if __name__=='__main__':unittest.main()
