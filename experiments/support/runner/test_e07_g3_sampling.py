import copy
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import e07_g3_sampling as sampling
from e07_g3_matrix import PLACEMENTS, Scenario, paper_matrix, r04_matrix, placement_order
from e07_g3_synthetic_oracle import decode_root


class SamplingTests(unittest.TestCase):
    def test_r04_plan_cell_requires_process_proof_while_historical_versions_remain_readable(self):
        scenario=paper_matrix()[0]
        with (patch.object(sampling,'verify_host_cell'),
              patch.object(sampling,'build_for',return_value=Path('/sealed')),
              patch.object(sampling,'request_for',return_value={'marker':'TOOL TEST'})):
            for version in (1,2,3):
                plan=dict(config=dict(protocol_version=version),sampling_directory='/original/run',cpu=4)
                with patch.object(sampling,'verify_cell',return_value={}) as verifier:
                    result=sampling.verify_plan_cell('/relocated/run/NR-2-1/00/kernel-builtin',
                        scenario,'kernel-builtin',0,plan)
                self.assertEqual(result['block'],0)
                process=verifier.call_args.kwargs['process']
                if version==3:
                    self.assertEqual(process,dict(driver=Path('/sealed/plain-off-driver'),
                        original_directory=Path('/original/run/NR-2-1/00/kernel-builtin'),expected_cpu=4))
                else:
                    self.assertIsNone(process)

    def test_r04_exact_catalog_and_shared_mixed_build(self):
        scenarios = sampling.selected_scenarios(dict(protocol_version=3))
        self.assertEqual(len(scenarios), 45)
        self.assertEqual([s.id for s in scenarios[:7]], [s.id for s in paper_matrix()[:7]])
        mixed = scenarios[7:]
        self.assertTrue(all(s.rule == 'MixedStateScanV2' and s.k == 5 for s in mixed))
        self.assertEqual([sum(axis in s.axes for s in mixed) for axis in ('S', 'R', 'N')], [15, 13, 12])
        self.assertEqual(next(s.axes for s in mixed if s.id == 'MIX-1024-1-1'), ('S', 'R', 'N'))
        config = dict(protocol_version=3, builds=dict(mixed='/sealed/mixed'))
        self.assertEqual({sampling.build_for(config, s) for s in mixed}, {Path('/sealed/mixed')})
        self.assertEqual(max(s.n for s in mixed), 64)
        self.assertEqual(max(s.s for s in mixed), 1048576)
        for values in (dict(s=65, r=1, n=1, k=5), dict(s=1024, r=1, n=65, k=5),
                       dict(s=1024, r=1, n=1, k=4)):
            with self.assertRaises(ValueError): Scenario('bad', 'MixedStateScanV2', **values)
        self.assertEqual(len(paper_matrix()), 27)

    @staticmethod
    def mixed_build(root):
        """Small TOOL TEST artifacts, used only to exercise input generation."""
        (root/'workspace-plain').mkdir()
        (root/'workspace-plain/guest.rs').write_text('// TOOL TEST, not a runnable guest')
        names = [p + suffix for p in PLACEMENTS for suffix in ('.elf', '-symbols.txt')]
        names += ['static.bpa', 'plain.bpa', 'mixed.txar']
        for name in names: (root/name).write_text('TOOL TEST: '+name)
        (root/'resolved.json').write_text(json.dumps(dict(schema='txplane.e07.g3-mixed-build.v5',
            compiled_probe='off', implementation=dict(host_transport='kernel-canonical-request-v1',
            scan='aligned-u32-sum-v1'), files={n:sampling.sha(root/n) for n in names})))

    def test_r04_request_uses_one_catalog_and_103_paired_transactions(self):
        scenario = next(s for s in r04_matrix() if s.id == 'MIX-1024-1-32')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); self.mixed_build(root)
            a = sampling.request_for(root, scenario, PLACEMENTS[0], 2)
            b = sampling.request_for(root, scenario, PLACEMENTS[1], 2)
            self.assertEqual(a['genesis'], b['genesis'])
            self.assertEqual(a['vectors'], b['vectors'])
            steps = a['vectors'][0]['recipe']['steps']
            self.assertEqual([x['role'] for x in steps], sampling.roles())
            self.assertEqual(len({x['payload_hex'] for x in steps}), 103)
            self.assertEqual([x['transaction_id'] for x in steps], list(range(1000,1103)))
            self.assertTrue(all(struct.unpack('<68I', bytes.fromhex(s['payload_hex']))[:3] ==
                                (1024,1,32) for s in steps))
            self.assertEqual(a['artifacts']['guest_bpa'], b['artifacts']['guest_bpa'])
            self.assertTrue(a['compact_state'])
            revised = sampling.request_for(root, scenario, PLACEMENTS[0], 2, {'sampling_revision': 2})
            short = revised['vectors'][0]['recipe']['steps']
            self.assertEqual(len(short), 23)
            self.assertEqual([row['role'] for row in short], ['cold', 'warmup', 'warmup'] + ['steady']*20)
            self.assertEqual(short, steps[:23])
            self.assertEqual(revised['genesis'], a['genesis'])

    def test_r04_compact_oracle_rejects_wrong_workload_state_gas_and_timing(self):
        from e07_g3_mixed import digest_value
        scenario = next(s for s in r04_matrix() if s.id == 'MIX-64-1-1')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); self.mixed_build(root)
            request = sampling.request_for(root, scenario, PLACEMENTS[0], 0)
            # Explicit historical synthetic fixture: the deployed-writer oracle
            # is covered separately by the V5 semantic tests.
            request['vectors'][0]['family'] = 'e07-g3-mixed-v3'
            records = []; genesis = request['genesis']['objects']
            bodies = [bytearray.fromhex(o['data_hex']) for o in genesis]
            def objects(version):
                return [dict(id=101+i, value=digest_value(b, version if i==4 else 1, genesis[i]['type_id']))
                        for i,b in enumerate(bodies)]
            for i, step in enumerate(request['vectors'][0]['recipe']['steps']):
                before = objects(i+1)
                bodies[4][:] = struct.pack('<I', 12+2*i)
                after = objects(i+2)
                amount = request['genesis']['gas']['balance']
                execution = dict(before=dict(objects=before, bindings=[], gas=dict(balance=amount-i, version=1+i)),
                    after=dict(objects=after, bindings=[], gas=dict(balance=amount-i-1, version=2+i)), observations={},
                    receipt=dict(transaction=step['transaction_id'],status='Committed',failure=None,changed=[105],
                        created=[],deleted=[],events=[],gas=1,fee=dict(amount=1),
                        trace=['txplane-suite4-result-v1;returned='+bytes(bodies[4]).hex()]))
                records.append(dict(role=step['role'],execution=execution,e07_service_ns=1000000,g3_thread_cpu_ns=900000))
            rows = [dict(capabilities=dict(compiled_g3_probe='off'),memory_backend='software-mmu',
                         interpreter_loop='reference-with-step-quiet',clock_calibration_ns=[1]*128,
                         cpu_calibration_ns=[1]*128,preparation_ns=1),
                    dict(completed=True,executions=records,preparation_ns=1),{}]
            def check(data, req=request):
                with patch.object(sampling,'transcript',return_value=(data,req)), \
                     patch('e07_g3_mixed.transcript',return_value=(data,req)), \
                     patch.object(sampling,'sha',return_value='TOOL TEST'), \
                     patch('e07_g3_mixed.sha',return_value='TOOL TEST'):
                    return sampling.verify_cell(root,scenario,PLACEMENTS[0])
            result = check(rows)
            self.assertEqual(result['steady_ms'],1)
            self.assertEqual(result['workload']['semantic_scan_bytes'],64)
            mutants = []
            bad = copy.deepcopy(rows); bad[1]['executions'][5]['execution']['after']['objects'][4]['value']['bytes_sha256']='forged'; mutants.append(bad)
            bad = copy.deepcopy(rows); bad[1]['executions'][5]['execution']['receipt']['status']='Rejected(ResourceLimit)'; mutants.append(bad)
            bad = copy.deepcopy(rows); bad[1]['executions'][5]['execution']['before']['gas']['version']=1; mutants.append(bad)
            bad = copy.deepcopy(rows); bad[1]['executions'][5]['e07_service_ns']=0; mutants.append(bad)
            bad = copy.deepcopy(rows); bad[0]['clock_calibration_ns']=[100001]*128; mutants.append(bad)
            bad = copy.deepcopy(rows); bad[1]['executions'].pop(); mutants.append(bad)
            for bad in mutants:
                with self.assertRaises(ValueError): check(bad)
            bad_request=copy.deepcopy(request); bad_request['vectors'][0]['recipe']['parameters']['N']=2
            with self.assertRaises(ValueError): check(rows,bad_request)

    def test_r04_summary_preserves_cold_and_slower_results_and_rejects_extra_cells(self):
        config=dict(protocol_version=3)
        cells=[dict(status='PASS',scenario=s.id,placement=p,block=b,steady_ms=1+i,cold_ms=10+i,
                    records=[dict(role=r) for r in sampling.roles()])
               for s in r04_matrix(3) for b in range(12) for i,p in enumerate(PLACEMENTS)]
        with patch.object(sampling,'paired_ci',side_effect=lambda a,b:dict(estimate=a[0]-b[0])):
            report=sampling.summarize(cells,config)
            self.assertEqual(report['cell_count'],2160)
            self.assertEqual(report['steady_sample_count'],216000)
            self.assertEqual(report['results'][0]['median_cold_ms']['kernel-module'],11)
            self.assertIn('kernel-module minus kernel-builtin',report['results'][0]['non_improvements'])
            self.assertFalse(report['formal_timing_eligible'])
            for bad in (cells[:-1],cells+[cells[0]],cells[:-1]+[cells[0]]):
                with self.assertRaises(ValueError): sampling.summarize(bad,config)
            invalid=copy.deepcopy(cells); invalid[0]['records'].pop()
            with self.assertRaises(ValueError): sampling.summarize(invalid,config)

    def test_r04_statistics_keep_freeze_identity_through_json_roundtrip(self):
        from e07_g3_r04 import current_config
        for mode in ('unbound-calibration', 'four-positions'):
            with self.subTest(mode=mode):
                config = dict(current_config(), mode=mode)
                cells = [dict(status='PASS', scenario=s.id, placement=p, block=b,
                              steady_ms=1.0+i, cold_ms=10.0+i,
                              records=[dict(role=r) for r in sampling.roles(config)])
                         for s in sampling.timing_scenarios(config) for b in range(12)
                         for i, p in enumerate(sampling.positions(config, b))]
                with patch.object(sampling, 'paired_ci',
                                  side_effect=lambda a, b: dict(estimate=a[0]-b[0])):
                    report = sampling.summarize(cells, config)
                frozen = dict(r04_admission=dict(results={
                    'same-mechanism-calibration': dict(status='PASS', statistics=report)}))
                saved = json.loads(json.dumps(frozen))
                # Sampling replay compares this fresh result with the JSON plan.
                self.assertEqual(frozen, saved)
                # A real change must still differ from the frozen plan.
                changed = copy.deepcopy(saved)
                statistics = changed['r04_admission']['results']['same-mechanism-calibration']['statistics']
                placement = next(iter(statistics['results'][0]['median_steady_ms']))
                statistics['results'][0]['median_steady_ms'][placement] += 1
                self.assertNotEqual(frozen, changed)

    def test_r04_plan_rejects_relabelled_or_reduced_matrix_and_host_drift(self):
        from dataclasses import asdict
        config = dict(protocol_version=3)
        plan = dict(schema='txplane.e07.g3-x5-plan.v3', config=config,
                    comparisons=sampling.comparisons(config), roles=sampling.roles(),
                    order=[list(sampling.positions(config,b)) for b in range(12)],
                    matrix=[asdict(s) | {'axes': list(s.axes)} for s in sampling.selected_scenarios(config)],
                    cpu=0, sampling_directory='/TOOL-TEST/samples', host_environment=dict(cpu=0,topology=dict(frequency_policy=dict(governor='performance'))))
        sampling.validate_plan_protocol(plan)
        for bad in (dict(plan,matrix=plan['matrix'][:-1]), dict(plan,schema='txplane.e07.g3-x5-plan.v2'),
                    dict(plan,roles=['steady']*103),dict(plan,host_environment={})):
            with self.assertRaises(ValueError): sampling.validate_plan_protocol(bad)
        with tempfile.TemporaryDirectory() as temp:
            directory=Path(temp)
            record=dict(cpu=0,host_before=dict(unix_ns=1,frequency_policy=dict(governor='performance')),
                        host_after=dict(unix_ns=2,frequency_policy=dict(governor='performance')))
            (directory/'host.json').write_text(json.dumps(record))
            sampling.verify_host_cell(directory,plan)
            record['host_after']['frequency_policy']['governor']='powersave'
            (directory/'host.json').write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError,'frequency policy'):
                sampling.verify_host_cell(directory,plan)

    def test_r04_prepared_registration_can_start_once_without_overwriting_evidence(self):
        from e07_g3_r04 import initialize
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            fresh = sampling.prepare_run_directory(dict(protocol_version=3), parent/'fresh')
            self.assertTrue(fresh.is_dir())
            with self.assertRaisesRegex(ValueError, 'prior execution evidence'):
                sampling.prepare_run_directory(dict(protocol_version=3), fresh)
            prepared = initialize(parent/'prepared', dict(protocol_version=3))
            original = (prepared/'registration.json').read_bytes()
            self.assertEqual(sampling.prepare_run_directory(dict(protocol_version=3), prepared), prepared)
            self.assertEqual((prepared/'registration.json').read_bytes(), original)
            for version in (1, 2):
                with self.assertRaisesRegex(ValueError, 'already exists'):
                    sampling.prepare_run_directory(dict(protocol_version=version), prepared)
            (prepared/'raw.jsonl').write_bytes(b'preserve failed raw\n')
            with self.assertRaisesRegex(ValueError, 'prior execution evidence'):
                sampling.prepare_run_directory(dict(protocol_version=3), prepared)
            self.assertEqual((prepared/'raw.jsonl').read_bytes(), b'preserve failed raw\n')
            changed = initialize(parent/'changed', dict(protocol_version=3))
            value = json.loads((changed/'registration.json').read_text()); value['scenario_count'] = 44
            (changed/'registration.json').write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, 'registration changed'):
                sampling.prepare_run_directory(dict(protocol_version=3), changed)
            linked = parent/'linked'; linked.mkdir()
            (linked/'registration.json').symlink_to(prepared/'registration.json')
            with self.assertRaisesRegex(ValueError, 'prior execution evidence'):
                sampling.prepare_run_directory(dict(protocol_version=3), linked)

    def test_closeout_binding_tracks_raw_plan_and_numbers_but_not_later_qualification(self):
        """TOOL TEST files exercise identity; they are not VM or formal evidence."""
        with tempfile.TemporaryDirectory() as temp:
            out=Path(temp)
            plan=dict(config=dict(protocol_version=3), marker='TOOL TEST')
            (out/'plan.json').write_text(json.dumps(plan))
            cell=out/'MIX-1024-1-1/00/kernel-module'; cell.mkdir(parents=True)
            for name in ('request.json','raw.jsonl','host.json'):
                (cell/name).write_text('TOOL TEST '+name)
            (cell/'commands.json').write_text('TOOL TEST commands')
            (cell/'command-000.log').write_text('TOOL TEST command log')
            cells=[dict(scenario='MIX-1024-1-1',block=0,placement='kernel-module',
                        process=dict(files={name:sampling.sha(cell/name) for name in ('commands.json','command-000.log')}))]
            statistics=dict(marker='TOOL TEST',number=1,acceptance=dict(status='INCOMPLETE'),formal_timing_eligible=False)
            baseline=sampling.batch_binding(out,plan,statistics,cells)
            self.assertEqual(len(baseline['raw_inventory']),5)
            self.assertEqual(baseline['raw_inventory_sha256'],sampling.canonical_digest(baseline['raw_inventory']))
            changed_qualification=dict(statistics,acceptance=dict(status='MISSING'))
            self.assertEqual(sampling.batch_binding(out,plan,changed_qualification,cells),baseline)
            self.assertNotEqual(sampling.batch_binding(out,plan,dict(statistics,number=2),cells),baseline)
            (cell/'raw.jsonl').write_text('CHANGED TOOL TEST raw')
            self.assertNotEqual(sampling.batch_binding(out,plan,statistics,cells)['raw_inventory_sha256'],baseline['raw_inventory_sha256'])
            changed_plan=dict(plan,marker='other TOOL TEST')
            (out/'plan.json').write_text(json.dumps(changed_plan))
            with self.assertRaisesRegex(ValueError,'plan identity'):
                sampling.batch_binding(out,plan,statistics,cells)
            self.assertNotEqual(sampling.batch_binding(out,changed_plan,statistics,cells)['plan_sha256'],baseline['plan_sha256'])

    def test_incomplete_closeout_is_read_only_and_does_not_block_later_delivery(self):
        """The fake replay is deliberately INCOMPLETE and cannot confer PASS."""
        with tempfile.TemporaryDirectory() as temp:
            out=Path(temp)
            plan=dict(config=dict(protocol_version=3),marker='TOOL TEST')
            statistics=dict(marker='TOOL TEST',acceptance=dict(status='INCOMPLETE'),formal_timing_eligible=False)
            (out/'plan.json').write_text(json.dumps(plan))
            (out/'statistics.json').write_text(json.dumps(statistics))
            (out/'cells.json').write_text('TOOL TEST cells\n')
            (out/'delivery.json').write_text('TOOL TEST incomplete delivery\n')
            cell=out/'MIX-1024-1-1/00/kernel-module'; cell.mkdir(parents=True)
            for name in ('request.json','raw.jsonl','host.json'):
                (cell/name).write_text('TOOL TEST '+name)
            (cell/'commands.json').write_text('TOOL TEST commands')
            (cell/'command-000.log').write_text('TOOL TEST command log')
            cells=[dict(scenario='MIX-1024-1-1',block=0,placement='kernel-module',
                        process=dict(files={name:sampling.sha(cell/name) for name in ('commands.json','command-000.log')}))]
            files={str(p.relative_to(out)):p.read_bytes() for p in out.rglob('*') if p.is_file()}
            frozen=dict(r04_admission={})
            incomplete=dict(status='INCOMPLETE',formal_timing_eligible=False,gaps=['TOOL TEST no actual evidence'])
            with patch.object(sampling,'replay',return_value=(statistics,cells,plan,frozen)), \
                 patch('e07_g3_r04_admission.verify_delivery',return_value={}), \
                 patch('e07_g3_r04_admission.finalize',return_value=incomplete):
                for _ in range(2):
                    result=sampling.closeout(out,out/'delivery.json')
                    self.assertFalse(result['acceptance']['formal_timing_eligible'])
                    self.assertFalse((out/'acceptance.json').exists())
            self.assertEqual(files,{str(p.relative_to(out)):p.read_bytes() for p in out.rglob('*') if p.is_file()})

    def test_closeout_loader_rechecks_binding_and_refuses_forged_status(self):
        with tempfile.TemporaryDirectory() as temp:
            out=Path(temp)
            plan=dict(config=dict(protocol_version=3),marker='TOOL TEST')
            statistics=dict(marker='TOOL TEST',formal_timing_eligible=False)
            (out/'plan.json').write_text(json.dumps(plan)); (out/'statistics.json').write_text(json.dumps(statistics))
            cell=out/'MIX-1024-1-1/00/kernel-module'; cell.mkdir(parents=True)
            for name in ('request.json','raw.jsonl','host.json'):
                (cell/name).write_text('TOOL TEST '+name)
            (cell/'commands.json').write_text('TOOL TEST commands')
            (cell/'command-000.log').write_text('TOOL TEST command log')
            cells=[dict(scenario='MIX-1024-1-1',block=0,placement='kernel-module',
                        process=dict(files={name:sampling.sha(cell/name) for name in ('commands.json','command-000.log')}))]
            frozen=dict(r04_admission={})
            self.assertEqual(sampling.load_closeout(out,plan,frozen,statistics,cells),(None,None))
            incomplete=dict(status='INCOMPLETE',formal_timing_eligible=False,gaps=['TOOL TEST'])
            with patch('e07_g3_r04_admission.verify_delivery',return_value={}), \
                 patch('e07_g3_r04_admission.finalize',return_value=incomplete):
                stored=sampling.derived_closeout(out,dict(path='TOOL TEST',sha256='TOOL TEST'),plan,frozen,statistics,cells)
                (out/'acceptance.json').write_text(json.dumps(stored))
                acceptance,identity=sampling.load_closeout(out,plan,frozen,statistics,cells)
                self.assertFalse(acceptance['formal_timing_eligible'])
                self.assertEqual(identity['sha256'],sampling.sha(out/'acceptance.json'))
                bad=copy.deepcopy(stored); bad['acceptance']['formal_timing_eligible']=True
                (out/'acceptance.json').write_text(json.dumps(bad))
                with self.assertRaisesRegex(ValueError,'does not reproduce'):
                    sampling.load_closeout(out,plan,frozen,statistics,cells)
                (out/'acceptance.json').write_text(json.dumps(stored)); (cell/'raw.jsonl').write_text('other TOOL TEST batch')
                with self.assertRaisesRegex(ValueError,'does not reproduce'):
                    sampling.load_closeout(out,plan,frozen,statistics,cells)

    def test_x5_exact_matrix_and_balanced_order(self):
        self.assertEqual(len(paper_matrix()), 27)
        self.assertEqual(sampling.roles(), ['cold'] + ['warmup'] * 2 + ['steady'] * 100)
        for p in PLACEMENTS:
            self.assertEqual([sum(placement_order(b)[i] == p for b in range(12)) for i in range(4)], [3] * 4)
        self.assertEqual(tuple('ABCD'[PLACEMENTS.index(p)] for p in placement_order(0)), tuple('ABDC'))

    def test_unbound_calibration_is_separate_and_balanced(self):
        config = dict(mode='unbound-calibration')
        self.assertEqual([s.id for s in sampling.selected_scenarios(config)], ['NR-2-1', 'NR-2-8', 'NR-5-8', 'GS-16x8'])
        self.assertEqual(sampling.positions(config, 0), ('kernel-module', 'kernel-unbound'))
        self.assertEqual(sampling.positions(config, 1), ('kernel-unbound', 'kernel-module'))
        self.assertEqual(sum(sampling.positions(config, b)[0] == 'kernel-module' for b in range(12)), 6)
        with self.assertRaises(ValueError):
            sampling.selected_scenarios(dict(mode='invented'))

    def test_paired_block_bootstrap_and_direction(self):
        result = sampling.paired_ci(list(range(12)), [x + 3 for x in range(12)])
        self.assertEqual(result['estimate'], -3)
        self.assertEqual(result['ci95'], [-3, -3])
        self.assertEqual(result['bootstrap_samples'], 10000)
        with self.assertRaises(ValueError):
            sampling.paired_ci([1] * 1200, [2] * 1200)
        self.assertEqual(sampling.paired_ci(list(range(12)), [0] * 12), sampling.paired_ci(list(range(12)), [0] * 12))

    def test_synthetic_transaction_inputs_vary_but_placements_pair(self):
        s = next(s for s in paper_matrix() if s.id == 'SYN-1024-64-1')
        prototype = dict(vectors=[dict(recipe=dict(steps=[dict(module='e07_a', function='run', objects=[dict(id=101, access='write')], limit=100000000)]))])
        with patch('e07_g3_synthetic.make_request', side_effect=lambda *args: (copy.deepcopy(prototype), {})):
            a = sampling.request_for(Path('/unused'), s, PLACEMENTS[0], 2)
            b = sampling.request_for(Path('/unused'), s, PLACEMENTS[1], 2)
        self.assertEqual(a['vectors'], b['vectors'])
        steps = a['vectors'][0]['recipe']['steps']
        self.assertEqual(len({x['payload_hex'] for x in steps}), 103)
        self.assertEqual([x['transaction_id'] for x in steps], list(range(1000, 1103)))
        self.assertTrue(all(all(c['allow'] for c in decode_root(x['payload_hex'])['calls']) for x in steps))

    def test_success_oracle_rejects_fake_success_and_discontinuity(self):
        scenario = paper_matrix()[0]
        obj = dict(id=101, value=dict(type=61447, version=1, owner='account:42', bytes=[0]))
        request = dict(genesis=dict(objects=[dict(id=101, type_id=61447, version=1, owner=42, data_hex='00')]), vectors=[dict(recipe=dict(steps=[dict(role=role, transaction_id=1000+i) for i, role in enumerate(sampling.roles())]))])
        records = []
        for i, role in enumerate(sampling.roles()):
            execution = dict(before=dict(objects=[obj], bindings=[], gas=dict(balance=1000-i, version=1+i)), after=dict(objects=[obj], bindings=[], gas=dict(balance=999-i, version=2+i)), observations={}, receipt=dict(transaction=1000+i, status='Committed', failure=None, changed=[], created=[], deleted=[], events=[], gas=1, fee=dict(amount=1), trace=['txplane-suite4-result-v1;returned=07000000']))
            records.append(dict(role=role, execution=execution, e07_service_ns=1000000, g3_thread_cpu_ns=900000))
        rows = [dict(capabilities=dict(compiled_g3_probe='off'), clock_calibration_ns=[1]*128, cpu_calibration_ns=[1]*128, preparation_ns=20), dict(completed=True, executions=records, preparation_ns=10), {}]
        with patch.object(sampling, 'transcript', return_value=(rows, request)), patch.object(sampling, 'sha', return_value='digest'):
            self.assertEqual(sampling.verify_cell('/unused', scenario, PLACEMENTS[0])['steady_ms'], 1)
            records[5]['execution']['receipt']['trace'] = ['txplane-suite4-result-v1;returned=00000000']
            with self.assertRaises(ValueError):
                sampling.verify_cell('/unused', scenario, PLACEMENTS[0])
            records[5]['execution']['receipt']['trace'] = ['txplane-suite4-result-v1;returned=07000000']
            records[5]['execution']['before']['gas']['version'] = 1
            with self.assertRaises(ValueError):
                sampling.verify_cell('/unused', scenario, PLACEMENTS[0])

    def test_summary_does_not_pool_transactions_or_drop_cells(self):
        cells = [dict(scenario=s.id, placement=p, block=b, steady_ms=1 + i)
                 for s in paper_matrix() for b in range(12) for i, p in enumerate(PLACEMENTS)]
        with patch.object(sampling, 'paired_ci', side_effect=lambda a,b: dict(estimate=a[0]-b[0])):
            report = sampling.summarize(cells)
            self.assertEqual(report['cell_count'], 1296)
            contrasts = report['results'][0]['paired_differences_ms']
            self.assertEqual(contrasts['kernel-module minus kernel-builtin']['estimate'], 1)
            self.assertEqual(contrasts['kernel-module minus host-reference']['estimate'], -1)
            self.assertEqual(len(contrasts), 3)
            self.assertEqual(report['results'][0]['median_successful_tps']['kernel-module'], 500)
            with self.assertRaises(ValueError):
                sampling.summarize(cells[:-1])

    def test_v2_explicit_primary_secondary_and_version_rejection(self):
        config = dict(protocol_version=2)
        expected = [('kernel-builtin', 'host-reference', 'primary'),
                    ('kernel-module', 'kernel-builtin', 'primary'),
                    ('kernel-module', 'host-reference', 'primary'),
                    ('kernel-module', 'contract-static', 'secondary')]
        self.assertEqual(sampling.comparisons(config),
                         [dict(left=a,right=b,role=r) for a,b,r in expected])
        plan = dict(schema='txplane.e07.g3-x5-plan.v2', config=config,
                    comparisons=sampling.comparisons(config))
        from dataclasses import asdict
        plan.update(roles=sampling.roles(), order=[list(sampling.positions(config,b)) for b in range(12)],
                    matrix=[asdict(s) | {'axes': list(s.axes)} for s in sampling.selected_scenarios(config)])
        sampling.validate_plan_protocol(plan)
        for bad in [dict(plan, schema='txplane.e07.g3-x5-plan.v1'),
                    dict(plan, comparisons=plan['comparisons'][1:]),
                    dict(plan, config=dict(protocol_version=True)),
                    dict(plan, roles=['steady']*103), dict(plan, order=plan['order'][::-1]),
                    dict(plan, matrix=plan['matrix'][:-1])]:
            with self.assertRaises(ValueError): sampling.validate_plan_protocol(bad)
        cells = [dict(scenario=s.id, placement=p, block=b, steady_ms=1+i)
                 for s in paper_matrix() for b in range(12) for i,p in enumerate(PLACEMENTS)]
        with patch.object(sampling, 'paired_ci', side_effect=lambda a,b: dict(estimate=a[0]-b[0])):
            result = sampling.summarize(cells, config)
        self.assertEqual(result['schema'], 'txplane.e07.g3-x5-statistics.v2')
        self.assertEqual(len(result['results'][0]['paired_differences_ms']), 4)
        self.assertEqual(result['results'][0]['paired_differences_ms']['kernel-builtin minus host-reference']['estimate'], -2)

    def test_admission_requires_all_gates_and_artifact_binding(self):
        self.assertIn('context-fail-closed', sampling.GATES)
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            (p/'resolved.json').write_text('{"files":{},"source":{"a":"b"}}')
            admission = dict(schema='txplane.e07.g3-semantic-admission.v1', builds={str(p): sampling.sha(p/'resolved.json')}, status='PASS', gates={g:'PASS' for g in sampling.GATES}, evidence=[])
            (p/'admission.json').write_text(__import__('json').dumps(admission))
            config = dict(admission=dict(path=str(p/'admission.json'), sha256=sampling.sha(p/'admission.json')))
            with patch.object(sampling, 'build_for', return_value=p):
                with self.assertRaisesRegex(ValueError, 'no semantic evidence'):
                    sampling.freeze(config)


if __name__ == '__main__':
    unittest.main()
