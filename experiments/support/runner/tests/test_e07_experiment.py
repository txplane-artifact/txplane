"""Fail-closed G1 admission checks; synthetic counters are never science evidence."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_experiment import plan, prepared, replay_inputs, schedule_observation, verify, write, sha
from e07_build import VARIANTS, features, _check_features, _check_compiled
from e07_oracle import compiled, expected_result, measurement, probe_counts, verify_pairs
from e07_stats import analyze, paired


class G1WindowObservationTests(unittest.TestCase):
    def observe(self, job, transactions):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            write(output / 'result.json', dict(transactions=transactions))
            write(output / 'attempt.json', dict(host_before={'when': 1}, host_after={'when': 2}))
            return schedule_observation(output, job)

    def test_reset_negatives_use_recovery_without_a_steady_measurement(self):
        rows = [dict(role=role, service_ns=value) for role, value in
                [('deploy', 900), ('cold', 800), ('failure', 700), ('recovery', 30)]]
        for scenario in ('user-fail', 'oog', 'fault'):
            result = self.observe(dict(group='reset-negative', scenario=scenario,
                                       variant='full-off', measured_transactions=1), rows)
            self.assertEqual((result['metric'], result['metric_role']), (30, 'recovery'))
            self.assertEqual(result['host_before'], {'when': 1})

    def test_normal_window_keeps_only_the_registered_steady_population(self):
        result = self.observe(dict(group='ablation', scenario='normal', variant='dirty-off',
                                   measured_transactions=2),
            [dict(role=role, service_ns=value) for role, value in
             [('cold', 900), ('warmup', 800), ('measure', 10), ('measure', 30)]])
        self.assertEqual((result['metric'], result['metric_role']), (20, 'measure'))

    def test_missing_or_duplicate_roles_cannot_fall_back_to_other_timers(self):
        normal = dict(group='ablation', scenario='normal', variant='dirty-off', measured_transactions=1)
        negative = dict(normal, group='reset-negative', scenario='user-fail')
        for job, rows in ((normal, [dict(role='recovery', service_ns=10)]),
                          (negative, [dict(role='measure', service_ns=10)]),
                          (negative, [dict(role='recovery', service_ns=10)] * 2)):
            with self.assertRaisesRegex(ValueError, 'native window population differs'):
                self.observe(job, rows)


class G1AdmissionTests(unittest.TestCase):
    def test_control_preflight_and_final_oracle_use_each_units_frozen_cpu(self):
        from e07_experiment import assigned_metadata
        jobs = [dict(id='first'),dict(id='second')]
        meta = dict(jobs=jobs,cpu=0,host={'machine_id':'machine','topology':'anchor'})
        schedule = dict(units=[[jobs[0]],[jobs[1]]],cpus=[2,4],host={'2':'core2','4':'core4'})
        own = assigned_metadata(meta,[schedule])
        self.assertEqual((own['first']['cpu'],own['second']['host']['topology']), (2,'core4'))
        self.assertEqual(meta['host']['topology'],'anchor')
        with self.assertRaisesRegex(ValueError,'CPU assignment'):
            assigned_metadata(meta,[schedule,schedule])

    def test_complete_controls_are_reported_at_any_effect_size(self):
        from e07_experiment import CONTROL_SCENES, assess_controls
        from e07_r06 import require_formal
        p = plan('paper')
        old = plan('paper', report_controls=False)
        self.assertEqual(p['jobs'], old['jobs'])
        self.assertEqual(sum(j['group'] == 'ablation' for j in p['jobs']), 160)
        self.assertEqual(sum(j['group'] == 'gate-calibration' for j in p['jobs']), 80)
        rows = [dict(group='gate-calibration', workload=w, path=path, business_pages=pages,
                     pairs=[dict(block=i) for i in range(10)],
                     change_percent=dict(independent_pairs=10, estimate=a, ci95=[a-.5,a+.5]))
                for (w,path,pages),a in zip(CONTROL_SCENES, (1.1, 11, -15, .1))]
        result = assess_controls(p, rows, True)
        self.assertEqual(result['status'], 'PASS')
        self.assertFalse(result['same_source_equivalent'])
        self.assertEqual([r['status'] for r in result['comparisons']],
                         ['INSUFFICIENT_PRECISION', 'MATERIAL_DIFFERENCE', 'MATERIAL_DIFFERENCE', 'PASS'])
        self.assertFalse(any(r['blocks_admission'] for r in result['comparisons']))
        from calibration_policy import policy
        legacy = dict(old, calibration_policy=policy())
        self.assertEqual(assess_controls(legacy, rows, True)['status'], 'FAIL')
        self.assertEqual(assess_controls(p, rows, False)['status'], 'FAIL')
        with self.assertRaisesRegex(ValueError, 'incomplete control evidence'):
            assess_controls(p, rows[1:], True)
        # The scoped matrix can complete even when the numerical equivalence claim is unsupported.
        meta = dict(p, jobs=[], run_id='report-only', source_commit='source', source_dirty=False, source_patch_sha256='patch')
        build = dict(variants={n:dict(conformance={}) for n in ('clean','full-count','dirty-count')})
        chart = dict(timer_qualified=True, comparisons=[dict(r, difference_detected=True) for r in rows])
        with tempfile.TemporaryDirectory() as tmp, patch('e07_experiment.prepared',return_value=meta), \
                patch('e07_build.check_build',return_value=build), patch('e07_stats.analyze',return_value=chart):
            summary, _ = verify(tmp)
        self.assertTrue(summary['science_pass'])
        self.assertFalse(summary['clean_regression_qualified'])
        self.assertTrue(summary['science_acceptance']['checks']['control_measurements_complete'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'source.patch').touch()
            source = dict(dirty=False, files={}, layout={})
            with patch('e07_r06.verify_provenance', return_value=source), patch('e07_r06.source_identity',return_value={}), \
                    patch('e07_r06.source_layout',return_value={}), patch('control_strict.verify_build'), \
                    patch('e07_experiment.verify_preflight',return_value=result):
                self.assertEqual(require_formal(root, {'strict':tmp}, 'G1'), result)
                from e05_experiment import read
                self.assertEqual(read(root/'control-admission.json'), result)

    def test_current_runtime_is_portable_hash_bound_and_independent_of_shell(self):
        from e07_experiment import frozen_runtime
        from runtime_manifest import bind_manifest
        from execution_protocol import execution_environment
        import shutil
        root = Path(__file__).resolve().parents[4]
        sys.path.insert(0, str(root / 'scripts'))
        from txplane_config.integration import project
        with tempfile.TemporaryDirectory() as temporary:
            original = Path(temporary) / 'original'; original.mkdir()
            relocated = Path(temporary) / 'relocated'; relocated.mkdir()
            write(original / 'runtime.json', project(root))
            binding = bind_manifest(original / 'runtime.json')
            metadata = {'runtime_configuration': binding['runtime_configuration']}
            shutil.copy2(original / 'runtime.json', relocated / 'runtime.json')
            shutil.rmtree(original)
            copied = frozen_runtime(relocated, metadata)
            self.assertEqual(copied['manifest_sha256'], binding['manifest_sha256'])
            env = execution_environment(runtime_manifest=copied['manifest_path'],
                runtime_manifest_sha256=copied['manifest_sha256'],
                environment={'TXPLANE_CONFIG': '/unrelated.toml', 'PATH': '/bin'})
            self.assertNotIn('TXPLANE_CONFIG', env)
            self.assertEqual(env['TXPLANE_RUNTIME_MANIFEST'], str(relocated / 'runtime.json'))
            (relocated / 'runtime.json').write_text((relocated / 'runtime.json').read_text() + ' ')
            with self.assertRaisesRegex(ValueError, 'frozen runtime configuration changed'):
                frozen_runtime(relocated, metadata)

    def test_file_hashes_match_with_python310_compatible_streaming(self):
        import hashlib
        from real_evidence import file_digest
        folder = Path(tempfile.mkdtemp(prefix="e07-hash-test-"))
        for number, data in enumerate((b"", b"abc", b"\x00\xff" * (1024 * 1024 + 1))):
            path = folder / str(number)
            path.write_bytes(data)
            expected = hashlib.sha256(data).hexdigest()
            self.assertEqual(file_digest(path), expected)
            self.assertEqual(sha(path), expected)

    def test_compile_identity_rejects_hidden_observer_and_wrong_policy(self):
        for variant,options in VARIANTS.items():
            expected=set(features(options))|{'software-mmu'}
            actual=dict(txplane_chain=sorted(expected|{'riscv32-vm'}),riscv32_vm=sorted(expected),
                        txplane_abi=['stable-v1','domain-load-key'])
            _check_features(actual,options)
            _check_compiled(compiled(variant),options)
            forged=deepcopy(actual)
            forged['riscv32_vm'].append('workload-measurement')
            with self.assertRaisesRegex(ValueError,'feature graph'):
                _check_features(forged,options)
        forged=compiled('full-count');forged['cleanup_policy']='dirty-pages'
        with self.assertRaisesRegex(ValueError,'compiled mode'):
            _check_compiled(forged,VARIANTS['full-count'])

    def test_resigned_replay_oracle_must_still_match_source_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            name='experiments/support/runner/e07_oracle.py'
            original='a'*64
            source=dict(files={name:original},base_commit='source',patch_sha256='patch')
            metadata=plan('quick')|dict(source_commit='source',source_patch_sha256='patch',
                                       replay_inputs={name:'b'*64})
            write(root/'run.json',metadata)
            write(root/'prepare.json',dict(schema='txplane.e07.prepare.v1',files={'run.json':sha(root/'run.json')}))
            with patch('e07_experiment.verify_provenance',return_value=source), patch('e07_build.check_build'):
                with self.assertRaisesRegex(ValueError,'replay verifier inputs'):
                    prepared(root)
            self.assertEqual(replay_inputs(source['files']),{name:original})

    def test_paper_keeps_each_point_and_independent_paired_block(self):
        p=plan('paper')
        jobs=[j for j in p['jobs'] if j['group']=='ablation']
        self.assertEqual(Counter(j['group'] for j in p['jobs']),
            {'ablation': 160, 'gate-calibration': 80, 'diagnostic': 32, 'reset-negative': 36})
        self.assertEqual({j['variant'] for j in p['jobs'] if j['group']=='gate-calibration'},
                         {'clean','dirty-off'})
        for block in range(10):
            rows=[j for j in jobs if j['block']==block]
            self.assertEqual({(j['path'],j['business_pages']) for j in rows},
                             {(path,pages) for path in ('resident','store') for pages in (0,1,16,128)})
            self.assertEqual([j['variant'] for j in rows[:2]],['full-off','dirty-off'] if block%2==0 else ['dirty-off','full-off'])
            self.assertTrue(all(j['warmup_transactions']==2 and j['measured_transactions']==100 for j in rows))
        self.assertEqual(len({j['id'] for j in p['jobs']}),len(p['jobs']))
        self.assertNotIn('paper_ready', p)
        self.assertFalse(p['science_pass'])

    def test_probe_off_cannot_be_relabelled_counts(self):
        job=dict(variant='dirty-off')
        probe_counts(None,job,'measure')
        with self.assertRaisesRegex(ValueError,'off/clean'):
            probe_counts({'paths':{}},job,'measure')
        self.assertNotIn('cleanup_policy',compiled('clean'))

    @staticmethod
    def counters():
        counts={k:0 for k in ('calls','failed_calls','dirty_pages','reset_eligible_pages','reset_pages','reset_bytes',
            'template_read_pages','template_read_bytes','zero_pages','zero_bytes','copy_pages','copy_bytes',
            'clean_adopted_pages','restore_staging_ns')}
        value=dict(schema='e07-cleanup-probe/v1',cleanup_policy='dirty-pages',probe_mode='count',
                   paths={p:dict(counts) for p in ('cold','resident','store')})
        value['paths']['store'].update(calls=1,dirty_pages=20,reset_eligible_pages=292,reset_pages=20,reset_bytes=81920,
            template_read_pages=16,template_read_bytes=65536,zero_pages=20,zero_bytes=81920,
            copy_pages=16,copy_bytes=65536,clean_adopted_pages=272,restore_staging_ns=1)
        return value

    def test_reconstructing_clean_pages_is_rejected_even_with_correct_output(self):
        job=dict(variant='dirty-count',path='store',workload='private-reset',business_pages=16)
        value=self.counters()
        probe_counts(value,job,'measure')
        forged=deepcopy(value)
        forged['paths']['store'].update(reset_pages=292,reset_bytes=292*4096,zero_pages=292,zero_bytes=292*4096)
        with self.assertRaisesRegex(ValueError,'rebuilt clean pages'):
            probe_counts(forged,job,'measure')
        forged=deepcopy(value)
        forged['paths']['store']['dirty_pages']=15
        with self.assertRaises(ValueError):
            probe_counts(forged,job,'measure')

    def test_full_cannot_claim_partial_restoration(self):
        job=dict(variant='full-count',path='store',workload='private-reset',business_pages=16)
        value=self.counters();value['cleanup_policy']='full-private-pages'
        with self.assertRaisesRegex(ValueError,'every eligible page'):
            probe_counts(value,job,'measure')

    def test_trace_truncation_and_wrong_path_do_not_pass(self):
        value=self.counters();value.update(probe_mode='trace',events=[],dropped_events=1)
        with self.assertRaisesRegex(ValueError,'truncated'):
            probe_counts(value,dict(variant='dirty-trace',path='store',workload='private-reset',business_pages=16),'measure')
        with self.assertRaisesRegex(ValueError,'never executed'):
            probe_counts(self.counters(),dict(variant='dirty-count',path='resident',workload='private-reset',business_pages=16),'measure')

    def test_same_result_with_different_gas_is_not_equivalence(self):
        def sample(identity,gas):
            return dict(process_instance_id=identity,factory_instance_id=identity,ledger_instance_id=identity,
                job=dict(workload='private-reset',path='store',business_pages=16,scenario='normal'),
                transactions=[dict(role='measure',semantics=dict(result=7,gas=gas))])
        verify_pairs([sample('a',20),sample('b',20)])
        with self.assertRaisesRegex(ValueError,'canonical projection'):
            verify_pairs([sample('a',20),sample('b',21)])
        with self.assertRaisesRegex(ValueError,'reused'):
            verify_pairs([sample('a',20),sample('a',20)])

    def test_equal_dirty_counts_cannot_hide_a_different_frozen_page(self):
        def sample(identity, address):
            probe=self.counters()
            probe.update(probe_mode='trace',events=[dict(operation='frozen_dirty',path='store',
                restore_id=1,owner_slot=0,domain_load_handle=33554433,member_index=0,virtual_address=address)])
            return dict(process_instance_id=identity,factory_instance_id=identity,ledger_instance_id=identity,
                job=dict(workload='private-reset',path='store',business_pages=16,scenario='normal'),
                transactions=[dict(role='measure',semantics=dict(result=7,gas=20),diagnostics=probe)])
        verify_pairs([sample('full',0xb000),sample('dirty',0xb000)])
        with self.assertRaisesRegex(ValueError,'page identities differ'):
            verify_pairs([sample('full',0xa000),sample('dirty',0xb000)])

    def test_quick_has_no_tail_or_confidence_claim_and_negative_effect_survives(self):
        self.assertEqual(paired([1],False)['ci95'],None)
        estimate=paired([-8]*10,True)
        self.assertEqual(estimate['estimate'],-8)
        self.assertEqual(estimate['ci95'],[-8,-8])
        self.assertEqual(expected_result('private-reset',16),int.from_bytes(bytes.fromhex('78017870'),'little'))
        self.assertEqual(expected_result('private-reset',0),0)
        self.assertEqual(expected_result('fib10',0),55)

    @staticmethod
    def measured_sequence():
        return dict(preparation_ns=30,preparation_breakdown=dict(artifact_validation_ns=10,factory_genesis_ns=20),
            sequence_ns=100,full_sequence_ns=130,
            amortization=dict(numerator_ns=130,successful_transactions=2,logical_calls=4),
            timing_boundaries={k:'bounded' for k in ('calibration','preparation','artifact_validation',
                'factory_genesis','sequence','full_sequence','service','thread_cpu')},
            measurement=dict(schema='txplane.e07.measurement.v1',wall_clock='std::time::Instant',
                cpu_clock='CLOCK_THREAD_CPUTIME_ID',resolution=dict(wall_ns=1,thread_cpu_ns=1),
                counter_availability=dict(wall_clock='available',thread_cpu='available',vm_deterministic='available',
                    host_cycles='unavailable',pmu='unavailable'),
                calibration=dict(samples=128,empty_loop_iterations=32,elapsed_ns=100,
                    wall_bracket_ns=[1]*128,thread_cpu_bracket_ns=[2]*128,empty_loop_ns=[3]*128)))

    def test_measurement_contract_rejects_missing_calibration_and_partial_preparation(self):
        raw=self.measured_sequence()
        job=dict(scenario='normal',path='resident',warmup_transactions=0,measured_transactions=1)
        measurement(raw,job)
        for mutate in (
            lambda r:r['measurement']['calibration']['wall_bracket_ns'].pop(),
            lambda r:r['measurement']['counter_availability'].update(pmu=0),
            lambda r:r.update(preparation_ns=20),
            lambda r:r.update(full_sequence_ns=100),
            lambda r:r['amortization'].update(successful_transactions=1),
        ):
            with self.subTest(mutate=mutate):
                forged=deepcopy(raw);mutate(forged)
                with self.assertRaises(ValueError):
                    measurement(forged,job)
        with self.assertRaisesRegex(ValueError,'abnormal sequence'):
            measurement(raw,job|dict(scenario='oog'))

    def test_short_cpu_brackets_do_not_gain_timing_qualification(self):
        samples=[]
        for variant in ('full-off','dirty-off'):
            raw=self.measured_sequence()
            raw.update(job=dict(id=variant,group='ablation',workload='private-reset',path='resident',
                business_pages=0,variant=variant,block=0),peak_rss_kib=1,
                transactions=[dict(role='measure',service_ns=100,thread_cpu_ns=10)])
            samples.append(raw)
        metadata=plan('quick')|dict(run_id='clock-check')
        self.assertFalse(analyze(metadata,samples)['timer_qualified'])
        for sample in samples:
            sample['transactions'][0]['thread_cpu_ns']=100
        chart=analyze(metadata,samples)
        self.assertTrue(chart['timer_qualified'])
        self.assertEqual(chart['distributions'][0]['amortized_ns_per_successful_transaction'],[65])

    def test_invalid_clocks_cannot_grant_clean_regression_qualification(self):
        metadata=plan('paper')|dict(jobs=[],run_id='clock-gate',source_commit='source',
            source_dirty=True,source_patch_sha256='patch')
        build=dict(variants={name:dict(conformance={}) for name in ('clean','full-count','dirty-count')})
        with tempfile.TemporaryDirectory() as temporary, patch('e07_experiment.prepared',return_value=metadata), \
                patch('e07_build.check_build',return_value=build), \
                patch('e07_stats.analyze',return_value=dict(timer_qualified=False,comparisons=[])):
            result,_=verify(temporary)
        self.assertFalse(result['paper_sampling_qualified'])
        self.assertFalse(result['clean_regression_qualified'])
        self.assertIn('transaction clocks below ten calibrated bracket costs',result['pending'])


if __name__=='__main__':
    unittest.main()
