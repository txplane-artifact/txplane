"""Regression checks for bounded sampling and complete, evolving object data."""
from pathlib import Path
import struct
import sys
import unittest
import json
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g2_object_scale import cells, initial_bytes, reference_consume, verify_counts, fixture_workload, SCALE_FEATURE, SCALE_WORKLOAD
from e07_g2_statistics import ordering_summary, paired
from e07_g2_scale_plot import block_times, plot_paired
from e07_g2_native_control import BACKEND, crossing_costs, needs_recheck, summarize, verify_recorded
from e07_g2_scale_main import perform, prepare, preview, verify_layout_binding
from e07_g2_causal import sha


class ObjectScaleTests(unittest.TestCase):
    def test_experimental_profiles_select_registered_studies_only(self):
        import main as runner
        from e07_g2_scale_main import lifecycle
        with patch('e07_g2_scale_main.lifecycle', return_value='registered'):
            for profile in ('quick', 'paper'):
                self.assertEqual(runner.run_g2(SimpleNamespace(profile=profile)), 'registered')
            with self.assertRaisesRegex(ValueError, 'quick or full'):
                runner.run_g2(SimpleNamespace(profile='debug'))
        with tempfile.TemporaryDirectory() as tmp:
            saved = Path(tmp)
            (saved / 'run.json').write_text('{}')
            args = SimpleNamespace(profile='quick', action='all', run_id='old', e07_g2_study=None,
                                   dry_run=False, resume=True, skip_existing=False)
            with patch.object(runner, 'run_path', return_value=saved), patch('e07_g2_scale_main.perform') as run:
                with self.assertRaisesRegex(ValueError, 'different protocol'):
                    lifecycle(args, runner)
                run.assert_not_called()
                self.assertFalse((saved / 'g2-studies.json').exists())

    def test_batch_status_keeps_semantics_and_performance_distinct(self):
        pairs = []
        for cell in cells():
            contrasts = [('copy', 'share')] if cell['semantic'] == 'ro' else [
                ('copy', 'cow'), ('copy', 'handoff'), ('cow', 'handoff')]
            for baseline, target in contrasts:
                pairs.append(dict(cell, baseline=baseline, target=target, blocks=6, saving_pct=1.0))
        with patch('e07_g2_scale_main.run_batch'), patch('e07_g2_scale_main.scale_contrasts', return_value=pairs):
            def result():
                return perform(Path('.'), ['full-read'], 'quick', 0, 'verify')
            self.assertEqual(result()['status'], 'PASS')
            pairs[-1]['saving_pct'] = 0.0
            failed = result()
            self.assertEqual((failed['status'], failed['semantic_verification']), ('PASS', 'PASS'))
            self.assertFalse(failed['ordering_hypothesis_supported'])
            legacy = perform(Path('.'), ['full-read'], 'quick', 0, 'verify', acceptance_policy=None)
            self.assertEqual(legacy['status'], 'ORDERING_NOT_MET')
            self.assertEqual(len(failed['common_core_ordering']['nonpositive']), 1)
            pairs.pop(0)  # Remove a complete RO point, including its sole contrast.
            with self.assertRaisesRegex(ValueError, 'registered full-read points'):
                result()

    def test_crossing_attribution_checks_real_calls_and_deferred_writes(self):
        counts=dict(cow_ownership_checks=2,source_first_write_bytes=4096,ipc_copy_bytes=0,transport_operation_pages=16)
        phases=dict(crossing_entries=4,cow_deferred_writes=2,source_materialize_pages=1,
                    boundary_preparation_ns=50,crossing_entry_ns=80,root_user_ns=100,callee_user_ns=500,
                    source_materialize_ns=12,cow_deferred_write_ns=20)
        tx=dict(service_ns=1000,probe=dict(phases=phases))
        row=crossing_costs([tx],2,counts)
        self.assertEqual(row['crossing_ms'],.00008)
        self.assertEqual(row['deferred_cow_ms'],.00002)
        self.assertEqual(row['crossings'],4)
        with self.assertRaisesRegex(ValueError,'work counts|count build'):
            crossing_costs([tx],2,dict(counts,cow_ownership_checks=1))
        with self.assertRaisesRegex(ValueError,'overlapping'):
            crossing_costs([dict(tx,service_ns=650)],2,counts)

    def test_replaced_binary_cannot_inherit_a_static_layout_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit=Path(tmp)/'audit.json'
            audit.write_text(json.dumps(dict(status='PASS',variants={'copy':{'sha256':'frozen'}})))
            spec=dict(audits=[dict(path=str(audit),sha256=sha(audit))],binaries={'copy':{'sha256':'frozen'}})
            verify_layout_binding(spec)
            spec['binaries']['copy']['sha256']='replaced'
            with self.assertRaisesRegex(ValueError,'registered binary differs'):
                verify_layout_binding(spec)

    def test_paper_budget_for_both_studies(self):
        for name, config, count, off, timed in [('write-locality',30,51,381,3600),('full-read',43,62,535,5160)]:
            registration = preview(name,'paper')
            self.assertEqual([registration[k] for k in ('configurations','counted_sequences','timed_build_sequences','timed_warm_transactions')],
                             [config,count,off,timed])
        coords = [tuple(c[k] for k in ('semantic','size','calls','write_bytes')) for c in cells()]
        self.assertEqual(len(coords),len(set(coords)))

    def test_complete_light_plan_keeps_ro_negatives_within_request_contract(self):
        from e07_g2_causal import plan as causal_plan
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);guest=root/'guest';guest.mkdir()
            (guest/'manifest.json').write_text(json.dumps(dict(guest_features=[SCALE_FEATURE],workload=SCALE_WORKLOAD)))
            for name in ('guest.bpa','kernel.elf'):(guest/name).write_bytes(b'fixture')
            for semantic,backend,modes,normal,negative in (
                ('ro','plain',('copy','share'),30,{'unauthorized','ro-write'}),
                ('rw','cow',('copy','cow','handoff'),99,{'user-fail','oog','fault','unauthorized','router-write'})):
                core=root/(semantic+'-core');core.mkdir()
                (core/'plan.json').write_text(json.dumps(dict(fat_lto=True,backend=backend,phase_timing=False,features=['e07-object-source'],probe='off')))
                layout=root/semantic;layout.mkdir()
                (layout/'audit.json').write_text(json.dumps(dict(status='PASS')))
                (layout/'plan.json').write_text(json.dumps(dict(build=str(core))))
                for mode in modes:
                    (layout/mode).mkdir();(layout/mode/'driver').write_bytes(b'static')
                output=root/(semantic+'.json')
                with patch('e07_g2_causal.topology',return_value={}):
                    causal_plan(layout,guest,output,'quick','rw',0,True,semantic)
                spec=json.loads(output.read_text())
                self.assertEqual(spec['workload'],SCALE_WORKLOAD)
                self.assertEqual(sum(j['scenario']=='normal' for j in spec['jobs']),normal)
                self.assertEqual({j['scenario'] for j in spec['jobs'] if j['scenario']!='normal'},negative)
                self.assertEqual(len(spec['jobs']),normal+len(modes)*len(negative))

    def test_scale_light_oracle_matches_scalar_updates_and_post_return_consumption(self):
        for writes in (0,4,28,32,36,1024,4096):
            before=initial_bytes(4096,3)
            words=list(struct.unpack('<1024I',before));aggregate=0
            for step in range(1,9):
                delta=1+(((7*17+step*13)^3)&255)
                for i in range(writes//4):words[i]=(words[i]+delta)&0xffffffff
                aggregate=(((aggregate<<5)|(aggregate>>27))&0xffffffff)^words[-1]
                aggregate=(aggregate+words[0])&0xffffffff
                aggregate=(((aggregate<<1)|(aggregate>>31))&0xffffffff)^words[(writes//4-1) if writes else -1]
            self.assertEqual(reference_consume(before,8,writes,3,7),
                             (struct.pack('<1024I',*words),aggregate))
        before=struct.pack('<I',0xffffffff)*1024
        self.assertEqual(reference_consume(before,1,4096,1,1)[0],struct.pack('<I',31)*1024)

    def test_scale_fixture_identity_cannot_silently_select_checksum_or_mix_features(self):
        self.assertEqual(fixture_workload(dict(guest_features=[SCALE_FEATURE],workload=SCALE_WORKLOAD)),SCALE_WORKLOAD)
        for manifest in (dict(guest_features=[],workload=SCALE_WORKLOAD),
                         dict(guest_features=[SCALE_FEATURE],workload='rotate-checksum-v1'),
                         dict(guest_features=[SCALE_FEATURE,'g2-rmw-lite'])):
            with self.assertRaises(ValueError):fixture_workload(manifest)

    def test_registration_requires_the_workload_name_as_well_as_its_build_feature(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            guest = root / 'fixture'
            guest.mkdir()
            for identity in ({}, {'workload': 'rotate-checksum-v1'}):
                manifest = dict(guest_features=[SCALE_FEATURE], **identity)
                (guest / 'manifest.json').write_text(json.dumps(manifest))
                with self.assertRaisesRegex(ValueError, 'declare the registered workload'):
                    prepare(root, 'full-read', 'quick', 0, {})

    def test_partial_page_write_counts_full_private_page_and_only_actual_business_bytes(self):
        request=dict(size=4096,calls=2,write_bytes=1024,semantic='rw')
        counts=dict(immutable_source_pages_changed=0,peak_writable_aliases=1,
            callee_read_bytes=8192,callee_write_bytes=2048,business_read_bytes=8208,
            business_write_bytes=2048,crossings=4,ipc_completed_calls=2,
            initial_clone_bytes=0,source_fork_pages=1,immutable_source_pages_checked=1,
            dirty_pages=1,ipc_copy_bytes=0,return_copy_bytes=0,
            source_transport_copy_bytes=0,source_first_write_bytes=4096,source_first_write_pages=1,
            cow_split_pages=1,cow_unique_pages=1,cow_first_write_pages=2,cow_ownership_checks=1)
        probe=dict(schema='txplane.e07.g2-probe.v1',counts=counts,dropped_events=0,ipc_incomplete=False)
        verify_counts(probe,request,'measure','ipc-cow-rw')
        counts['cow_ownership_checks']=256
        with self.assertRaises(ValueError):verify_counts(probe,request,'measure','ipc-cow-rw')
        counts['cow_ownership_checks']=1
        counts['source_first_write_bytes']=1024
        with self.assertRaises(ValueError):verify_counts(probe,request,'measure','ipc-cow-rw')

    def test_paired_statistics_keep_slowdowns_and_only_full_profile_has_ci(self):
        rows=[]
        for block in range(3):
            for mode,time in (('copy',10+block),('handoff',(10+block)*1.2)):
                rows.append(dict(group='performance',semantic='rw',size=1048576,calls=8,
                    write_bytes=1048576,block=block,mode=mode,mean_ms=time))
        quick=paired(rows,'quick')[0]
        self.assertAlmostEqual(quick['saving_pct'],-20)
        self.assertNotIn('ci_low_pct',quick)
        full=paired(rows,'paper')[0]
        self.assertAlmostEqual(full['ci_low_pct'],-20)
        self.assertAlmostEqual(full['confidence'],1-.05/3)

    def test_paired_figure_uses_the_same_independent_blocks_and_signed_effect_as_the_table(self):
        point = (1048576,)
        measurements = [
            dict(size=point[0], variant=mode, block=block, service_ms=time)
            for mode, times in [('cow', [10,20,40]), ('handoff', [9,24,42])]
            for block,time in enumerate(times)
        ]
        times = block_times(measurements, ('size',))
        stats = dict(blocks=3, saving_pct=-5.0, ci_low_pct=-20, ci_high_pct=10)
        contrasts = {(point,'cow','handoff'): stats}
        axis = Mock()
        def render():
            plot_paired(axis,[point],['1024'],times,contrasts,(('cow','handoff'),))
        render()
        self.assertEqual(axis.plot.call_args.args[1], [-5.0])
        self.assertEqual([round(v) for v in axis.scatter.call_args.args[1]], [10,-20,-5])
        self.assertEqual(axis.vlines.call_args.args[1:], (-20,10))
        stats['saving_pct'] = 5.0
        with self.assertRaisesRegex(ValueError, 'differs from registered'):
            render()
        times[point,'handoff'][3] = times[point,'handoff'].pop(2)
        with self.assertRaisesRegex(ValueError, 'unmatched timing blocks'):
            render()
        with self.assertRaisesRegex(ValueError, 'duplicate independent block'):
            block_times(measurements + measurements[:1], ('size',))

    def test_common_core_gate_catches_cow_slower_than_copy_even_when_handoff_wins_both(self):
        point = dict(study='full-read', semantic='rw', size=65536, calls=8, write_bytes=65536, blocks=3)
        pairs = [dict(point, baseline=base, target=target, saving_pct=gain) for base, target, gain in
                 [('copy','handoff',3.0), ('cow','handoff',4.0), ('copy','cow',-1.0)]]
        gate = ordering_summary(pairs)
        self.assertEqual(gate['status'], 'FAIL')
        self.assertEqual([(r['baseline'], r['target']) for r in gate['nonpositive']], [('copy','cow')])
        self.assertEqual(gate, json.loads(json.dumps(gate)))
        pairs[-1]['saving_pct'] = 0.0
        gate = ordering_summary(pairs)
        self.assertEqual(gate['status'], 'FAIL')
        self.assertEqual(gate, json.loads(json.dumps(gate)))
        pairs[-1]['saving_pct'] = 1.0
        self.assertEqual(ordering_summary(pairs)['status'], 'PASS')
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            ordering_summary(pairs[:-1])

    def test_verifying_a_reversal_preserves_the_original_measurement(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            (out/'verification.json').write_text(json.dumps(dict(semantic_verification='PASS', nonpositive=1)))
            (out/'blocks.csv').write_text('mode,service_ms\ncow,2.0\n')
            recorded = [dict(point=['full-read','rw',4096,1,4096,0], baseline='copy', target='cow', saved_pct=-1.)]
            (out/'comparisons.json').write_text(json.dumps(recorded))
            original = {f.name:f.read_bytes() for f in out.iterdir()}
            self.assertEqual(verify_recorded(out, [dict(mode='cow',service_ms=2.,cpu_ms=1.9)], recorded,False),1)
            self.assertEqual({f.name:f.read_bytes() for f in out.iterdir()}, original)
            with self.assertRaisesRegex(ValueError, 'timing row'):
                verify_recorded(out,[dict(mode='cow',service_ms=1.)],recorded,False)

    def test_replayed_crossing_costs_fail_when_cow_does_not_beat_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            comparisons = [dict(target='cow', baseline='copy', saved_pct=-1.0)]
            (out/'verification.json').write_text(json.dumps(dict(semantic_verification='PASS',
                    page_work_comparisons=1, page_work_nonpositive=1)))
            (out/'crossing-comparisons.json').write_text(json.dumps(comparisons))
            self.assertEqual(verify_recorded(out, [], comparisons, True), 1)

    def test_native_hosts_and_followup_preserve_reversals_and_recheck_near_ties(self):
        self.assertEqual(BACKEND, dict(copy='plain', share='plain', handoff='plain', cow='cow'))
        rows = [dict(study='full-read',semantic='rw',size=1048576,calls=8,write_bytes=1048576,
                     distinct_windows=0,block=b,mode=mode,service_ms=ms,semantic_sha256='same',instructions=7)
                for b in range(3) for mode,ms in [('copy',10.),('cow',14.),('handoff',12.)]]
        comparisons = summarize(rows)
        by_base = {c['baseline']:c for c in comparisons if c['target']=='handoff'}
        self.assertAlmostEqual(next(c['saved_pct'] for c in comparisons if c['target']=='cow'), -40)
        self.assertAlmostEqual(by_base['copy']['saved_pct'],-20)
        self.assertTrue(needs_recheck(by_base['copy']))
        self.assertFalse(needs_recheck(by_base['cow']))
        self.assertTrue(needs_recheck(dict(saved_pct=.3,blocks=6,faster=6)))
        self.assertTrue(needs_recheck(dict(saved_pct=1,blocks=6,faster=3)))
        rows[-1]['semantic_sha256']='other'
        with self.assertRaisesRegex(ValueError,'different business'):
            summarize(rows)

    def test_mechanism_oracle_rejects_touch_only_and_double_counted_copy(self):
        request=dict(size=65536,calls=8,write_bytes=65536,semantic='rw')
        counts=dict(immutable_source_pages_changed=0,peak_writable_aliases=1,
            callee_read_bytes=524288,callee_write_bytes=524288,business_read_bytes=524352,
            business_write_bytes=524288,crossings=16,ipc_completed_calls=8,
            initial_clone_bytes=0,source_fork_pages=16,immutable_source_pages_checked=16,
            dirty_pages=16,ipc_copy_bytes=1048576,return_copy_bytes=524288,
            source_transport_copy_bytes=65536,source_first_write_bytes=0)
        probe=dict(schema='txplane.e07.g2-probe.v1',counts=counts,dropped_events=0,ipc_incomplete=False)
        verify_counts(probe,request,'measure','ipc-copy-buffer')
        for key,wrong in [('callee_write_bytes',512),('ipc_copy_bytes',1024),
                          ('initial_clone_bytes',65536),('immutable_source_pages_changed',1)]:
            original=counts[key];counts[key]=wrong
            with self.assertRaises(ValueError):verify_counts(probe,request,'measure','ipc-copy-buffer')
            counts[key]=original

    def test_pseudorandom_fixture_is_full_and_reproducible(self):
        initial = initial_bytes(4096, 1)
        self.assertEqual(struct.unpack_from('<III', initial), (270369, 67634689, 2647435461))
        self.assertEqual(len(initial), 4096)
        self.assertNotEqual(initial[-4:], b'\0'*4)
        self.assertEqual(initial_bytes(65536, 1)[:4096], initial)
        self.assertNotEqual(initial_bytes(4096, 2), initial)

    def test_full_write_changes_every_word_and_advances_next_transaction(self):
        before = initial_bytes(4096, 1)
        after, _ = reference_consume(before, 2, 4096, 1, 1)
        # Frozen arithmetic: transaction 1, seed 1 adds 32 then 43 to every word.
        words = struct.unpack('<1024I', before)
        self.assertEqual(struct.unpack('<1024I', after), tuple((w+75)&0xffffffff for w in words))
        next_data, _ = reference_consume(after, 2, 4096, 1, 2)
        self.assertNotEqual(next_data, after)
        self.assertNotEqual(next_data, reference_consume(before, 2, 4096, 1, 2)[0])

    def test_zero_and_quarter_coverage_preserve_exact_unwritten_bytes(self):
        before = initial_bytes(65536, 3)
        self.assertEqual(reference_consume(before, 8, 0, 3, 1)[0], before)
        after, _ = reference_consume(before, 8, 16384, 3, 1)
        self.assertEqual(after[16384:], before[16384:])
        self.assertTrue(all(after[i:i+4]!=before[i:i+4] for i in range(0,16384,4)))
        altered = bytearray(before)
        altered[-1] ^= 1
        self.assertNotEqual(reference_consume(before, 1, 0, 3, 1)[1], reference_consume(altered, 1, 0, 3, 1)[1])

    def test_shared_guest_is_in_each_module_cache_input_tree(self):
        root = Path(__file__).resolve().parents[4]
        shared = root/'contract-examples/txplane_ipc_object/scale.rs'
        for module in ('ipc_a','ipc_b'):
            included = shared.parent/'modules'/module/'src/object_scale.rs'
            self.assertTrue(included.is_file())
            self.assertEqual(included.read_bytes(), shared.read_bytes())
