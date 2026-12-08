import json
from contextlib import nullcontext, redirect_stdout
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g3_mixed import resource_preflight
from e07_g3_r04 import initialize, registration, sample, diagnostic_builds
import e07_g3_r04 as entry
from e07_security import sha


class R04EntryTests(unittest.TestCase):
    def test_formal_admission_starts_with_its_own_build_and_requires_all_five_gates(self):
        import e07_g3_r04_admission as admission
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = root/'experiments/results/E07/paper'
            policy = Path(entry.release_index.POLICY)
            (root/policy).parent.mkdir(parents=True)
            (root/policy).write_bytes((entry.ROOT/policy).read_bytes())
            build_run = base/'build'
            manifest = {}
            for family in ('mixed', 'nr', 'gs'):
                directory = Path('builds')/(family+'-off')
                build = build_run/directory
                build.mkdir(parents=True)
                (build/'resolved.json').write_text('{}')
                manifest[family+'-off'] = dict(path=str(directory), sha256=sha(build/'resolved.json'))
            (build_run/'builds.json').write_text(json.dumps(manifest))
            for complete in (True, False):
                run_id = 'admit-'+str(complete)
                argv = ['entry', 'admit', '--profile', 'full', '--run-id', run_id, '--build-run-id', 'build', '--cpu', '2']
                mixed = dict.fromkeys(admission.SEMANTIC_GATES[:3], {})
                real = dict.fromkeys(admission.SEMANTIC_GATES[3:], {})
                if not complete:
                    real.pop('real-scope')
                with patch.object(entry, 'ROOT', root), patch.object(sys, 'argv', argv), redirect_stdout(io.StringIO()), \
                     patch('performance_host.exclusive', return_value=nullcontext()), \
                     patch.object(admission, 'mixed_evidence', return_value=mixed) as producer, \
                     patch.object(admission, 'real_evidence', return_value=real) as gates:
                    self.assertEqual(entry.main(), 0 if complete else 2)
                self.assertTrue(producer.call_args.kwargs['share_capacity'])
                self.assertEqual(producer.call_args.args[:2], (build_run/'builds/mixed-off', build_run/'builds/mixed-trace'))
                gates.assert_called_once()
                ref = base/run_id/'references.json'
                self.assertEqual(ref.exists(), complete)
                if complete:
                    self.assertEqual(set(json.loads(ref.read_bytes())), set(admission.SEMANTIC_GATES))
            self.assertFalse((base.parent/'quick').exists())

    def test_replay_preserves_existing_derived_files_and_detects_changed_statistics(self):
        import e07_g3_sampling as sampling
        with tempfile.TemporaryDirectory() as temp, patch.object(sampling,'replay',return_value=({'status':'PASS'},[],{},{})):
            root = Path(temp)
            with self.assertRaisesRegex(ValueError,'missing saved G3'):
                sampling.verify(root)
            self.assertEqual(list(root.iterdir()),[])
            sampling.verify(root,collect=True)
            (root/'statistics.json').write_text('{"status":"DIFFERENT"}')
            for collect in (False, True):
                with self.assertRaisesRegex(ValueError,'statistics.json differs'):
                    sampling.verify(root,collect=collect)
                self.assertEqual((root/'statistics.json').read_text(),'{"status":"DIFFERENT"}')

    def test_sampler_plan_cli_uses_current_protocol_and_retains_old_catalog(self):
        script = Path(__file__).resolve().parents[1] / 'e07_g3_sampling.py'
        with tempfile.TemporaryDirectory() as temp:
            for version, args, count in [(4, [], 38), (4, ['--protocol-version', '4'], 38),
                                         (4, ['--sampling-revision', '1'], 36),
                                         (3, ['--protocol-version', '3'], 38)]:
                output = Path(temp) / 'plan.json'
                subprocess.run([sys.executable, '-B', str(script), 'plan', '--output', str(output), *args],
                               check=True, capture_output=True)
                plan = json.loads(output.read_text())
                self.assertEqual(plan['protocol_version'], version)
                self.assertEqual(sum(s['rule'] == 'MixedStateScanV2' for s in plan['matrix']), count)

    def test_fixed_registration_retains_real_and_mixed_catalog(self):
        data = registration()
        self.assertEqual(len(data['matrix']), 45)
        self.assertEqual(data['timing_scenario_count'],43)
        self.assertEqual(sum(s['rule']=='MixedStateScanV2' for s in data['matrix']), 38)
        self.assertEqual({r['scenario']['n'] for r in data['capacity_scenarios']},{48,64})
        self.assertEqual(data['planned_successful_steady_transactions'], 41280)
        self.assertEqual(data['planned_timing_transactions'], 47472)
        self.assertFalse(data['formal_timing_eligible'])
        self.assertEqual(data['long_term_archive'], dict(status='configured', uri='experiments/test-result'))

    def test_plan_never_overwrites_an_existing_batch(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)/'batch'
            initialize(out)
            before = (out/'registration.json').read_bytes()
            with self.assertRaises(FileExistsError):
                initialize(out)
            self.assertEqual((out/'registration.json').read_bytes(), before)

    def test_capacity_uses_sealed_configuration_not_old_512_constant(self):
        abi = {'protocol.objects.grant_history_rows':256,
               'protocol.execution.max_frame_history_rows':65,
               'protocol.execution.max_active_slots':31,
               'protocol.objects.max_distinct_objects_per_tx':64,
               'protocol.objects.max_write_epochs':256}
        options = dict(configuration=dict(projections=dict(abi=abi)))
        demands = resource_preflight(options,1024,1,32)
        self.assertEqual(demands['status'], 'PASS')
        self.assertEqual(demands['checks']['protocol.execution.max_frame_history_rows']['required'],65)
        abi['protocol.objects.grant_history_rows'] = 196
        boundary = resource_preflight(options,1024,1,32)
        self.assertEqual(boundary['status'], 'CAPACITY_BOUNDARY')
        self.assertEqual(boundary['checks']['protocol.objects.grant_history_rows']['required'],197)
        self.assertFalse(boundary['successful_tps_eligible'])
        self.assertTrue(boundary['runtime_required'])

    def test_historical_protocol_cannot_enter_r04(self):
        with self.assertRaisesRegex(Exception, 'protocol_version=4'):
            sample(dict(protocol_version=3), Path('/unused'))

    def test_standalone_capacity_writes_replay_reference_only_on_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = root/'experiments/results/E07/quick'
            build = base/'build/builds/mixed-off'
            build.mkdir(parents=True)
            (build/'resolved.json').write_text('{}')
            trace=build.with_name('mixed-trace');trace.mkdir()
            (trace/'resolved.json').write_text('{"probe":"trace"}')
            policy = Path(entry.release_index.POLICY)
            (root/policy).parent.mkdir(parents=True)
            (root/policy).write_bytes((entry.ROOT/policy).read_bytes())
            cells = [dict(directory='tool-fixture')]
            for status in ('PASS', 'FAIL'):
                run_id = 'capacity-' + status
                def run_capacity(build, output, *args, **kwargs):
                    output.mkdir()
                    return dict(status=status, cells=cells)
                argv = ['entry', 'capacity', '--profile', 'quick', '--build-run-id', 'build', '--run-id', run_id]
                with patch.object(entry, 'ROOT', root), patch.object(sys, 'argv', argv), \
                     patch('performance_host.exclusive', return_value=nullcontext()), \
                     patch('e07_g3_r04_admission.run_capacity', side_effect=run_capacity), redirect_stdout(io.StringIO()):
                    self.assertEqual(entry.main(), 0 if status == 'PASS' else 2)
                reference = base/run_id/'capacity-reference.json'
                if status == 'PASS':
                    item = json.loads(reference.read_bytes())
                    evidence = base/run_id/item['path']
                    self.assertEqual(sha(evidence), item['sha256'])
                    sealed = json.loads(evidence.read_bytes())
                    self.assertEqual((sealed['cells'], sealed['builds']), (cells, {str(build): sha(build/'resolved.json')}))
                    self.assertEqual(sealed['trace_build'],dict(path=str(trace/'resolved.json'),sha256=sha(trace/'resolved.json')))
                    self.assertEqual(sealed['capacity_policy'],entry.current_config()['capacity_policy'])
                else:
                    self.assertFalse(reference.exists())

    def test_diagnostic_evidence_binds_real_and_mixed_builds(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); records = {}
            for name in ('mixed-off', 'nr-off', 'gs-off'):
                build = root/'builds'/name; build.mkdir(parents=True)
                (build/'resolved.json').write_text(json.dumps(dict(unit_test=name)))
                records[name] = dict(path=str(build), sha256=sha(build/'resolved.json'))
            (root/'builds.json').write_text(json.dumps(records))
            self.assertEqual(len(diagnostic_builds(root)), 3)
            for record in records.values():
                record['path'] = Path(record['path']).relative_to(root).as_posix()
            (root/'builds.json').write_text(json.dumps(records))
            moved = root / 'relocated'
            moved.mkdir()
            (root/'builds').rename(moved/'builds')
            (root/'builds.json').rename(moved/'builds.json')
            self.assertEqual(len(diagnostic_builds(moved)), 3)
            root = moved
            del records['nr-off']; (root/'builds.json').write_text(json.dumps(records))
            with self.assertRaisesRegex(ValueError, 'requires NR, GS'):
                diagnostic_builds(root)


if __name__ == '__main__':
    unittest.main()
