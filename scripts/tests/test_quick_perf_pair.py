"""Test dual-backend dispatch, common CPU selection, direction of change, evidence integrity and report generation. Run: PYTHONPATH=scripts/tests python3 -B -m unittest test_quick_perf_pair."""
from copy import deepcopy
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import subprocess
import sys
import fcntl

import script_test_paths
from performance import quick_perf_compare as comparison

from performance import quick_perf_pair as pair


class PairTests(unittest.TestCase):
    def test_backend_inherits_held_coordinator_descriptors(self):
        # Real child verifies both inodes and ownership, using private fixture
        # locks so this test cannot compete with an active experiment.
        support = pair.ROOT / 'experiments/support/runner'
        child = ('import sys; from pathlib import Path; '
                 'sys.path.insert(0, sys.argv[1]); import performance_host as host; '
                 'host.lock_paths=lambda: tuple(Path(p) for p in sys.argv[2:]); '
                 '\nwith host.exclusive(): print("inherited-held-lease")\n')
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ('activity.lock', 'checkout.lock')]
            with paths[0].open('w') as first, paths[1].open('w') as second:
                for handle in (first, second):
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                record = dict(schema='txplane.experiment-lease.v1',
                              fds=[first.fileno(), second.fileno()],
                              cpus=sorted(os.sched_getaffinity(0)), cohort='pair-unit-fixture')
                log = io.StringIO()
                with patch.dict(os.environ, {'TXPLANE_EXPERIMENT_LEASE': json.dumps(record)}):
                    code = pair.run_backend([sys.executable, '-B', '-c', child, str(support),
                                             *map(str, paths)], log)
                self.assertEqual(code, 0, log.getvalue())
                self.assertIn('inherited-held-lease', log.getvalue())
                for path in paths:
                    with path.open('r') as probe:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_closed_coordinator_descriptor_prevents_backend_launch(self):
        with tempfile.TemporaryFile() as first, tempfile.TemporaryFile() as second:
            closed = os.dup(first.fileno())
            os.close(closed)
            record = dict(schema='txplane.experiment-lease.v1',
                          fds=[closed, second.fileno()],
                          cpus=sorted(os.sched_getaffinity(0)), cohort='pair-unit-fixture')
            with patch.dict(os.environ, {'TXPLANE_EXPERIMENT_LEASE': json.dumps(record)}), \
                 patch.object(pair.subprocess, 'Popen') as launch:
                with self.assertRaises(OSError):
                    pair.run_backend(['unused'], io.StringIO())
            launch.assert_not_called()

    def reports(self):
        row = dict(id='minimal', batch='sensitive', label='Minimal', status='PASS',
                   cold_ms=20, warm_ms=10, warm_tps=100, warm_gas=30, warm_instructions=10,
                   errors=[], completed_repetitions=1, requested_repetitions=1)
        return {b: dict(schema='txplane.quick-perf.v1', status='PASS', memory_backend=b,
                        build_source_identity='same-source', source_commit='12345678', created_at='2026-10-13',
                        panel_version='test-panel', cpu=10, repetitions=1, sampling={'calls': 8},
                        static_validation='full', cases=[deepcopy(row)]) for b in pair.BACKENDS}

    def test_difference_sign_denominator_and_invalid_values(self):
        result = comparison.difference(10, 15)
        self.assertEqual(result, dict(software=10, host=15, delta=5, host_over_software=1.5, change_percent=50))
        self.assertEqual(comparison.difference(100, 80)['change_percent'], (0.8 - 1) * 100)
        for bad in (0, -1, None, True, float('nan'), float('inf')):
            with self.assertRaises(ValueError): comparison.difference(bad, 1)
            with self.assertRaises(ValueError): comparison.difference(1, bad)

    def test_comparison_rejects_different_scope_before_calculating_ratios(self):
        summary = {'backends': {b: {'status': 'PASS'} for b in pair.BACKENDS}}
        for key, value in [('build_source_identity', 'different'), ('cpu', 11), ('repetitions', 2),
                           ('sampling', {}), ('cpu_conditioning', {'milliseconds': 250}), ('static_validation', 'different'), ('cases', []), ('status', 'PARTIAL')]:
            reports = self.reports(); reports['host-mmu'][key] = value
            with patch.object(comparison, 'case_evidence') as evidence:
                result = comparison.compare(Path('unused'), summary, reports)
            self.assertEqual(result['status'], 'NOT_COMPARABLE')
            evidence.assert_not_called()
            self.assertTrue(all(m is None for row in result['cases'] for m in row['metrics'].values()))

    def test_comparison_rejects_mixed_pgo_modes_and_cpu_targets(self):
        summary={'backends':{b:{'status':'PASS'} for b in pair.BACKENDS}}
        for config in ({'enabled':False},{'enabled':True,'cpu_cfg':'native'}):
            reports=self.reports()
            reports['software-mmu']['timing_build']={'vm_pgo':{'enabled':True,'cpu_cfg':None}}
            reports['host-mmu']['timing_build']={'vm_pgo':config}
            with patch.object(comparison,'case_evidence') as evidence:
                result=comparison.compare(Path('unused'),summary,reports)
                self.assertEqual(result['status'],'NOT_COMPARABLE')
                evidence.assert_not_called()

    def test_comparison_requires_equal_inputs_business_and_distinct_processes(self):
        summary = {'backends': {b: {'status': 'PASS'} for b in pair.BACKENDS}}
        software = ([{'kernel_sha256': 'same'}], [{'gas': 30}], ['software-process'])
        for host in [([{'kernel_sha256': 'different'}], [{'gas': 30}], ['host-process']),
                     ([{'kernel_sha256': 'same'}], [{'gas': 31}], ['host-process']),
                     ([{'kernel_sha256': 'same'}], [{'gas': 30}], ['software-process'])]:
            with patch.object(comparison, 'case_evidence', side_effect=[software, host]):
                result = comparison.compare(Path('unused'), summary, self.reports())
            self.assertEqual(result['status'], 'NOT_COMPARABLE')
            self.assertIsNone(result['cases'][0]['metrics']['warm_ms'])

    def test_raw_samples_are_required(self):
        reports = self.reports()
        for backend, report in reports.items():
            report['timing_build'] = {
                'resolved_features': {'txplane_chain': [backend, backend+'-only', 'riscv32-vm'],
                                      'riscv32_vm': [backend, backend+'-only'], 'txplane_abi': ['stable-v1']},
                'host_build': {'features': [backend+'-only'], 'default_features': False,
                               'profile': 'release', 'lto': True, 'codegen_units': 1}}
        with tempfile.TemporaryDirectory() as directory:
            result = comparison.compare(Path(directory), {'backends': {b: {'status': 'PASS'} for b in pair.BACKENDS}}, reports)
        self.assertEqual(result['status'], 'NOT_COMPARABLE')
        self.assertIn('request.json', result['cases'][0]['errors'][0])

    def test_evidence_rechecks_cpu_driver_observers_and_summary_against_raw_timing(self):
        from test_quick_perf import load_survey, sequence
        quick = load_survey()
        backend = 'software-mmu'
        config = {'probe_policy': 'production-no-observers',
                  'observer_build': {'chain': False, 'vm': False, 'host_cost': False},
                  'engine': {'memory_backend': backend, 'interpreter_loop': 'reference-with-step-quiet'}}
        value = sequence()
        value.update(configuration=config, process_instance_id='one-process')
        for row in value['transactions']:
            row['receipt'].update(trace=[], loaded_members=None, loaded_members_source='not-compiled')
        request = {'diagnostic': False, 'repetition': 0, 'execution': {'configuration': config}}
        command = {'diagnostic': False, 'driver_sha256': 'frozen', 'argv': ['taskset', '--cpu-list', '10']}
        case = quick.summarize_case({'id': 'minimal', 'batch': 'sensitive'},
            [{'repetition': 0, **quick.sequence_statistics(value)}], [], 1)
        report = self.reports()[backend]
        report.update(interpreter_loop='reference-with-step-quiet', timing_build={
            'driver_sha256': 'frozen', 'resolved_features': {
                'txplane_chain': [backend, backend+'-only', 'riscv32-vm'],
                'riscv32_vm': [backend, backend+'-only'], 'txplane_abi': ['stable-v1']},
            'host_build': {'features': [backend+'-only'], 'default_features': False,
                           'profile': 'release', 'lto': True, 'codegen_units': 1}})
        with tempfile.TemporaryDirectory() as directory, patch('workload_protocol.validate_sequence'), \
             patch.object(quick, 'comparable_business', return_value={}):
            root = Path(directory); raw = root/'raw/minimal/repeat-01'; raw.mkdir(parents=True)
            for mode in ('valid', 'cpu', 'driver', 'observer', 'summary'):
                c, v, row = deepcopy(command), deepcopy(value), deepcopy(case)
                if mode == 'cpu': c['argv'][2] = '11'
                if mode == 'driver': c['driver_sha256'] = 'different'
                if mode == 'observer': v['configuration']['observer_build']['vm'] = True
                if mode == 'summary': row['warm_ms'] += 1
                for name, item in [('request', request), ('sequence', v), ('command', c)]:
                    (raw/(name+'.json')).write_text(json.dumps(item))
                if mode == 'valid':
                    self.assertEqual(comparison.case_evidence(root, report, row, quick)[2], ['one-process'])
                else:
                    with self.subTest(mode=mode), self.assertRaises(ValueError):
                        comparison.case_evidence(root, report, row, quick)

    def test_request_normalization_preserves_semantics(self):
        request = {'kernel': '/old/kernel', 'kernel_sha256': 'abc', 'bpa': '/old/bpa', 'bpa_sha256': 'def',
                   'sequence_id': 'one', 'repetition': 0, 'seed': 1,
                   'execution': {'logical_sequence_id': 'one', 'configuration': {'engine': {
                       'memory_backend': 'software-mmu', 'interpreter_loop': 'reference-with-step-quiet', 'checks': 'full'}}},
                   'steps': [{'payload_hex': '1234'}], 'module_input': {'path': '/old/sec', 'sha256': 'ghi'}}
        host = deepcopy(request); host.update(kernel='/new/kernel', bpa='/new/bpa', sequence_id='two')
        host['execution']['logical_sequence_id'] = 'two'
        host['execution']['configuration']['engine'].update(memory_backend='host-mmu', interpreter_loop='host-bounded-segment')
        host['module_input']['path'] = '/new/sec'
        self.assertEqual(comparison.comparable_request(request), comparison.comparable_request(host))
        host['steps'][0]['payload_hex'] = 'abcd'
        self.assertNotEqual(comparison.comparable_request(request), comparison.comparable_request(host))

    def test_both_entrypoint_forwards_flags_and_rejects_invalid_selections(self):
        from test_quick_perf import load_survey
        quick = load_survey()
        with tempfile.TemporaryDirectory() as directory, patch.object(quick, 'pair_module', return_value=pair), \
             patch.object(pair, 'survey', return_value=7) as survey, \
             patch.object(os, 'sched_getaffinity', return_value={10}):
            root = Path(directory)
            for index, (verbose, vm_pgo, prime) in enumerate(((False, True, 250), (True, False, 0))):
                output = root / str(index)
                flags = (['--verbose'] if verbose else []) + ([] if vm_pgo else ['--no-vm-pgo'])
                self.assertEqual(quick.main(['--memory-backend', 'both', '--cpu', '10', '--repetitions', '2',
                    '--case', 'minimal', '--timeout', '99', '--rebuild', '--output', str(output),
                    '--cpu-prime-ms', str(prime), *flags]), 7)
                survey.assert_called_with(output, 2, 10, ['minimal'], False, rebuild=True, timeout=99,
                    interpreter_loop=None, verbose=verbose, cpu_prime_ms=prime, vm_pgo=vm_pgo)
            for flags, error in [(['--pgo-build', 'unused'], 'single-backend'),
                                 (['--interpreter-loop', 'host-bounded-segment'], 'both backends'),
                                 (['--case', 'unknown'], 'unknown/empty'),
                                 (['--rebuild', '--no-build'], 'conflict')]:
                with self.assertRaisesRegex(ValueError, error):
                    quick.main(['--memory-backend', 'both', *flags])
        result = subprocess.run([sys.executable, '-B', str(quick.ROOT/'scripts/quick-perf.py'),
                                 '--memory-backend', 'both', '--case', 'unknown'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('unknown/empty case', result.stderr)
        self.assertNotIn('Traceback', result.stderr)

    def test_second_backend_reuses_first_cpu_and_forwards_common_loop(self):
        calls = []
        def launch(command, **kwargs):
            calls.append(command)
            backend = command[command.index('--memory-backend')+1]
            destination = Path(command[command.index('--output')+1]); destination.mkdir()
            (destination/'summary.json').write_text(json.dumps(dict(status='PASS', memory_backend=backend, cpu=10)))
            class Process:
                stdout = io.StringIO('')
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def wait(self): return 0
            return Process()
        for verbose, vm_pgo in ((False,True),(True,True),(False,False),(True,False)):
            calls.clear()
            with self.subTest(verbose=verbose, vm_pgo=vm_pgo), tempfile.TemporaryDirectory() as directory, \
                 patch.object(pair.subprocess, 'Popen', side_effect=launch), patch.object(pair, 'render'):
                self.assertEqual(pair.survey(Path(directory), 2, selected=['minimal'], rebuild=True,
                    timeout=99, interpreter_loop='reference-with-step-quiet', verbose=verbose, vm_pgo=vm_pgo), 0)
            self.assertEqual(len(calls), 2)
            self.assertNotIn('--cpu', calls[0])
            self.assertEqual(calls[1][calls[1].index('--cpu')+1], '10')
            for call in calls:
                self.assertIn('--rebuild', call)
                self.assertEqual('--vm-pgo' in call, vm_pgo)
                self.assertEqual('--no-vm-pgo' in call, not vm_pgo)
                self.assertEqual('--verbose' in call, verbose)
                self.assertEqual(call[call.index('--timeout')+1], '99')
                self.assertEqual(call[call.index('--interpreter-loop')+1], 'reference-with-step-quiet')

    def test_pair_cli_output_paths_ignore_caller_directory_and_keep_default_layout(self):
        from test_quick_perf import working_directory, load_survey
        quick = load_survey()
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            root, elsewhere = base / "checkout", base / "caller"
            root.mkdir(); elsewhere.mkdir()
            with working_directory(elsewhere), patch.object(quick, "ROOT", root), \
                 patch.object(pair, "survey", return_value=0) as survey, \
                 patch.dict(os.environ, dict(os.environ)):
                relative = Path("target/custom-pair-output")
                absolute = base / "absolute-output"
                for argument, expected in ((relative, root / relative), (absolute, absolute)):
                    self.assertEqual(quick.main(["--memory-backend", "both", "--case", "minimal", "--output", str(argument)]), 0)
                    self.assertEqual(survey.call_args.args[0], expected)
                    self.assertTrue(expected.is_dir())
                self.assertEqual(quick.main(["--memory-backend", "both", "--case", "minimal"]), 0)
                default = survey.call_args.args[0]
                self.assertEqual(default.parent, root / "target/quick-perf-pair")
                self.assertTrue(default.is_dir())
                self.assertEqual(list(elsewhere.iterdir()), [])

    def test_pair_cli_report_paths_use_checkout_for_reading_and_rendering(self):
        from test_quick_perf import working_directory, load_survey
        quick = load_survey()
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            root, elsewhere = base / "checkout", base / "caller"
            root.mkdir(); elsewhere.mkdir()
            relative = Path("target/existing-pair-report")
            report_dir = root / relative
            report_dir.mkdir(parents=True)
            summary = {"schema": "txplane.quick-perf-pair.v1", "status": "PASS"}
            (report_dir / "summary.json").write_text(json.dumps(summary))
            with working_directory(elsewhere), patch.object(quick, "ROOT", root), \
                 patch.object(pair, "render") as render, patch.object(pair, "survey") as survey, \
                 patch.dict(os.environ, dict(os.environ)):
                for argument in (relative, report_dir):
                    self.assertEqual(quick.main(["--report", str(argument)]), 0)
                    render.assert_called_with(report_dir, summary)
                survey.assert_not_called()
                self.assertEqual(list(elsewhere.iterdir()), [])

    def test_pair_cli_forwards_verbose_to_survey(self):
        from test_quick_perf import load_survey
        quick = load_survey()
        with tempfile.TemporaryDirectory() as directory, patch.object(pair, 'survey', return_value=0) as survey:
            self.assertEqual(quick.main(['--memory-backend', 'both', '--output', str(Path(directory) / 'run'), '--case', 'minimal', '--verbose']), 0)
            self.assertTrue(survey.call_args.kwargs['verbose'])

    def test_valid_comparison_renders_percentages_and_exports_csv(self):
        reports = self.reports()
        reports['host-mmu']['cases'][0].update(warm_ms=15, warm_tps=80)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for backend in pair.BACKENDS:
                (root/backend).mkdir()
                (root/backend/'summary.json').write_text(json.dumps(reports[backend]))
                (root/backend/'preparation.log').write_text(f'{backend} cache preparation details\n')
            summary = dict(status='PASS', backends={b: dict(status='PASS') for b in pair.BACKENDS})
            with patch.object(comparison, 'case_evidence', side_effect=[({}, {}, ['s']), ({}, {}, ['h'])]):
                pair.render(root, summary)
            self.assertEqual(summary['comparison_status'], 'PASS')
            page = (root/'report.html').read_text()
            self.assertIn('+50.00%', page); self.assertIn('-20.00%', page)
            self.assertIn('H/S', (root/'summary.md').read_text())
            self.assertIn('warm_ms_change_percent', (root/'comparison.csv').read_text())
            self.assertIn('+50.0% vs S', (root/'overview.svg').read_text())
            with zipfile.ZipFile(root/'performance-report.zip') as archive:
                self.assertTrue({'comparison.json', 'comparison.csv', 'summary.md'} <= set(archive.namelist()))
                for backend in pair.BACKENDS:
                    self.assertEqual(archive.read(f'{backend}/preparation.log'),
                                     f'{backend} cache preparation details\n'.encode())

    def test_failed_backend_does_not_skip_other_or_return_success(self):
        calls = []
        def launch(command, **kwargs):
            backend = command[command.index("--memory-backend")+1]
            destination = Path(command[command.index("--output")+1])
            calls.append(backend)
            destination.mkdir()
            (destination/"summary.json").write_text(json.dumps(dict(status="PASS", memory_backend=backend)))
            class Process:
                stdout = io.StringIO("diagnostic output\n")
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def wait(self): return 7 if backend == "software-mmu" else 0
            return Process()
        with tempfile.TemporaryDirectory() as directory, patch.object(pair.subprocess, "Popen", side_effect=launch), patch.object(pair, "render") as render:
            root = Path(directory)
            self.assertEqual(pair.survey(root, 3), 1)
            self.assertEqual(calls, list(pair.BACKENDS))
            result = json.loads((root/"summary.json").read_text())
            self.assertEqual(result["backends"]["software-mmu"]["status"], "FAIL")
            self.assertEqual(result["backends"]["host-mmu"]["status"], "PASS")
            self.assertEqual(result["backends"]["software-mmu"]["exit_code"], 7)
            render.assert_called_once()

    def test_parent_interrupt_is_persisted_and_does_not_launch_second_backend(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(pair, 'run_backend', side_effect=KeyboardInterrupt) as run, \
             patch.object(pair, 'render') as render:
            root = Path(directory)
            self.assertEqual(pair.survey(root, 3), 130)
            summary = json.loads((root/'summary.json').read_text())
            self.assertEqual(summary['status'], 'INTERRUPTED')
            self.assertEqual(summary['backends']['software-mmu']['status'], 'INTERRUPTED')
            self.assertEqual(summary['backends']['host-mmu']['status'], 'NOT_RUN')
            run.assert_called_once()
            render.assert_not_called()

    def test_child_preparation_error_is_reported_with_original_cause(self):
        cause = "original Fib cache inventory changed"
        def launch(command, log):
            backend = command[command.index("--memory-backend") + 1]
            destination = Path(command[command.index("--output") + 1])
            destination.mkdir()
            (destination / "error.json").write_text(json.dumps({"status": "FAILED", "error": cause}))
            log.write(cause + "\n")
            return 1
        with tempfile.TemporaryDirectory() as directory, patch.object(pair, "run_backend", side_effect=launch), \
             patch.object(pair, "render"), patch("sys.stdout", new_callable=io.StringIO) as console:
            root = Path(directory)
            self.assertEqual(pair.survey(root, 3), 1)
            summary = json.loads((root / "summary.json").read_text())
            self.assertEqual(summary["status"], "FAIL")
            for backend in pair.BACKENDS:
                row = summary["backends"][backend]
                self.assertEqual(row["reason"], cause)
                self.assertEqual(row["phase"], "preparation")
                self.assertEqual(row["error_file"], f"{backend}/error.json")
                self.assertEqual(row["exit_code"], 1)
                self.assertIn(f"FAILED {backend} [preparation]: {cause}", console.getvalue())

    def test_empty_report_shows_failure_cause_without_zero_tps(self):
        cause = "original Fib cache inventory changed"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary = {"status": "FAIL", "backends": {backend: {"status": "FAIL", "reason": "survey exit=1; report status=missing"}
                        for backend in pair.BACKENDS}}
            for backend in pair.BACKENDS:
                (root / backend).mkdir()
                (root / backend / "error.json").write_text(json.dumps({"status": "FAILED", "error": cause}))
                (root / f"{backend}.log").write_text(cause)
            pair.render(root, summary)
            page = (root / "analysis.html").read_text()
            svg = (root / "overview.svg").read_text()
            self.assertIn("Preparation failed before measurement began", page)
            self.assertIn("Missing data do not imply zero TPS", page)
            self.assertIn(cause, page)
            self.assertIn("NO MEASUREMENT DATA / TPS unavailable", svg)
            self.assertIn("measurement was not started", svg)
            self.assertIn(cause, svg)
            self.assertNotIn("0.00 TPS", svg)
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(summary["comparison_status"], "NOT_COMPARABLE")
            comparison = json.loads((root / "comparison.json").read_text())
            self.assertEqual(comparison["cases"], [])
            for backend in pair.BACKENDS:
                self.assertEqual(summary["backends"][backend]["reason"], cause)
                self.assertEqual(summary["backends"][backend]["phase"], "preparation")

    def test_child_interruption_evidence_is_not_treated_as_ordinary_failure(self):
        for code, error in ((-signal.SIGINT, None), (130, None),
                            (1, {'status': 'INTERRUPTED', 'error': ''})):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                if error is not None:
                    (root/'software-mmu').mkdir()
                    (root/'software-mmu/error.json').write_text(json.dumps(error))
                with patch.object(pair, 'run_backend', return_value=code) as run, \
                     patch.object(pair, 'render') as render:
                    self.assertEqual(pair.survey(root, 3), 130)
                summary = json.loads((root/'summary.json').read_text())
                self.assertEqual(summary['status'], 'INTERRUPTED')
                self.assertEqual(summary['backends']['software-mmu']['exit_code'], code)
                self.assertEqual(summary['backends']['host-mmu']['status'], 'NOT_RUN')
                run.assert_called_once()
                render.assert_not_called()

    def test_interrupt_reaps_owned_process_tree_and_restores_signal_handlers(self):
        # A real sleeping child/grandchild catches regressions hidden by Popen mocks.
        command = [sys.executable, '-u', '-c',
                   'import subprocess, sys, time; '
                   'p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]); '
                   'print(p.pid, flush=True); time.sleep(60)']
        before = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
        log = io.StringIO()
        with patch('builtins.print', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                pair.run_backend(command, log)
        grandchild = int(log.getvalue().strip())
        stat = Path(f'/proc/{grandchild}/stat')
        # An adopted zombie is no longer running and will be reaped by its init.
        if stat.exists():
            self.assertEqual(stat.read_text().rsplit(') ', 1)[1].split()[0], 'Z')
        self.assertEqual(before, {sig: signal.getsignal(sig) for sig in before})

    def test_single_report_generates_analysis_image_and_raw_package(self):
        from performance.quick_perf_report import render
        row = dict(id="minimal", label="Minimal", description="Minimal return", group="Baseline", status="PASS",
                   cold_ms=2, warm_ms=1, warm_tps=990, cold_ms_min=1.9, cold_ms_max=2.1, warm_ms_min=.9, warm_ms_max=1.1)
        report = dict(cases=[row], source_commit="12345678", cpu=0, repetitions=3, memory_backend="software-mmu",
                      created_at="2026-09-28", interpreter_loop="reference-with-step-quiet")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"summary.json").write_text(json.dumps(report))
            (root/"preparation.log").write_text("Component kernel: hit fixture\n")
            (root/"raw").mkdir(); (root/"raw/sample.json").write_text('{"fixture":true}')
            render(root, report)
            self.assertIn("Minimal return", (root/"analysis.html").read_text())
            self.assertTrue((root/"overview.png").read_bytes().startswith(b"\x89PNG"))
            with zipfile.ZipFile(root/"software-mmu-report.zip") as archive:
                self.assertIsNone(archive.testzip())
                self.assertTrue({"analysis.html", "overview.png", "summary.json", "raw/sample.json", "rebuild-report.py", "preparation.log"} <= set(archive.namelist()))
                self.assertEqual(archive.read("preparation.log"), b"Component kernel: hit fixture\n")
                self.assertFalse(any(n.endswith(".zip") for n in archive.namelist()))

    def test_pair_renders_build_failure_without_fabricating_performance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary = dict(status="FAIL", backends={b:dict(status="FAIL", reason="build failed") for b in pair.BACKENDS})
            (root/"summary.json").write_text(json.dumps(summary))
            for b in pair.BACKENDS:
                (root/f"{b}.log").write_text("build failed\n")
            pair.render(root, summary)
            html = (root/"analysis.html").read_text()
            self.assertIn("0/0", html)
            self.assertIn("build failed", html)
            self.assertNotIn('href="host-mmu/analysis.html"', html)
            with zipfile.ZipFile(root/"performance-report.zip") as archive:
                self.assertIsNone(archive.testzip())


if __name__ == "__main__":
    unittest.main()
