"""Public checkout, isolated selections and honest per-unit publication."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT/'experiments/support/runner'), str(ROOT/'experiments/support/plot'), str(ROOT/'scripts')]
import reviewer_campaign as campaign
from reviewer_recipes import TARGETS, select
from public_protocol import freeze
from e05_experiment import write


class ReviewerRuns(unittest.TestCase):
    def plan(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(campaign.main(['--dry-run', *args]), 0)
        return json.loads(printed.getvalue())

    def e10_preparation(self, args, *, reused_quick=''):
        source = (ROOT/'experiments/parallel/run-e10-full.sh').read_text()
        parser = source[source.index('\nPROFILE="full"'):source.index('\nlog() {')]
        reuse_check = source[source.index('\nif [[ "$QUICK_MODE" == reuse && -z "$QUICK_BATCH_DIR" ]]; then'):source.index('\nTOTAL_START=')]
        quick = source[source.index('\n# 7. Stage 2:'):
                       source.index('\nif [[ "$PROFILE" == "quick" ]]; then\n  FINAL_RUN_ID=')]
        full = source[source.index('\n  PAPER_PREP_DIR='):source.index('\n  "$REPO_ROOT/experiments/run.sh" --profile full all E10')]
        # Execute the real option parser and preparation dispatch. Stop at the
        # first native command, before building or changing any host settings.
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, REPO_ROOT=str(ROOT), META_DIR=tmp,
                       DISCOVERY_JSON=tmp+'/discovery.json', QUICK_BATCH_DIR=str(reused_quick),
                       OWNER_JSON=tmp+'/owner.json', STRICT_SW=tmp+'/software',
                       STRICT_HOST=tmp+'/host', LLVM_PROFDATA_BIN=tmp+'/llvm-profdata')
            shell = 'set -euo pipefail\n' + parser + '''
log() { :; }
stop_before_native() { printf '%s\\n' "$@"; return 73; }
EXPERIMENT_PYTHON=stop_before_native
''' + reuse_check + quick + full
            return subprocess.run(['bash', '-c', shell, 'e10-preparation-test', *args],
                                  env=env, capture_output=True, text=True, timeout=10)

    def test_e10_standalone_full_does_not_start_quick(self):
        for args in ([], ['--profile', 'full'], ['--profile', 'paper'], ['--skip-quick']):
            with self.subTest(args=args):
                result = self.e10_preparation(args)
                self.assertEqual(result.returncode, 73, result.stderr)
                command = result.stdout.splitlines()
                self.assertEqual(command[command.index('--profile') + 1], 'full')
                self.assertIn('--skip-quick', command)
                self.assertNotIn('--quick', command)

    def test_e10_named_quick_is_reused_or_rejected_without_replacement(self):
        with tempfile.TemporaryDirectory() as batch:
            args = ['--quick-batch', batch]
            missing = self.e10_preparation(args)
            self.assertEqual(missing.returncode, 2, missing.stderr)
            self.assertEqual(missing.stdout, '')
            good = self.e10_preparation(args, reused_quick=batch)
            self.assertEqual(good.returncode, 73, good.stderr)
            command = good.stdout.splitlines()
            self.assertEqual(command[command.index('--profile') + 1], 'full')
            self.assertEqual(command[command.index('--quick') + 1], batch)
            for extra in (['--profile', 'quick'], ['--skip-quick'], ['--force-quick']):
                with self.subTest(extra=extra):
                    self.assertEqual(self.e10_preparation(args + extra).returncode, 2)
        for args in (['--skip-quick', '--force-quick'], ['--force-quick', '--skip-quick']):
            self.assertEqual(self.e10_preparation(args).returncode, 2)

    def test_summary_uses_selected_plan_without_creating_campaign(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'preview'
            command = [ROOT/'experiments/run.sh', 'reproduce', '--quick', '--target', 'E01',
                       '--output', output]
            plan = json.loads(subprocess.check_output([*command, '--dry-run'], text=True))
            summary = subprocess.check_output([*command, '--summary'], text=True)
            self.assertIn('Selected groups: E01\n', summary)
            self.assertIn(plan['first_jobs'][0]['stage'], summary)
            self.assertIn('Reproducibility verified', summary)
            self.assertIn('8 GiB free', summary)
            self.assertIn('status=published', summary)
            self.assertNotIn('R13 source census', summary)
            self.assertFalse(output.exists())

    def test_public_e8_spelling_and_output_equals_share_the_canonical_dry_plan(self):
        command = [ROOT/'experiments/run.sh', 'reproduce', '--full', '--dry-run', '--target', 'E8',
                   '--output=experiments/results/plan-only']
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)['targets'], ['E08'])

    def test_full_source_guard_reports_real_changes_but_ignores_contract_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'source'
            root.mkdir()
            def git(*args):
                return subprocess.check_output(['git', '-C', str(root), *args], stderr=subprocess.STDOUT)
            git('init', '-q')
            source = root / 'main.rs'
            source.write_text('fn main() {}\n')
            git('add', 'main.rs')
            git('-c', 'user.name=Guard test', '-c', 'user.email=test@invalid', 'commit', '-qm', 'fixture')
            for name in ('contract-examples/demo/out/demo.bpa',
                         'contract-examples/demo/modules/fib/out/fib.so',
                         'contract-examples/demo/.make/module-deps.modules_fib.mk'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('generated\n')
            output = Path(tmp) / 'results'
            args = ['--profile', 'full', '--target', 'E03', '--output', str(output)]
            # Exercise the real startup guard, stopping before configuration,
            # resource admission or any experiment command can run.
            with patch.object(campaign, 'ROOT', root), \
                    patch('configured_build.options', side_effect=RuntimeError('after source guard')) as configure:
                with self.assertRaisesRegex(RuntimeError, 'after source guard'):
                    campaign.main(args)
                configure.assert_called_once()
                configure.reset_mock()
                source.write_text('fn main() { changed(); }\n')
                with self.assertRaises(ValueError) as caught:
                    campaign.main(args)
                self.assertIn('full runs require a clean source commit', str(caught.exception))
                self.assertIn(' M main.rs', str(caught.exception))
                self.assertNotIn('contract-examples', str(caught.exception))
                configure.assert_not_called()
                self.assertFalse(output.exists())

    def test_e10_public_full_skips_quick_unless_forced(self):
        entry = [ROOT/'experiments/run.sh', 'reproduce', '--dry-run']
        for selection in ([], ['--target', 'E10']):
            for option, expected in (([], '--skip-quick'), (['--force-quick'], '--force-quick')):
                with self.subTest(selection=selection, option=option):
                    plan = json.loads(subprocess.check_output([*entry, '--full', *selection, *option], text=True))
                    row = next(row for row in plan['results'] if row['target'] == 'E10')
                    native = [cmd for cmd in row['commands'] if '--profile' in cmd]
                    self.assertEqual([cmd[cmd.index('--profile') + 1] for cmd in native], ['full'])
                    standalone, = native
                    self.assertEqual(Path(standalone[0]).name, 'run-e10-full.sh')
                    self.assertEqual(set(standalone) & {'--skip-quick', '--force-quick'}, {expected})
                    preparation = self.e10_preparation(standalone[1:])
                    self.assertEqual(preparation.returncode, 73, preparation.stderr)
                    command = preparation.stdout.splitlines()
                    self.assertEqual(command[command.index('--profile') + 1], 'quick' if option else 'full')
                    self.assertEqual('--skip-quick' in command, not option)
        plan = json.loads(subprocess.check_output([*entry, '--quick', '--target', 'E10'], text=True))
        quick = plan['results'][0]['commands'][0]
        self.assertEqual(quick[1:3], ['--profile', 'quick'])
        self.assertFalse(set(quick) & {'--skip-quick', '--force-quick'})
        preparation = self.e10_preparation(quick[1:])
        self.assertEqual(preparation.returncode, 73, preparation.stderr)
        command = preparation.stdout.splitlines()
        self.assertEqual(command[command.index('--profile') + 1], 'quick')
        with self.assertRaisesRegex(ValueError, 'E10 selected'):
            self.plan('--profile', 'full', '--target', 'E09', '--force-quick')

    def test_resume_full_e10_quick_requires_an_explicit_choice(self):
        for requested, expected in ((False, 'skip'), (True, 'force')):
            with self.subTest(requested=requested):
                checkpoint = dict(profile='full', targets=['E10'])
                self.assertEqual(campaign.select_e10_quick(checkpoint, requested), requested)
                self.assertEqual(checkpoint['e10_quick_mode'], expected)
                self.assertEqual(campaign.select_e10_quick(checkpoint, False), requested)
        skipped = dict(profile='full', targets=['E10'], e10_quick_mode='skip')
        with self.assertRaisesRegex(ValueError, 'differs from the original'):
            campaign.select_e10_quick(skipped, True)

    def test_status_distinguishes_live_interrupted_and_foreign_checkpoints_without_writing(self):
        import fcntl
        from reviewer_checkpoint import campaign_status
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            state = dict(schema=campaign.SCHEMA,run_id='review',status='running',
                         history_identity=dict(machine=campaign.sha('/etc/machine-id')),
                         boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                         groups={'E07-G5':dict(status='running',current=dict(name='strict')),
                                 'E01':dict(status='published'), 'E08':dict(status='failed')})
            path = output/'campaign.json'
            write(path,state)
            with (output/'.campaign.lock').open('w') as owner:
                fcntl.flock(owner, fcntl.LOCK_EX)
                self.assertEqual(campaign_status(output)['status'],'running')
            self.assertEqual(campaign_status(output)['groups']['E07-G5']['status'],'interrupted')
            state['boot_id'] = 'old boot'
            state['results'] = [dict(target='E07-G5',work=str(output/'work'))]
            write(output/'work/intra-status/failures/first.json',dict(unit='T7',error='last failure before shutdown'))
            write(path,state)
            original = path.read_bytes()
            cmd = [ROOT/'experiments/run.sh','reproduce','--status','--output',output]
            view = json.loads(subprocess.check_output(cmd,text=True))
            self.assertEqual(view['status'],'interrupted')
            self.assertEqual(view['groups']['E07-G5']['stage'],'strict')
            self.assertEqual(view['groups']['E07-G5']['task_failures'][0]['unit'],'T7')
            self.assertEqual(view['groups']['E01']['status'],'published')
            self.assertEqual(view['groups']['E08']['status'],'failed')
            self.assertEqual(path.read_bytes(),original)
            state['history_identity']['machine'] = 'another host'
            write(path,state)
            self.assertEqual(campaign_status(output)['status'],'unknown')

    def test_exclusive_application_reports_child_failure_while_stage_is_running(self):
        from intra_execution import failure_reporter
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run = campaign.Run('E09','quick','fixture','a'*40,out,0,1)
            run.meta = out/'work'
            run.stages = [s for s in run.stages if s.name=='application']
            state = dict(groups={'E09':dict(status='pending',completed={})}, scheduling={}, priority_seconds={})
            job = dict(target='E09',cpus=[0],exclusive_preparation=True)
            child = Mock()
            def launch(*args):
                failure_reporter('E09-functional-builds','build',out/'batch',['E09-COUNTER'],10,str)(
                    dict(index=0,cpu=0,error='compiler fixture failed'))
                return child, (0,), run.meta/'stage.log'
            def poll():
                row = json.loads((out/'campaign.json').read_bytes())['groups']['E09']
                self.assertEqual(row['status'],'running')
                event, = row['task_failures'].values()
                self.assertEqual(event['unit'],'E09-COUNTER')
                self.assertTrue(Path(event['receipt']).is_file())
                return 1
            child.poll.side_effect = poll
            with patch.dict(os.environ, TXPLANE_INTRA_STATUS=str(run.meta/'intra-status')), \
                 patch.object(campaign,'exclusive',contextlib.nullcontext), patch.object(campaign,'finish',return_value=False), \
                 patch.object(campaign,'admit',side_effect=lambda ready,*_: [job] if ready else []), \
                 patch.object(campaign,'launch',side_effect=launch), patch.object(campaign.time,'sleep'):
                campaign.supervise({'E09':run},state,out,())
            child.wait.assert_not_called()
            self.assertEqual(state['groups']['E09']['status'],'failed')

    def test_all_and_single_targets_enumerate_native_steps(self):
        for profile in ('quick', 'full'):
            plan = self.plan('--profile', profile)
            self.assertEqual(plan['profile'], profile)
            self.assertEqual(plan['production_sloc'] is not None, profile == 'full')
            rows = plan['results']
            self.assertEqual([r['target'] for r in rows], list(TARGETS))
            consumers = ['E03', 'E04', *(f'E07-G{i}' for i in range(1, 8)), 'E10']
            if profile == 'full':
                self.assertEqual(plan['stable_abi_preflight']['targets'], consumers)
                command = plan['stable_abi_preflight']['command']
                self.assertEqual(command, [sys.executable, '-B', str(ROOT/'common/txplane_abi/tests/stable_release.py')])
                self.assertEqual(plan['test_inventory_preflight']['backends'], ['software-mmu','host-mmu'])
                self.assertEqual(plan['test_inventory_preflight']['targets'], consumers)
            else:
                self.assertEqual(plan['stable_abi_preflight']['targets'], ['E04','E10'])
            for row in rows:
                with self.subTest(profile=profile, target=row['target']):
                    solo_plan = self.plan('--profile', profile, '--target', row['target'])
                    self.assertIsNone(solo_plan['production_sloc'])
                    solo = solo_plan['results']
                    self.assertEqual(len(solo), 1)
                    steps = solo[0]['commands']
                    self.assertGreaterEqual(len(steps), 2)
                    self.assertTrue(steps[-1][2].endswith('/reviewer_export.py'))
                    self.assertFalse(any('/publication/' in arg or 'design-docs' in arg for step in steps for arg in step))
                    self.assertEqual(solo_plan['build_preflight_targets'], [row['target']])
                    owners = solo_plan['test_inventory_preflight']['targets']
                    if row['target'] in (consumers if profile == 'full' else ('E04','E10')):
                        self.assertEqual(solo_plan['stable_abi_preflight']['targets'], [row['target']])
                        self.assertEqual(owners, [row['target']])
                    else:
                        self.assertIsNone(solo_plan['stable_abi_preflight'])
                        self.assertEqual(owners, [])
                    for step in steps:
                        if '--profile' in step:
                            self.assertIn(step[step.index('--profile') + 1], ('quick', 'full'))
                    if row['target'] in {'E06', 'E07-G3', 'E07-G5', 'E07-G7', 'E09'}:
                        for commands in (row['commands'], steps):
                            profiles = [cmd[cmd.index('--profile')+1] for cmd in commands if '--profile' in cmd]
                            if profile == 'full':
                                self.assertNotIn('quick', profiles)
                                self.assertFalse(any('/quick/' in arg for cmd in commands for arg in cmd))
                            else:
                                self.assertIn('quick', profiles)
                            args = [arg for cmd in commands for arg in cmd]
                            if row['target'] == 'E06':
                                self.assertEqual('paper-run' in args, profile == 'full')
                                self.assertNotIn('--reference', args)
                            if row['target'] == 'E07-G3':
                                self.assertEqual('admit' in args, profile == 'full')
                                self.assertEqual('diagnose' in args, profile == 'quick')
                            if row['target'] == 'E09':
                                self.assertEqual('--application-batch' in args, profile == 'quick')
                                self.assertEqual('--smoke' in args, profile == 'quick')
                                self.assertEqual('--calibration-only' in args, profile == 'full')
                    if row['target'] == 'E08':
                        self.assertFalse(any('--g1' in cmd or '--g2' in cmd or 'e07_r06.py' in ' '.join(cmd) for cmd in steps))
                    if row['target'] == 'E03' and profile == 'full':
                        measure, = [cmd for cmd in steps if 'all' in cmd and 'E03' in cmd]
                        self.assertIn('50', measure)
                        self.assertIn('20', measure)
        self.assertEqual(select(['e07', 'E07-G5']), [f'E07-G{i}' for i in range(1,8)])
        with self.assertRaises(ValueError):
            select(['E11'])

    def test_failed_abi_admission_is_shared_and_independent_targets_remain_runnable(self):
        state = dict(source_commit='a'*40, groups={t:dict(status='pending') for t in ('E03', 'E04', 'E08', 'E10')})
        state['groups']['E04']['status'] = 'published'
        failure = dict(status='FAIL', exit_code=1, output='stable source digest changed')
        with patch.object(campaign, 'check_stable_abi', return_value=failure) as check, \
             contextlib.redirect_stdout(io.StringIO()):
            campaign.verify_campaign_abi(ROOT, state, ['E03', 'E04', 'E10'])
            check.assert_called_once_with(ROOT)
        self.assertEqual(state['stable_abi']['targets'], ['E03', 'E10'])
        self.assertEqual({t:r['status'] for t,r in state['groups'].items()},
                         {'E03':'failed', 'E04':'published', 'E08':'pending', 'E10':'failed'})

    def test_direct_shell_target_selects_one_public_experiment(self):
        options = (['--dry-run', '--profile', 'full', 'all', 'E07-G4'],
                   ['--dry-run', '--profile=paper', 'all', 'E07-G4'],
                   ['reproduce', '--full', '--target', 'E07-G4', '--dry-run'],
                   ['reproduce', '--profile', 'full', '--target', 'E07-G4', '--dry-run'])
        plans = [json.loads(subprocess.check_output([ROOT/'experiments/run.sh', *argv], text=True))
                 for argv in options]
        self.assertEqual(plans[0]['profile'], 'full')
        self.assertEqual(plans[0]['targets'], ['E07-G4'])
        self.assertTrue(all(plan == plans[0] for plan in plans))

    def test_shell_replaces_stale_configuration_python_and_keeps_a_working_choice(self):
        with tempfile.TemporaryDirectory() as temp:
            probe = Path(temp)/'runner-python'
            record = Path(temp)/'interpreter'
            probe.write_text('#!/bin/sh\nif [ "$1" = -B ]; then echo "$TXPLANE_CONFIG_PYTHON" > "$RECORD"; fi\n'
                             'exec "$REAL_PYTHON" "$@"\n')
            probe.chmod(0o755)
            # runner-python.sh requires the chosen bindir's bare python3 to pass the
            # isolated TOML check (Cargo/Make invoke python3 by name).
            # Retain the venv executable path so Python 3.10 can import isolated tomli.
            child = Path(temp)/'python3'
            child.write_text('#!/bin/sh\nexec "$REAL_PYTHON" "$@"\n')
            child.chmod(0o755)
            env = os.environ | dict(TXPLANE_EXPERIMENT_PYTHON=str(probe), REAL_PYTHON=sys.executable, RECORD=str(record))
            for configured, expected in [(str(Path(temp)/'deleted-venv/python'), str(probe)),
                                         (sys.executable, sys.executable)]:
                subprocess.run([ROOT/'experiments/run.sh', '--help'], check=True, capture_output=True,
                               env=env | {'TXPLANE_CONFIG_PYTHON': configured})
                self.assertEqual(record.read_text().strip(), expected)

    def test_reproduce_prepares_bare_python3_and_config_python_before_builds(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ('system', 'venv/bin'):
                (root/name).mkdir(parents=True)
            wrong = root/'system/python3'
            wrong.write_text('#!/bin/sh\nexit 19\n')
            wrong.chmod(0o755)
            runner = root/'venv/bin/python3'
            runner.write_text(
                '#!/bin/sh\nset -e\nif [ "$1" = -B ]; then\n'
                '  cd /\n  python3 "$COMPILE_ID" id > "$RECORD"\n'
                '  "$TXPLANE_CONFIG_PYTHON" "$COMPILE_ID" id >> "$RECORD"\nfi\n'
                'exec "$REAL_PYTHON" "$@"\n')
            runner.chmod(0o755)
            record = root/'compile-ids'
            env = os.environ | dict(PATH=str(wrong.parent)+os.pathsep+os.environ['PATH'],
                                    TXPLANE_EXPERIMENT_PYTHON='./venv/bin/python3', TXPLANE_CONFIG_PYTHON='./venv/bin/python3',
                                    REAL_PYTHON=sys.executable, COMPILE_ID=str(ROOT/'scripts/build_tools/txplane-compile-id.py'), RECORD=str(record))
            for entry in ([ROOT/'experiments/run.sh', 'reproduce'], [ROOT/'experiments/reproduce-paper.sh']):
                with self.subTest(entry=entry):
                    plan = subprocess.check_output([*entry, '--full', '--target', 'E08', '--dry-run'], cwd=root, env=env, text=True)
                    self.assertEqual(json.loads(plan)['targets'], ['E08'])
                    bare, configured = record.read_text().splitlines()
                    self.assertTrue(bare)
                    self.assertEqual(bare, configured)
                    record.unlink()

    def test_python_setup_stops_before_launch_if_only_the_versioned_command_reads_toml(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'experiments').mkdir()
            for name, body in [('python3', 'exit 19'), ('python3.11', 'exec "$REAL_PYTHON" "$@"')]:
                executable = root/name
                executable.write_text('#!/bin/sh\n' + body + '\n')
                executable.chmod(0o755)
            env = os.environ | dict(EXPERIMENTS_DIR=str(root/'experiments'), PATH=temp, REAL_PYTHON=sys.executable,
                                    TXPLANE_EXPERIMENT_PYTHON='python3.11', TXPLANE_CONFIG_PYTHON='')
            result = subprocess.run(['/bin/bash', '-ec', 'source "$1"; prepare_runner_python', 'test',
                                     ROOT/'experiments/support/runner/runner-python.sh'], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('python3 can read TOML', result.stderr)

    def test_native_full_uses_the_registered_g2_protocol_and_storage(self):
        from e07_g2_scale_main import preview
        from main import profile_config
        self.assertEqual(profile_config('full'), profile_config('paper'))
        argv = ['--dry-run', 'all', 'E07', '--case', 'E07-SHARE-IPC', '--profile']
        native = json.loads(subprocess.check_output([ROOT/'experiments/run.sh', *argv, 'full'], text=True))
        self.assertEqual(native['studies'], [preview(study, 'paper') for study in ('write-locality', 'full-read')])
        self.assertEqual(native, json.loads(subprocess.check_output([ROOT/'experiments/run.sh', *argv, 'paper'], text=True)))
        run = campaign.Run('E07-G2', 'full', 'id', 'a'*40, Path('/tmp/reviewer'), 0, 1)
        self.assertEqual(run.native, run.results/'E07/paper/id-g2')


    def test_configured_default_accepts_public_names_and_frozen_identifiers(self):
        from configured_build import configured_profile
        from txplane_config import validate_field
        for configured in ('full', 'paper'):
            validate_field('experiments.default_profile', configured)
            with patch('txplane_config.integration.project', return_value={
                    'values': {'experiments': {'default_profile': configured}}}):
                self.assertEqual(configured_profile(('quick', 'full')), 'full')
                self.assertEqual(configured_profile(('quick', 'paper')), 'paper')
                with self.assertRaises(ValueError):
                    configured_profile(('quick', 'perf'))

    def test_protocols_freeze_independently_without_private_repo(self):
        locks = ['experiments/manifests/design-source.json', 'experiments/e02-authorization/design-source.json',
                 'experiments/e05-composition-evolution/config/design-source.json']
        for name in locks:
            with self.subTest(lock=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)/'clone'
                data = json.loads((ROOT/name).read_text())
                for relative in data['inputs'].values():
                    (root/relative).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(ROOT/relative, root/relative)
                with patch.dict(os.environ, TXPLANE_DESIGN_DOCS=str(root/'missing')):
                    freeze(root, data, root.parent/'retained')
                for filename, expected in data['documents'].items():
                    self.assertEqual(hashlib.sha256((root.parent/'retained'/filename).read_bytes()).hexdigest(), expected)

    def test_e08_semantics_have_one_off_and_count_observation_per_cell(self):
        import e07_experiment as g1
        from e07_g2_causal import registered_jobs
        from e07_g2_scale_main import STUDIES, kinds
        jobs = g1.plan('consistency')['jobs']
        self.assertEqual(len(jobs), 84)
        self.assertEqual(sum(j['group'] == 'reset-negative' for j in jobs), 36)
        self.assertNotIn('baseline-clean', {j['variant'] for j in jobs})
        for study, (_, workload) in STUDIES.items():
            for arm in kinds(study):
                semantic = arm.split('-')[0]
                jobs = registered_jobs(workload, 'equivalence', semantic)
                self.assertEqual(jobs, registered_jobs(workload, 'check', semantic))
                self.assertTrue(all(j['block'] == 0 and j['warmup_transactions'] == 0 and
                                    j['measured_transactions'] == 1 for j in jobs))

    def test_strict_cache_miss_then_verified_hit(self):
        import reviewer_materials as materials
        from control_strict import ABI_RELEASE, sha
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = root / ABI_RELEASE
            release.mkdir(parents=True)
            expected = {}
            for name in ('abi-lock.toml', 'wire-manifest.txt', 'profile-vectors.txt'):
                path = release / name
                path.write_bytes((ROOT / ABI_RELEASE / name).read_bytes())
                expected[path.relative_to(root).as_posix()] = sha(path)
            def build(args, **kwargs):
                dest = Path(kwargs['env']['TXPLANE_STABLE_RESULTS'])/'software-mmu/run-real'
                dest.mkdir(parents=True)
                (dest/'proof').write_text('measured')
            def verify(path, commit, *, source_files):
                self.assertEqual(source_files, expected)
                self.assertEqual((path/'proof').read_text(), 'measured')
                return dict(status='PASS', memory_backend='software-mmu', source_commit=commit)
            with patch.object(materials.subprocess, 'run', side_effect=build) as invoke, \
                 patch('control_strict._verify_commit', side_effect=verify) as verifier:
                for name in ('first', 'second'):
                    meta = root/name
                    meta.mkdir()
                    materials.strict_receipt(root, meta, 'a'*40)
                    strict = Path(json.loads((meta/'admission.json').read_text())['strict'])
                    self.assertEqual((meta/'strict-run').resolve(), strict)
                self.assertEqual(invoke.call_count, 1)
                self.assertEqual(verifier.call_count, 2)

    def test_crossover_preparation_rebuilds_then_reuses_and_pins_its_own_copy(self):
        import e08_crossover_build as crossover
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            names = ('kernel.elf', 'workload.bpa', 'toolchains.json', *crossover.BACKENDS)
            tools = {'toolchains': {'rust': {'version': 'fixture'}}, 'linker': 'fixture'}
            real_run = subprocess.run
            def probe(args, **kwargs):
                if any(Path(str(arg)).name == "check-build-toolchains.py" for arg in args):
                    write(args[-1], tools)
                    return subprocess.CompletedProcess(args, 0)
                return real_run(args, **kwargs)
            def build(repo, payload, *, workspace):
                payload.mkdir()
                for name in names:
                    (payload/name).write_text('test artifact')
                write(payload/'toolchains.json', tools)
                for backend in crossover.BACKENDS:
                    (payload/backend).chmod(0o755)
            def verify(payload, repo):
                self.assertTrue(all((payload/name).is_file() for name in names))
                return {'files': dict.fromkeys(names), 'configuration': {}}
            with patch.object(crossover.subprocess, 'run', side_effect=probe), \
                 patch.object(crossover, 'inputs', return_value={}), \
                 patch.object(crossover, 'compiler_options', return_value={}), \
                 patch.object(crossover, 'verify', side_effect=verify):
                def fail(repo, payload, *, workspace):
                    from compiler_command import run_logged
                    payload.mkdir()
                    command = [sys.executable,'-c','import sys; print("backend_worker compile error",file=sys.stderr); sys.exit(2)']
                    run_logged(repo, command, workspace, os.environ.copy(), payload/'build-01.log', timeout=5)
                with patch.object(crossover,'prepare',side_effect=fail), self.assertRaisesRegex(ValueError,'exit 2'):
                    crossover.prepare_cached(root, root/'failed')
                failure = json.loads((root/'failed/build-01.command.json').read_bytes())
                self.assertEqual((failure['status'],failure['exit_code']), ('failed',2))
                self.assertIn('backend_worker compile error',failure['error'])
                self.assertFalse(Path(failure['cwd']).exists())
                self.assertIn('backend_worker compile error',(root/'failed'/failure['stderr']).read_text())
                self.assertFalse((root/'failed/build.json').exists())
                self.assertFalse(any(p.is_dir() for p in (root/'experiments/results/build-cache/e08-crossover').iterdir()))
                with patch.object(crossover, 'prepare', side_effect=build) as compile_build:
                    first = crossover.prepare_cached(root, root/'first')
                    second = crossover.prepare_cached(root, root/'second')
                self.assertFalse(first['cache_hit'])
                self.assertTrue(second['cache_hit'])
                self.assertEqual(first['cache_key'], second['cache_key'])
                self.assertEqual(compile_build.call_count, 1)
            shutil.rmtree(root/'experiments/results/build-cache')
            self.assertEqual((root/'second/workload.bpa').read_bytes(), (root/'first/workload.bpa').read_bytes())

    def test_full_campaign_merges_only_the_verified_sloc_and_selected_units(self):
        from reviewer_export import campaign_macros, digest
        from paper_style import parse_tex_macros, write_tex_macros
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            tex = output/'R13/census/production-sloc.tex'
            write_tex_macros(tex, {'SlocCombinedKernelCore': '123'})
            record = output/'R13/paper-input.json'
            record.write_text('{}')
            receipt = dict(input_sha256=digest(record), macro_sha256=digest(tex))
            unit = write_tex_macros(output/'E01/derived/eval_numbers.tex', {'EvalEOneCases': '7'})
            campaign_macros(output, [unit], receipt)
            self.assertEqual(parse_tex_macros(output/'derived/eval_numbers.tex'),
                             {'EvalEOneCases': '7', 'SlocCombinedKernelCore': '123'})
            self.assertEqual(tex.read_bytes(), (output/'derived/production-sloc.tex').read_bytes())
            write_tex_macros(tex, {'SlocCombinedKernelCore': '999'})
            with self.assertRaisesRegex(ValueError, 'changed since'):
                campaign_macros(output, [unit], receipt)
            campaign_macros(output, [unit])
            self.assertEqual(parse_tex_macros(output/'derived/eval_numbers.tex'), {'EvalEOneCases': '7'})

    def test_partial_selection_publishes_from_its_own_inputs(self):
        from reviewer_export import publish, digest
        from paper_style import parse_tex_macros, has_plotting_deps
        if not has_plotting_deps():
            self.skipTest('install experiments/requirements.txt for figure tests')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary = root/'new/summary.json'
            write(summary, {'cases': [{'recorded_samples': 7}, {'recorded_samples': 2}]})
            out = root/'out/E01'
            publish(root, out, 'E01', 'quick', [('e01', summary)], commit='a'*40, run_id='unique')
            self.assertEqual(parse_tex_macros(out/'derived/eval_numbers.tex'),
                             {'EvalEOneCases':'2','EvalEOneSamples':'9'})
            self.assertTrue((out/'data/metrics.csv').is_file())
            manifest = json.loads((out/'manifest.json').read_text())
            self.assertTrue(all(digest(out/name) == expected for name,expected in manifest['products'].items()))
            for profile in ('full', 'paper'):
                dest = root/profile/'E01'
                publish(root, dest, 'E01', profile, [('e01', summary)], commit='a'*40, run_id='selected')
                self.assertEqual(json.loads((dest/'manifest.json').read_text())['profile'], 'full')
            with self.assertRaises(FileNotFoundError):
                publish(root, root/'other/E01', 'E01', 'paper', [('e01', root/'absent')],
                        commit='a'*40, run_id='missing')
            self.assertFalse((root/'other/E01').exists())

    def test_two_functional_lanes_inherit_the_shared_reservation(self):
        from performance_host import exclusive, lease_environment
        allowed = campaign.physical_cores()
        if len(allowed) < 2 or not shutil.which('taskset'):
            self.skipTest('requires two Linux physical cores')
        with exclusive() as fds:
            def probe(cpu):
                env = dict(os.environ, **lease_environment(fds, [cpu], 'lightweight-lane-test'))
                argv = ['taskset','-c',str(cpu),sys.executable,'-B',str(ROOT/'experiments/support/runner/performance_host.py'),
                        '--validate-inherited-lease']
                return subprocess.Popen(argv, env=env, pass_fds=fds, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            children = [probe(cpu) for cpu in allowed[:2]]
            for child in children:
                _, errors = child.communicate(timeout=20)
                self.assertEqual(child.returncode, 0, errors.decode())
