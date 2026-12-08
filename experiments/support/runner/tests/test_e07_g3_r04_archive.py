"""Archive tools only: temporary Git/filesystem fixtures, never VM evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import e07_g3_r04_archive as archive
from build_storage import record_source
from e07_g3_execution import verify_command


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value) if isinstance(value, (dict, list)) else value)


def provenance():
    content = b'fixture source\n'
    return dict(schema='txplane.source-provenance.v1', base_commit='a' * 40,
                dirty=False, patch_sha256=hashlib.sha256(b'').hexdigest(),
                files={'source.py': hashlib.sha256(content).hexdigest()},
                layout={'source.py': dict(mode='100644', target=None)})


def build(root, family):
    root.mkdir(parents=True)
    put(root / 'source.json', provenance())
    put(root / 'source.patch', '')
    put(root / 'driver', 'fixture executable\n')
    (root / 'driver').chmod(0o755)
    for tag in ('plain', 'host'):
        driver = root / (tag + ('-driver' if family == 'gs' else '-off-driver'))
        put(driver, 'TOOL TEST sealed driver identity only\n')
        driver.chmod(0o755)
    names = archive.GUEST_INPUTS[family]
    for name in names:
        put(root / name, 'fixture generated guest\n')
    descriptor = str(Path(names[0]).parent / 'Cargo.toml')
    put(root / descriptor, '[workspace]\n')
    put(root / 'compile-profile.json', dict(files={descriptor: archive.sha(root / descriptor)}))
    put(root / 'resolved.json', dict(compiled_probe='off',
        files={p.name: archive.sha(p) for p in root.iterdir() if p.is_file()}))
    put(root / 'compiler-cache/forbidden', 'not runtime evidence')
    return root


def process_fixture(directory, build, scenario, placement, *, original_build=None,
                    original_directory=None, cpu=2):
    """Synthetic command bytes checked by the real completion verifier."""
    driver = archive.sampling.driver_for(build, scenario, placement)
    original_driver = archive.sampling.driver_for(original_build or build, scenario, placement)
    original_directory = original_directory or directory
    put(directory / 'command-000.log', 'TOOL TEST process log, not an actual VM run\n')
    put(directory / 'commands.json', [dict(
        argv=['env', '-u', 'TXPLANE_CACHE_ROOT', 'taskset', '-c', str(cpu),
              str(original_driver), '--control-sequence',
              str(original_directory / 'request.json'), str(original_directory / 'raw.jsonl')],
        cwd=str(original_directory), environment={}, elapsed_seconds=1.0,
        exit_code=0, outcome='finished', log='command-000.log')])
    return verify_command(directory, archive.read(directory / 'request.json'), driver,
                          original_driver=original_driver, original_directory=original_directory,
                          expected_cpu=cpu)


class ArchiveTests(unittest.TestCase):
    def test_final_registration_binds_clean_closeout_in_a_distinct_release(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);samples=root/'experiments/results/E07/paper/seq'
            put(samples/'acceptance.json', {'acceptance': 'fixture'})
            put(samples/'statistics.json', {'status':'PASS'})
            source_build=root/'mixed';build(source_build,'mixed')
            base=provenance()['base_commit']
            initial=dict(source=dict(commit=base,dirty=False),
                evidence={role:dict(state='recorded',files=[]) for role in ('acceptance','statistics')},
                external_gates=[dict(id=k,status='pending') for k in ('clean-PAPER_BASE','formal-sampling','portable-archive')])
            plan=dict(config={'builds':{'mixed':str(source_build)}})
            accepted=dict(status='PASS',formal_timing_eligible=True)
            identity=dict(sha256=archive.sha(samples/'acceptance.json'))
            with patch.object(archive.sampling,'replay',return_value=({'schema':'v4'},[],plan,{})), \
                    patch.object(archive.sampling,'load_closeout',return_value=(accepted,identity)) as closeout, \
                    patch.object(archive,'selected_entry',return_value=initial), \
                    patch.object(archive.release_index,'init') as freeze, \
                    patch.object(archive.release_index,'add',side_effect=lambda _,release,entry:entry):
                final=archive.register_closeout(root,'initial','final','seq',samples)
                freeze.assert_called_once_with(root,'final',paper_base=base)
                self.assertEqual(final['evidence']['acceptance']['files'][0]['sha256'],identity['sha256'])
                self.assertEqual([gate['id'] for gate in final['external_gates']],['portable-archive'])
                self.assertEqual(final['local_acceptance']['status'],'pass')
                self.assertFalse(initial['evidence']['acceptance']['files'])
                closeout.return_value=(None,None)
                with self.assertRaisesRegex(ValueError,'verified closeout'):
                    archive.register_closeout(root,'initial','final','seq',samples)
                with self.assertRaisesRegex(ValueError,'different release ID'):
                    archive.register_closeout(root,'initial','initial','seq',samples)

    def test_three_family_runtime_copies_are_exact_and_exclude_caches(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for family in ('mixed', 'nr', 'gs'):
                source = build(root / 'source' / family, family)
                expected = {str(p.relative_to(source)): p.read_bytes()
                            for p in source.rglob('*') if p.is_file()}
                copied = archive.copy_build(source, root / 'copied' / family, family)
                self.assertEqual((copied / 'resolved.json').read_bytes(), expected['resolved.json'])
                self.assertFalse((copied / 'compiler-cache').exists())
                self.assertTrue((copied / 'driver').stat().st_mode & 0o111)
                for name in archive.GUEST_INPUTS[family]:
                    self.assertEqual((copied / name).read_bytes(), expected[name])
                self.assertEqual({str(p.relative_to(source)): p.read_bytes()
                                  for p in source.rglob('*') if p.is_file()}, expected)

    def test_copy_never_rebases_plan_or_replaces_conflicting_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'original'
            put(source / 'plan.json', '{"build":"/old/location"}\n')
            put(source / 'scenario/00/host/raw.jsonl', 'raw fixture\n')
            put(source / 'statistics.json', '{"formal_timing_eligible":false}\n')
            copied = archive.copy_tree(source, root / 'copied')
            for path in source.rglob('*'):
                if path.is_file():
                    self.assertEqual(path.read_bytes(), (copied / path.relative_to(source)).read_bytes())
            put(copied / 'plan.json', 'changed copy')
            with self.assertRaises(ValueError):
                archive.copy_file(source / 'plan.json', copied / 'plan.json')
            (source / 'link').symlink_to(source / 'plan.json')
            with self.assertRaises(ValueError):
                archive.copy_tree(source, root / 'symlink-copy')

    def test_restore_clean_and_dirty_private_checkout_preserves_original_index(self):
        def git(root, *args):
            return subprocess.check_output(['git', '-C', str(root), *args], stderr=subprocess.STDOUT)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'repository'
            source.mkdir()
            git(source, 'init', '--quiet')
            put(source / 'sample.rs', 'original\n')
            git(source, 'add', 'sample.rs')
            git(source, '-c', 'user.name=Archive Tool Fixture', '-c', 'user.email=fixture@example.invalid',
                'commit', '--quiet', '-m', 'temporary fixture')
            for dirty in (False, True):
                if dirty:
                    put(source / 'sample.rs', 'dirty working copy\n')
                    put(source / 'new.rs', 'new untracked source\n')
                sealed = root / ('dirty-build' if dirty else 'clean-build')
                expected = record_source(source, sealed)
                index = (source / '.git/index').read_bytes()
                status = git(source, 'status', '--porcelain')
                output = root / ('dirty-archive' if dirty else 'clean-archive')
                output.mkdir()
                result = archive.restore_checkout(source, output / 'checkout', sealed, output)
                self.assertEqual(result, expected)
                self.assertEqual((source / '.git/index').read_bytes(), index)
                self.assertEqual(git(source, 'status', '--porcelain'), status)
                self.assertFalse((output / 'checkout/.git/objects/info/alternates').exists())
                commands = archive.read(output / 'commands.json')
                self.assertEqual(sum(c['argv'][0:2] == ['git', 'apply'] for c in commands), 2 if dirty else 0)

    def test_release_entry_must_match_sampled_run_and_replayed_statistics(self):
        current = 'txplane.e07.g3-x5-statistics.v4'
        entry = dict(experiment_id='E07', case_id=archive.CASE, profile='paper', run_id='run-a',
                     run_dir='experiments/results/E07/paper/run-a',
                     statistics_version=current)
        samples = Path('/fixture') / entry['run_dir']
        with patch.object(archive.release_index, 'verify'), patch.object(archive.release_index, 'read', return_value={'entries': [entry]}):
            self.assertEqual(archive.selected_entry(Path('/fixture'), 'opt012', 'run-a', samples, current), entry)
            with self.assertRaisesRegex(ValueError, 'sampled batch'):
                archive.selected_entry(Path('/fixture'), 'opt012', 'run-a', samples.with_name('run-b'), current)
            entry['statistics_version'] = 'txplane.e07.g3-x5-statistics.v3'
            with self.assertRaisesRegex(ValueError, 'statistics protocol'):
                archive.selected_entry(Path('/fixture'), 'opt012', 'run-a', samples, current)

    def test_relocated_worker_uses_only_copied_builds_and_keeps_original_request_paths(self):
        import e07_g3_mixed
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            checkout = output / 'checkout'
            checkout.mkdir()
            builds = {family: build(checkout / 'runtime' / family, family) for family in ('mixed', 'nr', 'gs')}
            timed = checkout / 'timed'
            config = dict(protocol_version=4, mode='four-positions',
                          builds={family: '/unavailable-original/' + family for family in builds})
            plan = dict(config=config, runner_sha256=archive.sha(Path(archive.sampling.__file__)),
                        cpu=2, sampling_directory='/unavailable-original/samples')
            plan['intra'] = dict(units=[dict(scenario='fixture',block=b) for b in range(12)],
                                 cpus=[2,6]*6, host={'2':{},'6':{}})
            put(timed / 'plan.json', plan)
            put(output / 'relocation.json', dict(schema=archive.LAYOUT_SCHEMA, checkout='checkout',
                builds={family: archive.relative_to(path, output) for family, path in builds.items()},
                timed=archive.relative_to(timed, output)))
            request = dict(artifact={'path': '/unavailable-original/kernel.elf', 'sha256': '1' * 64},
                           payload='same input', vectors=[dict(probe='off')])
            scenario = SimpleNamespace(id='fixture', rule='MixedStateScanV2')
            cells = []
            for block in range(12):
                for placement in archive.sampling.PLACEMENTS:
                    directory = timed / 'fixture' / f'{block:02}' / placement
                    put(directory / 'request.json', request)
                    put(directory / 'raw.jsonl', 'fixture raw')
                    put(directory / 'host.json', '{}')
                    process = process_fixture(directory, builds['mixed'], scenario, placement,
                        original_build=Path(config['builds']['mixed']), cpu=2 if block%2==0 else 6,
                        original_directory=Path(plan['sampling_directory']) / 'fixture' / f'{block:02}' / placement)
                    cells.append(dict(scenario='fixture', block=block, placement=placement, process=process))
            statistics = dict(schema='fixture-numerical', status='PASS')
            put(output / 'batch-binding.json', archive.sampling.batch_binding(timed, plan, statistics, cells))
            original_open = Path.open
            def guarded_open(path, *args, **kwargs):
                self.assertFalse(str(path).startswith('/unavailable-original'), 'worker opened old source/build')
                return original_open(path, *args, **kwargs)
            def expected(build, scenario, placement, block, config=None):
                self.assertEqual(build, builds['mixed'])
                return dict(artifact={'path': str(build / 'kernel.elf'), 'sha256': '1' * 64},
                            payload='same input', vectors=[dict(probe='off')])
            def verify(directory, scenario, placement, *, process, config=None):
                self.assertEqual(process['driver'], archive.sampling.driver_for(builds['mixed'], scenario, placement))
                block = int(directory.parent.name)
                self.assertEqual(process['expected_cpu'], plan['intra']['cpus'][block])
                proof = verify_command(directory, archive.read(directory / 'request.json'), **process)
                return dict(scenario='fixture', placement=placement, process=proof)
            with patch.object(archive, 'ROOT', checkout), \
                 patch.object(archive, 'source_identity', return_value=provenance()['files']), \
                 patch.object(archive, 'source_layout', return_value=provenance()['layout']), \
                 patch.object(archive.sampling, 'validate_plan_protocol'), \
                 patch.object(archive.sampling, 'selected_scenarios', return_value=[scenario]), \
                 patch.object(archive.sampling, 'verify_host_cell'), \
                 patch.object(archive.sampling, 'request_for', side_effect=expected), \
                 patch.object(archive.sampling, 'verify_cell', side_effect=verify), \
                 patch.object(archive.sampling, 'summarize', return_value=statistics), \
                 patch.object(e07_g3_mixed, 'cell') as smoke, patch.object(Path, 'open', guarded_open):
                result = archive.relocated_replay(output)
                # A complete synthetic raw file cannot hide failed process
                # completion after relocation; the real process gate runs.
                command_path = timed / 'fixture/00/kernel-builtin/commands.json'
                commands = archive.read(command_path)
                commands[0]['exit_code'] = 1
                put(command_path, commands)
                with self.assertRaisesRegex(ValueError, 'failed/incomplete process'):
                    archive.relocated_replay(output)
            self.assertEqual(result['status'], 'PASS')
            self.assertEqual(smoke.call_count, 4)
            self.assertTrue(all(call.args[0] == builds['mixed'] for call in smoke.call_args_list))
            for path in timed.rglob('request.json'):
                self.assertEqual(archive.read(path), request)

    def test_create_seals_three_builds_and_emits_only_archive_delivery_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            original = root / 'repository'
            original.mkdir()
            builds = {family: build(original / 'experiments/results/E07/quick/build' / family, family)
                      for family in ('mixed', 'nr', 'gs')}
            run_dir = 'experiments/results/E07/paper/run-a'
            samples = original / run_dir
            plan = dict(config=dict(protocol_version=4, mode='four-positions',
                                    builds={family: str(path) for family, path in builds.items()}))
            statistics = dict(schema='txplane.e07.g3-x5-statistics.v4', status='PASS',
                              formal_timing_eligible=False, acceptance={'status': 'INCOMPLETE'})
            put(samples / 'plan.json', plan)
            put(samples / 'statistics.json', statistics)
            relative = Path('fixture/00/kernel-builtin')
            put(samples / relative / 'request.json', dict(vectors=[dict(probe='off')], marker='TOOL TEST'))
            for name in ('raw.jsonl', 'host.json'):
                put(samples / relative / name, 'fixture ' + name)
            scenario = SimpleNamespace(id='fixture', rule='MixedStateScanV2')
            process = process_fixture(samples / relative, builds['mixed'], scenario, 'kernel-builtin')
            cells = [dict(scenario='fixture', block=0, placement='kernel-builtin', process=process)]
            frozen = dict(builds={str(path): archive.sha(path / 'resolved.json') for path in builds.values()})
            entry = dict(run_dir=run_dir, source=dict(commit='a' * 40, dirty=False))
            output = root / 'archive'
            before = {str(p.relative_to(samples)): p.read_bytes() for p in samples.rglob('*') if p.is_file()}
            def restore(source, checkout, sealed, out):
                checkout.mkdir()
                return provenance()
            def execute(argv, checkout, out, timeout):
                self.assertIn('verify-relocated', argv)
                self.assertEqual(checkout, output / 'checkout')
                put(out / 'relocated-replay.json', {'status': 'PASS'})
                put(out / 'commands.json', {'tool_fixture': True})
                for place in archive.sampling.PLACEMENTS:
                    for name in ('request.json', 'raw.jsonl', 'commands.json'):
                        put(out / 'smoke' / place / name, 'relocated fixture')
            with patch.object(archive.sampling, 'replay', return_value=(statistics, cells, plan, frozen)), \
                 patch.object(archive, 'selected_entry', return_value=entry), \
                 patch.object(archive, 'restore_checkout', side_effect=restore), \
                 patch.object(archive, 'copy_entry', return_value=set()), \
                 patch.object(archive, 'command', side_effect=execute), \
                 patch.object(archive.admission, 'verify_archive', return_value={'status': 'PASS', 'tool_fixture': True}) as verify:
                result = archive.create(samples, output, original, 'opt012', 'run-a', original)
            self.assertEqual(result['status'], 'PASS')
            self.assertFalse(result['formal_timing_eligible'])
            verify.assert_called_once()
            evidence = archive.read(output / 'evidence.json')
            self.assertEqual(set(evidence['relocated_builds']), {'nr', 'gs', 'mixed'})
            self.assertEqual(evidence['builds'], frozen['builds'])
            self.assertFalse(any('/.git/' in name or 'compiler-cache' in name for name in evidence['files']))
            delivery = archive.read(output / 'delivery-archive.json')
            self.assertEqual(set(delivery['evidence']), {'archive-reproduction'})
            self.assertEqual({str(p.relative_to(samples)): p.read_bytes() for p in samples.rglob('*') if p.is_file()}, before)
            self.assertEqual((output / evidence['timed'] / 'plan.json').read_bytes(), before['plan.json'])


if __name__ == '__main__':
    unittest.main()
