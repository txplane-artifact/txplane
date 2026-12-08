"""Small native processes exercise public scheduling, recovery and artifact handoff."""
from contextlib import nullcontext, redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT/'experiments/support/runner'))

import reviewer_campaign as campaign
import reviewer_schedule as schedule
from e05_experiment import read, write
from performance_host import exclusive, inherited_lease


def fixture_worker(dest, fail, peer):
    cpus = sorted(os.sched_getaffinity(0))
    lease = inherited_lease()
    if lease:
        with exclusive(lease=lease):
            pass
    started = time.monotonic_ns()
    dest.mkdir(parents=True)
    if peer:
        fail.with_suffix('.started').touch()
        deadline=time.monotonic()+15
        while not (fail.parent/(peer+'.started')).is_file():
            if time.monotonic() >= deadline:
                raise ValueError('fixture peer did not start')
            time.sleep(.02)
    time.sleep(.20)
    write(dest/'summary.json', dict(cases=[dict(recorded_samples=7)], cpus=cpus, delegated=bool(lease),
                                   started=started, ended=time.monotonic_ns()))
    return int(fail.is_file())


class ReviewerScheduling(unittest.TestCase):
    def test_missing_archives_and_incomplete_timing_history_use_default_weights(self):
        identity = {'machine': 'cold-host'}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(schedule.history(root, 'full', identity), ({}, []))
            history = root / 'experiments/results/reviewer-work/history'
            history.mkdir(parents=True)
            for name, payload in [('truncated', '{'), ('empty', 'null'), ('wrong-shape', '[]')]:
                (history / (name + '.json')).write_text(payload)
            self.assertEqual(schedule.history(root, 'full', identity), ({}, []))
            write(history / 'usable.json', dict(identity=identity, seconds={'e06-build': 14}))
            self.assertEqual(schedule.history(root, 'full', identity), ({'e06-build': 14}, []))

    def test_final_inventory_excludes_only_the_damaged_publications(self):
        from reviewer_checkpoint import publication, verified_publications
        with tempfile.TemporaryDirectory() as temp:
            runs, rows = {}, {}
            for target in ('E01','E02','E05','E08','E09'):
                dest = Path(temp)/target
                run = SimpleNamespace(dest=dest,target=target,id='batch',commit='head',profile='quick')
                write(dest/'data.json',{'sample':1})
                files = {'data.json':campaign.sha(dest/'data.json')}
                manifest = dict(schema='txplane.reviewer-target.v1',target=target,run_id=run.id,
                                source_commit=run.commit,profile=run.profile,inputs=files,products=files,figure_bundles=[])
                write(dest/'manifest.json',manifest)
                runs[target] = run
                rows[target] = dict(status='published', completed={'export':{'witness_sha256':publication(run)}})
            (runs['E01'].dest/'data.json').unlink()
            write(runs['E02'].dest/'data.json',{'sample':2})
            write(runs['E05'].dest/'manifest.json',[])
            write(runs['E08'].dest/'extra.csv',{'unregistered':1})
            self.assertEqual(verified_publications(runs,rows),[runs['E09']])
            self.assertIn('missing',rows['E01']['error'])
            self.assertIn('changed',rows['E02']['error'])
            self.assertIn('invalid',rows['E05']['error'])
            self.assertIn('inventory changed',rows['E08']['error'])
            self.assertEqual(rows['E09']['status'],'published')

    def test_independent_studies_finish_and_incomplete_targets_keep_the_original_denominator(self):
        for target, failures, expected, blocked in (
            ('E08', {'crossover-build'}, {'owner','representative-build','main','representatives'}, {'crossover-measure','export'}),
            ('E08', {'representative-build','main'}, {'owner','crossover-build','crossover-measure'}, {'representatives','export'}),
            ('E09', {'services'}, {'training','holdout','collect'}, {'export'}),
            ('E09', {'services','training'}, set(), {'holdout','collect','export'}),
        ):
            with self.subTest(target=target, failures=failures), tempfile.TemporaryDirectory() as temp:
                from reviewer_checkpoint import resume_checkpoint
                run = campaign.Run(target, 'full', 'fixture', 'a'*40, Path(temp), 0, 1)
                row = dict(status='pending', completed={})
                while row['status'] == 'pending':
                    stage = campaign.next_stage(run, row)
                    self.assertIsNotNone(stage)
                    row.update(status='running', current=dict(name=stage.name, log=stage.name+'.log'))
                    error = None
                    if stage.name in failures:
                        error = ValueError('sample validation failed')
                    else:
                        row['completed'][stage.name] = {}
                    campaign.after_stage(run, row, stage, error)
                self.assertEqual(row['status'], 'failed')
                self.assertEqual(set(row['completed']), expected)
                self.assertEqual(set(row['stage_failures']), failures)
                self.assertEqual(set(row['blocked_stages']), blocked)
                self.assertIn('retained independent studies', resume_checkpoint(run, row, False))

    def test_resource_admission_and_draining(self):
        layout = dict(cpus=[0,2,4,6], pools=[[0,4],[2,6]], timing_cpu=0,
                      memory_bytes=16*schedule.GIB, io_slots=2, serial=False)
        def job(target, phase):
            return SimpleNamespace(target=target), schedule.Stage(phase,phase)
        build, offline = job('E03','build'), job('E07-G3','postprocess')
        timer = job('E07-G4','measurement')
        def allowed(ready, active=()):
            return schedule.admit(ready,list(active),layout,memory=32*schedule.GIB)
        a, b = allowed([timer,build,offline])
        self.assertFalse(set(a['cpus']) & set(b['cpus']))
        self.assertEqual(allowed([timer],[a]), [])
        solo, = allowed([timer])
        self.assertEqual(solo['cpus'],layout['cpus'])
        self.assertEqual(allowed([offline],[solo]), [])
        # Refills the available pool while a different safe stage is active.
        new, = allowed([offline],[a])
        self.assertEqual(new['cpus'],b['cpus'])
        with patch.object(schedule, 'physical_cpus',return_value=[0,1,2,3]), \
             patch.object(os,'sched_getaffinity',return_value={0,1,2,3}), \
             patch.object(schedule,'cpu_limit',return_value=1), \
             patch.object(schedule,'available_memory',return_value=4*schedule.GIB):
            self.assertEqual(schedule.resources(2,False)['pools'],[[2]])

    def test_explicit_sibling_is_anchor_and_counts_as_one_core(self):
        from domain_execution import discover_topology
        allowed=os.sched_getaffinity(0)
        anchor=max(allowed)
        layout=schedule.resources(anchor,False)
        self.assertEqual(layout['cpus'][0],anchor)
        self.assertEqual(discover_topology(1,affinity=layout['cpus'],anchor=anchor)['cpus'],[anchor])
        self.assertEqual(len(layout['cpus']),len(set(layout['cpus'])))

    def test_native_staged_build_has_one_compilation_and_bound_selection(self):
        import r07
        with tempfile.TemporaryDirectory() as temp:
            def build(group, path, *args):
                write(path/('build.json' if group=='E03' else 'manifest.json'), {'actual': True})
            with patch.object(r07, 'native_build', side_effect=build) as compiler:
                for group, profile in [('E03','paper'),('E06','quick'),('E06','paper')]:
                    out = Path(temp)/(group+'-'+profile)
                    r07.staged_build(group,out,profile,None,None,prepare=True)
                    r07.staged_build(group,out,profile,None,None,prepare=False)
                    with self.assertRaises(ValueError):
                        r07.staged_build(group,out,profile,None,100,prepare=False)
                    manifest = out/'build'/('build.json' if group=='E03' else 'manifest.json')
                    write(manifest,{})
                    with self.assertRaises(ValueError):
                        r07.staged_build(group,out,profile,None,None,prepare=False)
                self.assertEqual(compiler.call_count,3)

    def test_e08_waits_only_for_selected_producers_and_uses_finished_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            src = Path(temp)
            args = ('full','fixture','a'*40,src,0,1)
            runs = {t:campaign.Run(t,*args) for t in ('E08','E07-G3','E07-G4')}
            for r in runs.values():
                r.results=src
            rows = {t:dict(status='pending',completed={'owner':{}}) for t in runs}
            scores = {t:schedule.priorities(r,{}) for t,r in runs.items()}
            def ready():
                return {r.target for r,s in campaign.ready_stages(runs,rows,scores)}
            self.assertNotIn('E08',ready())
            rows['E07-G4'].update(status='failed')
            rows['E07-G3']['completed']['build']={}
            self.assertIn('E08',ready())
            self.assertEqual(campaign.peer_inputs('representative-build',runs,rows),[])
            for probe in ('off','trace'):
                write(src/'E07/paper/fixture-g3-build/builds'/('mixed-'+probe)/'resolved.json',{})
            reused = campaign.peer_inputs('representative-build',runs,rows)
            self.assertEqual(reused,['--g3-build-run',str(runs['E07-G3'].results/'E07/paper/fixture-g3-build')])
            self.assertEqual(campaign.peer_inputs('representative-build',{'E08':runs['E08']},{}),[])
            g4 = runs['E07-G4']
            rows['E07-G4']['completed']['build-off']={}
            write(src/'E07/quick/fixture-g4-build-off/build/resolved.json',{})
            self.assertEqual(campaign.peer_inputs('representative-build',runs,rows),reused)
            rows['E07-G4']['status']='pending'
            self.assertEqual(campaign.peer_inputs('representative-build',runs,rows)[-2:],
                             ['--g4-off-build',str(g4.results/'E07/quick/fixture-g4-build-off/build')])

    def test_e08_seals_and_consumes_build_at_final_path(self):
        import e08_representatives as representatives
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out = root/'experiments/results/E08/quick/attempt'
            owner = root/'owner.json'
            write(owner, {'activity_lock':str(root/'fixture.lock')})
            origin = root/'G4-build'
            write(origin/'resolved.json', {'compiled_probe':'off'})
            def build(repo, path, *, lease, reuse):
                self.assertEqual(path,out/'build')
                self.assertEqual(reuse,{'G4-off':origin})
                write(path/'manifest.json', {'actual_driver':'fixture'})
            with patch.object(representatives,'ROOT',root), patch.dict(os.environ), \
                 patch.object(representatives,'require_released'), \
                 patch.object(representatives,'exclusive',return_value=nullcontext(())), \
                 patch('e08_group_build.prepare',side_effect=build) as compiler:
                representatives.prepare_build(out,owner,{'G4-off':origin})
                self.assertEqual(representatives.prepared_references(out)['G4-off']['path'],str(origin))
                self.assertEqual(compiler.call_count,1)
                write(out/'build/manifest.json',{})
                with self.assertRaisesRegex(ValueError,'manifest changed'):
                    representatives.prepared_references(out)
                write(out/'raw/sample.json',{})
                with self.assertRaisesRegex(ValueError,'only the sealed'):
                    representatives.prepared_references(out)

    def test_e08_interrupted_observations_keep_sealed_build(self):
        import reviewer_checkpoint as checkpoint
        with tempfile.TemporaryDirectory() as temp:
            rep = Path(temp)/'representatives'
            write(rep/'build/manifest.json', {'driver': 'verified'})
            write(rep/'prepared-build.json', {})
            stage = schedule.Stage('representatives','exclusive',additions=rep)
            current = dict(checkpoint.begin(stage),started=1)
            write(rep/'raw/one.json', {'partial':True})
            run = SimpleNamespace(stages=[stage], id='mock')
            self.assertTrue(checkpoint.recover(run,dict(completed={},current=current)))
            self.assertEqual({p.name for p in rep.iterdir()},{'prepared-build.json','build'})
            self.assertEqual(len(list(Path(temp).glob('.interrupted-*/raw/one.json'))),1)

    def test_real_children_subset_failure_e10_drain_and_resume(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp)
            repo=base/'checkout'
            repo.mkdir()
            subprocess.run(['git','init','-q',repo],check=True)
            (repo/'.git/info/exclude').write_text('/experiments/results/\n')
            subprocess.run(['git','-c','user.name=fixture','-c','user.email=fixture@localhost','commit',
                            '-qm','fixture','--allow-empty'],cwd=repo,check=True)
            output=base/'published'
            switch=base/'E02'
            switch.touch()
            paired = len(schedule.resources(None,False)['pools'])>1
            def recipe(run):
                phase = {'E01':'functional','E02':'functional','E05':'measurement','E10':'exclusive'}[run.target]
                name = 'standalone' if run.target=='E10' else 'native'
                run.stage(name,phase,fresh=[run.native],witness=run.native/'summary.json')
                peer = {'E01':'E02','E02':'E01'}.get(run.target,'') if paired else ''
                run.command(sys.executable,'-B',__file__,'--fixture',run.native,base/run.target,peer)
                return [('e01' if run.target=='E01' else 'observations',run.native/'summary.json')]
            flags=['--profile','quick','--output',str(output)]
            selected=['--target','E01','--target','E02','--target','E05','--target','E10']
            def snapshot():
                return read(output/'campaign.json')
            reservations=0
            def reserve():
                nonlocal reservations
                reservations+=1
                if reservations==1:
                    raise campaign.HostBusy('fixture host already reserved')
                return exclusive()
            with patch.object(campaign,'check_stable_abi',return_value=dict(status='PASS',output='fixture')), \
                 patch.object(campaign,'check_build_readiness',return_value=dict(status='PASS',workspaces={},errors={})), \
                 patch.object(campaign,'check_test_inventory',return_value=dict(status='PASS')) as inventory, \
                 patch.object(campaign,'exclusive',side_effect=reserve), \
                 patch.object(campaign,'ROOT',repo), patch.object(campaign,'recipes',recipe), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                for diagnostics in (False, True):
                    blocked = base/('blocked-'+str(diagnostics))
                    receipt = dict(status='FAIL', checks=[dict(suite='t6-t8', error='BPA packer method-name inventory digest changed')])
                    inventory.return_value = receipt
                    with patch.object(campaign, 'supervise', side_effect=AssertionError('experiment dispatched')):
                        args = ['--profile','quick','--output',str(blocked),*selected]
                        self.assertEqual(campaign.main(args + (['--continue-diagnostics'] if diagnostics else [])), 2)
                    inventory.assert_called_with(repo, ['E10'], blocked/'preflight',
                                                 continue_diagnostics=diagnostics, missing_sources=None)
                    saved = read(blocked/'campaign.json')
                    self.assertEqual((saved['status'], saved['test_inventory']), ('preflight_failed', receipt))
                    self.assertTrue(all(r['status'] == 'pending' and not r['completed'] for r in saved['groups'].values()))
                from strict_test_inventory import check
                blocked = base/'missing-source'
                missing = {'contract/Cargo.toml': 'missing Cargo target source: fixture.rs'}
                dependencies = dict(status='FAIL', workspaces={}, errors={'E01': list(missing.values())},
                                    missing_target_sources=missing)
                with patch.object(campaign, 'check_build_readiness', return_value=dependencies), \
                     patch.object(campaign, 'check_test_inventory', check), \
                     patch.object(campaign, 'supervise', side_effect=AssertionError('experiment dispatched')):
                    self.assertEqual(campaign.main(['--profile', 'quick', '--target', 'E01', '--target', 'E02',
                                                    '--output', str(blocked)]), 2)
                saved = read(blocked/'campaign.json')
                self.assertEqual((saved['status'], saved['test_inventory']['missing_target_sources']),
                                 ('preflight_failed', missing))
                self.assertTrue(all(not row['completed'] for row in saved['groups'].values()))
                inventory.return_value = dict(status='PASS')
                self.assertEqual(campaign.main(flags+selected),1)
                first=snapshot()
                self.assertEqual({t:r['status'] for t,r in first['groups'].items()},
                                 dict(E01='published',E02='failed',E05='published',E10='published'), first['results'])
                def raw(target):
                    run=first['run_id']+'-'+target.lower()
                    return read(repo/'experiments/results'/target/'quick'/run/'summary.json')
                one,two,perf,last=map(raw,('E01','E02','E05','E10'))
                if len(first['scheduling']['pools']) == 2:
                    self.assertLess(max(one['started'],two['started']),min(one['ended'],two['ended']))
                    self.assertFalse(set(one['cpus']) & set(two['cpus']))
                self.assertTrue(one['delegated'] and two['delegated'])
                self.assertFalse(perf['delegated'] or last['delegated'])
                self.assertLess(max(one['ended'],two['ended']),perf['started'])
                self.assertLess(perf['ended'],last['started'])
                self.assertTrue((output/'derived/eval_numbers.tex').is_file())
                self.assertEqual(first['groups']['E01']['completed']['export']['witness_sha256'],
                                 campaign.sha(output/'E01/manifest.json'))
                before=(output/'E01/manifest.json').stat().st_mtime_ns
                switch.unlink()
                self.assertEqual(campaign.main(flags+['--resume']),0)
                self.assertEqual((output/'E01/manifest.json').stat().st_mtime_ns,before)
                self.assertEqual(snapshot()['groups']['E02']['attempt'],1)
                self.assertEqual(len(list((repo/'experiments/results/E02/quick').glob('.interrupted-*/**/summary.json'))),1)
                (output/'E01/data/metrics.csv').write_text('modified')
                self.assertEqual(campaign.main(flags+['--resume']), 0)
                repaired = snapshot()['groups']['E01']
                self.assertEqual((repaired['attempt'], repaired['status']), (2, 'published'))
                previous, = repaired['previous_attempts']
                self.assertIn('published file changed', previous['restart_reason'])
                self.assertEqual((Path(previous['unverified_publication'])/'data/metrics.csv').read_text(), 'modified')
                self.assertEqual(snapshot()['groups']['E02']['attempt'], 1)


if __name__ == '__main__' and sys.argv[1:2] == ['--fixture']:
    sys.exit(fixture_worker(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4]))
