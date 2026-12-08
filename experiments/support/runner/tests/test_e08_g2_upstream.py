"""R08 admission/relocation tests. Synthetic metadata is never native evidence."""
import copy
from contextlib import ExitStack, nullcontext
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from e07_g2_causal import collect, sha
from e07_g2_execution_slot import SCHEME, command
from e07_g2_isolated_build import feature_set, input_names
from e07_g2_scale_main import STUDIES, kinds
from e08_g2_upstream import Evidence, archive, freeze_workspace, source, study_root, verify
import e08_representatives as representatives


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))


def fixture(root):
    oracle = {name:b'recorded '+name.encode() for name in
              ('e07_g2_causal.py','e07_g2_object_scale.py','e07_g2_locality.py')}
    files = {'experiments/support/runner/'+n:hashlib.sha256(v).hexdigest() for n,v in oracle.items()}
    files['vm/example.rs'] = hashlib.sha256(b'production code').hexdigest()
    provenance = dict(schema='txplane.source-provenance.v1', files=files, base_commit='a'*40,
        layout={n:dict(mode='100644',target=None) for n in files}, dirty=False,
        patch_sha256=hashlib.sha256(b'').hexdigest())
    for name in kinds('full-read'):
        semantic, probe = name.split('-'); backend = 'cow' if semantic == 'rw' else 'plain'
        core, layout = root/'host'/(name+'-core'), root/'host'/(name+'-layout')
        put(core/'plan.json',dict(inputs={n:files[n] for n in input_names(files)},backend=backend,
            probe=probe,fat_lto=True,phase_timing=False,features=feature_set(backend,probe,object_source=True)))
        put(layout/'plan.json',dict(build=str(core)))
        variants = {}
        for mode in ('copy','cow','handoff') if semantic == 'rw' else ('copy','share'):
            path = layout/mode/'driver';path.parent.mkdir(parents=True);path.write_bytes((name+mode).encode())
            variants[mode] = dict(sha256=sha(path))
        put(layout/'audit.json',dict(status='PASS',variants=variants))
    for study,(feature,workload) in STUDIES.items():
        base = root/study
        put(base/'fixture/source/source.json',provenance)
        (base/'fixture/source/source.patch').write_bytes(b'')
        artifacts={}
        for name in ('guest.bpa','kernel.elf','ipc_a.so','ipc_b.so'):
            path=base/'fixture'/name;path.write_bytes((study+name).encode());artifacts[name]=sha(path)
        put(base/'fixture/manifest.json',dict(source_sha256=sha(base/'fixture/source/source.json'),
            guest_features=[feature],workload=workload,artifacts=artifacts))
        records={}
        for name in kinds(study):
            semantic, probe = name.split('-');layout=root/'host'/(name+'-layout')
            ref=lambda p:dict(path=str(p),sha256=sha(p))
            spec=dict(schema='txplane.g2.causal-schedule.v1',semantic=semantic,
                profile='check' if probe=='count' else 'quick',workload=workload,guest_features=[feature],
                fixture_manifest=ref(base/'fixture/manifest.json'),
                fixture={k:ref(base/'fixture'/n) for k,n in [('bpa','guest.bpa'),('kernel','kernel.elf')]},
                audits=[ref(layout/'audit.json')],binaries={mode:dict(ref(layout/mode/'driver'),
                expected_probe=probe,phase_timing=False) for mode in json.loads((layout/'audit.json').read_text())['variants']},
                jobs=[dict(id='representative')])
            plan=base/'plans'/(name+'.json');put(plan,spec);records[name]=ref(plan)
            arm=base/'batch'/name;put(arm/'spec.json',spec)
            put(arm/'oracle-manifest.json',{n:hashlib.sha256(b).hexdigest() for n,b in oracle.items()})
            (arm/'recorded-runner').mkdir()
            for n,b in oracle.items():(arm/'recorded-runner'/n).write_bytes(b)
            (arm/'runner.py').write_bytes(oracle['e07_g2_causal.py'])
            raw=arm/'raw/representative';raw.mkdir(parents=True)
            for n in ('request.json','result.json.gz','attempt.json','verification.json','stdout.log','stderr.log'):
                (raw/n).write_bytes(b'synthetic')
            put(raw/'record.json',dict(files={p.name:sha(p) for p in raw.iterdir()}))
        bundle=dict(schema='txplane.g2.write-locality.v2' if study=='write-locality' else 'txplane.g2.scale-light-bundle.v2',
            workload=workload,profile='quick',order=kinds(study),plans=records)
        put(base/'plans/bundle.json',bundle);put(base/'batch/bundle.json',bundle)
    put(root/'g2-studies.json',dict(studies=list(STUDIES),profile='quick'))
    return provenance


def replay_result(*args, **kwargs):
    return dict(status='PASS',sequences=1,semantic_comparisons=1,
                representative_fingerprints={'representative':'business'})


class UpstreamAdmission(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.home=Path(self.tmp.name);self.root=self.home/'original';self.expected=fixture(self.root)

    def test_standalone_r06_root_and_batch_are_accepted(self):
        self.assertEqual(study_root(self.root),self.root)
        with patch('e08_g2_upstream.collect',side_effect=replay_result) as replay:
            result=verify(self.root,self.expected)
        self.assertEqual(replay.call_count,6)
        self.assertEqual(set(result['studies']),set(STUDIES))
        self.assertEqual(result['probes'],['off','count'])
        self.assertFalse(result['performance_ordering_required'])
        self.assertEqual(result['host_mmu'],'NOT_VERIFIED')
        wrapped=self.home/'r06';wrapped.mkdir();self.root.rename(wrapped/'batch')
        (wrapped/'batch/g2-studies.json').unlink()  # R06 has no standalone header.
        for directory in (wrapped,wrapped/'batch'):
            with patch('e08_g2_upstream.collect',side_effect=replay_result):
                self.assertEqual(verify(directory,self.expected),result)

    def test_archive_replays_after_original_removed_without_rewriting_evidence(self):
        put(self.root/'summary.json',dict(status='ORDERING_NOT_MET'))
        (self.root/'host/cache').mkdir();(self.root/'host/cache/unused').write_bytes(b'cache')
        copied=self.home/'archive';archive(self.root,copied,self.expected)
        shutil.rmtree(self.root)
        before={p.relative_to(copied):sha(p) for p in copied.rglob('*') if p.is_file()}
        with patch('e08_g2_upstream.collect',side_effect=replay_result) as replay:
            self.assertEqual(verify(copied,self.expected)['status'],'PASS')
        for call in replay.call_args_list:
            self.assertTrue(call.kwargs['original_directory'].is_relative_to(self.root))
            self.assertFalse(call.kwargs['persist'])
        self.assertEqual(before,{p.relative_to(copied):sha(p) for p in copied.rglob('*') if p.is_file()})
        self.assertFalse((copied/'summary.json').exists());self.assertFalse((copied/'host/cache').exists())

    def test_missing_study_does_not_fall_back_to_legacy(self):
        shutil.rmtree(self.root/'full-read')
        put(self.root/'manifest.json',dict(status='PASS'))
        from e08_representatives import upstream_source
        with self.assertRaises(FileNotFoundError):upstream_source(self.root,'G2')

    def test_archive_retains_the_checked_intra_schedule_and_execution_receipt(self):
        arm = self.root/'write-locality/batch/rw-count'
        folder = arm/'intra/E07-G2'
        put(folder/'plan.json',dict(synthetic='registered scheduling fixture'))
        put(folder/'execution.json',dict(synthetic='execution fixture'))
        archived = self.home/'with-intra'
        # Native schedule validation has its own tests. Here its successful
        # result must cause the original schedule and receipt to be retained.
        with patch('intra_execution.read_plan',return_value={'synthetic': True}) as checked:
            archive(self.root,archived,self.expected)
        checked.assert_called_once_with(arm,'E07-G2')
        for name in ('plan.json','execution.json'):
            self.assertEqual((folder/name).read_bytes(),
                (archived/'write-locality/batch/rw-count/intra/E07-G2'/name).read_bytes())

    def test_partial_intra_evidence_cannot_be_treated_as_a_legacy_serial_run(self):
        put(self.root/'write-locality/batch/rw-count/intra/E07-G2/execution.json',dict(synthetic=True))
        with self.assertRaisesRegex(ValueError,'missing G2 evidence'):
            archive(self.root,self.home/'partial',self.expected)

    def test_wrong_source_is_rejected(self):
        changed=copy.deepcopy(self.expected);changed['files']['vm/example.rs']='0'*64
        with self.assertRaisesRegex(ValueError,'relevant source inputs differ'):verify(self.root,changed)

    def test_changed_binary_cannot_inherit_a_pass(self):
        (self.root/'host/rw-off-layout/cow/driver').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'checksum'):verify(self.root,self.expected)

    def test_missing_arm_or_raw_is_rejected(self):
        (self.root/'full-read/batch/ro-off/spec.json').unlink()
        with self.assertRaisesRegex(ValueError,'missing G2 evidence'):verify(self.root,self.expected)

    def test_truncated_schedule_is_not_accepted_from_a_summary(self):
        put(self.root/'summary.json',dict(status='PASS'))
        with self.assertRaisesRegex(AssertionError,'schedule differs'):verify(self.root,self.expected)

    def test_source_inputs_cannot_be_omitted_from_host_build(self):
        path=self.root/'host/rw-count-core/plan.json';value=json.loads(path.read_text());value['inputs']={};put(path,value)
        with self.assertRaisesRegex(ValueError,'host build/source'):verify(self.root,self.expected)

    def test_probe_disagreement_is_not_hidden_by_individual_passes(self):
        def mismatch(path,**kwargs):
            row=replay_result()
            if path.name=='rw-off':row['representative_fingerprints']={'representative':'different'}
            return row
        with patch('e08_g2_upstream.collect',side_effect=mismatch):
            with self.assertRaisesRegex(ValueError,'count/off'):verify(self.root,self.expected)

    def test_touch_page_batch_cannot_satisfy_e08(self):
        from e08_representatives import upstream_source
        legacy = self.home/'legacy'
        legacy.mkdir()
        put(legacy/'run.json', {'jobs': []})
        with self.assertRaisesRegex(ValueError, 'object-study root'):
            upstream_source(legacy, 'G2')


class GeneratedWorkspaces(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.root = self.home/'checkout'
        self.guest = self.root/'contract-examples/txplane_ipc_object'
        names = ['.gitignore', 'guest.rs', 'scale.rs']
        names += [f'modules/{member}/{name}' for member in ('ipc_a', 'ipc_b')
                  for name in ('build.rs', 'src/lib.rs', 'src/object_scale.rs', 'src/transport.rs')]
        self.inputs = []
        for name in names:
            path = self.guest/name
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.name in ('object_scale.rs', 'transport.rs'):
                path.symlink_to('../../../' + ('scale.rs' if path.name == 'object_scale.rs' else 'guest.rs'))
            else:
                path.write_bytes(('synthetic source: ' + name).encode())
                path.chmod(0o755 if path.name == 'build.rs' else 0o640)
            self.inputs.append(path)
        self.files = {p.relative_to(self.root).as_posix(): sha(p) for p in self.inputs}
        self.out = self.root/'experiments/results/E08/paper/current'

    def workspace(self, directory):
        work = directory/'fixture/work'
        for original in self.inputs:
            link = work/original.relative_to(self.guest)
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(original)
        (directory/'fixture/kernel.elf').write_bytes(b'synthetic compiled artifact')
        return work

    def test_both_studies_freeze_all_22_links_without_changing_sealed_bytes(self):
        workspaces = [self.workspace(self.out/'upstream/G2'/study) for study in STUDIES]
        links = [p for work in workspaces for p in work.rglob('*') if p.is_symlink()]
        self.assertEqual(len(links), 22)
        originals = {p:(p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns) for p in self.inputs}
        modes = {p:p.stat().st_mode & 0o777 for p in links}
        put(self.out/'protocol.json', dict(matrix=representatives.plan()))
        sealed = representatives.inventory(self.out)
        put(self.out/'seal.json', sealed)
        with self.assertRaisesRegex(ValueError, 'frozen raw/artifacts changed'):
            representatives.verify(self.out)
        for work in workspaces:
            freeze_workspace(self.root, work, self.files)
        self.assertTrue(all(not p.is_symlink() and p.is_file() for p in links))
        self.assertEqual(modes, {p:p.stat().st_mode & 0o777 for p in links})
        self.assertEqual(originals, {p:(p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns) for p in self.inputs})
        self.assertEqual(sealed, {n:sha(self.out/n) for n in sealed})
        # Exercise the real seal validator, stopping before native provenance
        # and semantic replay: synthetic files cannot become experiment proof.
        with patch.object(representatives, 'verify_provenance', side_effect=StopIteration('seal passed')):
            with self.assertRaisesRegex(StopIteration, 'seal passed'):
                representatives.verify(self.out)
        shutil.rmtree(self.guest)
        self.assertEqual(sealed, {n:sha(self.out/n) for n in sealed})

    def test_untrusted_links_fail_before_any_source_link_is_replaced(self):
        for kind in ('outside', 'directory', 'dangling', 'loop', 'unrecorded', 'changed'):
            with self.subTest(kind=kind):
                work = self.home/kind
                work.mkdir()
                good = work/'a-valid.rs'
                good.symlink_to(self.guest/'guest.rs')
                bad = work/'z-invalid.rs'
                files = dict(self.files)
                target = self.root/(kind+'.rs')
                if kind == 'outside':
                    target = self.home/'outside.rs'
                if kind == 'directory':
                    target = self.guest
                elif kind == 'loop':
                    target = bad
                elif kind != 'dangling':
                    target.write_bytes(b'unrecorded source')
                    if kind == 'changed':
                        files[target.relative_to(self.root).as_posix()] = sha(target)
                        target.write_bytes(b'changed source')
                bad.symlink_to(target)
                with self.assertRaisesRegex(ValueError, 'R08 G2 .*link') as caught:
                    freeze_workspace(self.root, work, files)
                self.assertIn(str(bad), str(caught.exception))
                self.assertTrue(good.is_symlink())
                self.assertTrue(bad.is_symlink())

    def test_redirected_workspace_is_rejected(self):
        work = self.workspace(self.out/'upstream/G2/write-locality')
        alias = self.home/'alias'
        alias.symlink_to(work, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'workspace missing or redirected'):
            freeze_workspace(self.root, alias, self.files)
        self.assertTrue((work/'guest.rs').is_symlink())

    def test_seal_still_rejects_external_evidence_and_content_changes(self):
        work = self.workspace(self.out/'upstream/G2/write-locality')
        freeze_workspace(self.root, work, self.files)
        put(self.out/'protocol.json', dict(matrix=representatives.plan()))
        put(self.out/'seal.json', representatives.inventory(self.out))
        (work/'guest.rs').write_bytes(b'changed after sealing')
        with self.assertRaisesRegex(ValueError, 'frozen raw/artifacts changed'):
            representatives.verify(self.out)
        (self.out/'external').symlink_to(self.guest/'guest.rs')
        (self.out/'seal.json').unlink()
        put(self.out/'seal.json', representatives.inventory(self.out))
        with self.assertRaisesRegex(ValueError, 'frozen raw/artifacts changed'):
            representatives.verify(self.out)

    def test_standalone_freezes_before_sampling_and_peer_input_keeps_archive_path(self):
        for peer, prepared_build in ((False, False), (False, True), (True, False), (True, True)):
            with self.subTest(peer=peer, prepared_build=prepared_build), ExitStack() as stack:
                name = ('peer' if peer else 'standalone') + ('-prepared' if prepared_build else '-fresh')
                out = self.out.with_name(name)
                producer = self.home/('producer-' + name)
                expected = fixture(producer) if peer else dict(files=self.files)
                inputs = {'G2': producer} if peer else {}
                if peer:
                    for study in STUDIES:
                        work = producer/study/'fixture/work'
                        work.mkdir()
                        (work/'guest.rs').symlink_to(self.guest/'guest.rs')
                producer_before = representatives.inventory(producer) if peer else None
                if prepared_build:
                    put(out/'build/manifest.json', dict(synthetic=True))
                    put(out/'prepared-build.json', dict(manifest_sha256=sha(out/'build/manifest.json'), reused_builds={}))
                owner = self.home/'owner.json'
                put(owner, dict(activity_lock=str(self.home/'activity.lock')))
                stack.enter_context(patch.dict(os.environ))
                patches = {
                    'ROOT': self.root, 'record_source': expected, 'seal_inputs': {},
                    'freeze_opt012_design': None, 'require_released': {},
                    'selected_cpu': 0, 'topology': {},
                }
                for name, value in patches.items():
                    stack.enter_context(patch.object(representatives, name, value) if name == 'ROOT'
                                        else patch.object(representatives, name, return_value=value))
                stack.enter_context(patch.object(representatives, 'exclusive', side_effect=lambda: nullcontext(())))
                stack.enter_context(patch.object(representatives, 'verify_upstream', side_effect=StopIteration('upstream ready')))
                stack.enter_context(patch('configured_build.options', return_value={}))
                stack.enter_context(patch('e07_experiment.prepare'))
                stack.enter_context(patch('e07_experiment.execute'))
                stack.enter_context(patch('e07_g2_isolated_build.inputs', return_value={}))
                stack.enter_context(patch('e07_g2_scale_main.host_layout', return_value=self.home/'layout'))
                def prepare(directory, study, profile, cpu, layouts, kernel):
                    self.assertEqual(profile, 'equivalence')
                    self.workspace(directory)
                    return directory/'fixture/kernel.elf'
                def sample(directory, enabled):
                    self.assertTrue(enabled)
                    self.assertFalse(any(p.is_symlink() for p in (directory/'fixture/work').rglob('*')))
                prepared = stack.enter_context(patch('e07_g2_scale_main.prepare', side_effect=prepare))
                sampled = stack.enter_context(patch('e07_g2_scale_main.run_batch', side_effect=sample))
                archived = stack.enter_context(patch('e08_g2_upstream.archive', wraps=archive))
                with self.assertRaisesRegex(StopIteration, 'upstream ready'):
                    representatives.execute(out, owner, inputs, prepared=prepared_build)
                self.assertEqual(prepared.call_count, 0 if peer else 2)
                self.assertEqual(sampled.call_count, 0 if peer else 2)
                self.assertEqual(archived.call_count, int(peer))
                if peer:
                    archived.assert_called_once_with(producer, out/'upstream/G2', expected)
                    self.assertEqual(producer_before, representatives.inventory(producer))
                    for study in STUDIES:
                        self.assertTrue((producer/study/'fixture/work/guest.rs').is_symlink())
                        self.assertFalse((out/'upstream/G2'/study/'fixture/work').exists())


class PortableCollector(unittest.TestCase):
    def test_raw_hash_command_exit_and_read_only_replay(self):
        # Only the byte/receipt oracle is stubbed here; its real native replay is
        # exercised separately. This test owns path, integrity and exit handling.
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);job=dict(id='one',block=0,size=4096,calls=1,write_bytes=4096,
                seed=1,scenario='normal',variant='copy',warmup_transactions=0,measured_transactions=1)
            workload=STUDIES['full-read'][1]
            spec=dict(workload=workload,profile='check',semantic='rw',jobs=[job],cpu=3,disable_aslr=True,
                launch_scheme=SCHEME,fixture={'bpa':dict(sha256='bpa')},
                binaries={'copy':dict(sha256='binary',expected_probe='off',compiled_transport='ipc-copy-buffer')})
            put(root/'spec.json',spec);p=root/'raw/one';p.mkdir(parents=True)
            from e07_g2_execution_slot import paired_request_bytes
            request=spec['fixture']|{k:v for k,v in job.items() if k in
                ('size','calls','write_bytes','seed','scenario','warmup_transactions','measured_transactions')}
            (p/'request.json').write_bytes(paired_request_bytes(request))
            payload=dict(driver_sha256='binary',compiled=dict(probe_mode='off',transport_mode='ipc-copy-buffer',phase_timing=False),
                transactions=[],request_sha256=sha(p/'request.json'))
            (p/'result.json.gz').write_bytes(gzip.compress(json.dumps(payload).encode()))
            origin=Path('/original/deleted/run')
            attempt=dict(command=command(origin/'.g2-exec',3,True),exit_code=0,outcome='finished',host_before={},host_after={})
            def reseal():put(p/'record.json',dict(files={n:sha(p/n) for n in ('request.json','result.json.gz','attempt.json')}))
            put(p/'attempt.json',attempt);reseal()
            with patch('e07_g2_causal.registered_jobs',return_value=[job]), \
                 patch('e07_g2_causal.verify',return_value=dict(normalized=[])), \
                 patch('e07_g2_causal.verify_binding'), \
                 patch('e07_g2_statistics.paired',side_effect=AssertionError('R08 must not repeat timing bootstrap')):
                before={f.relative_to(root):sha(f) for f in root.rglob('*') if f.is_file()}
                self.assertEqual(collect(root,original_directory=origin,persist=False)['status'],'PASS')
                self.assertEqual(before,{f.relative_to(root):sha(f) for f in root.rglob('*') if f.is_file()})
                with self.assertRaises(AssertionError):collect(root,persist=False)
                attempt['exit_code']=1;put(p/'attempt.json',attempt);reseal()
                with self.assertRaisesRegex(AssertionError,'unfinished'):collect(root,original_directory=origin,persist=False)
                attempt['exit_code']=0;put(p/'attempt.json',attempt);reseal()
                (p/'result.json.gz').write_bytes(b'tampered')
                with self.assertRaises(AssertionError):collect(root,original_directory=origin,persist=False)


if __name__=='__main__':unittest.main()
