"""Storage/provenance regression tests; synthetic artifacts are never VM evidence."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
ROOT=BASE.parents[1]
sys.path.insert(0,str(BASE))
import build

TEST_OPTIONS=dict(build.OPTIONS,configuration=dict(projections=dict(abi={
    "formats":{"suite_id":7}, "protocol.objects.grant_history_rows":256,
    "protocol.objects.max_distinct_objects_per_tx":64,
    "protocol.objects.max_active_projections":128,
    "protocol.execution.max_frame_history_rows":65, "protocol.execution.max_loaded_domains":64})))


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory=Path(self.temp.name)

    def source_fixture(self):
        root=self.directory/"repository"
        root.mkdir()
        for name in (*build.FROZEN_INPUTS, "experiments/e02-authorization/design-source.json"):
            target=root/name
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(ROOT/name,target)
        for args in (("init","-q"),("add","."),("-c","user.name=Test","-c","user.email=test@invalid","commit","-qm","fixture")):
            subprocess.run(["git","-C",str(root),*args],check=True,capture_output=True)
        (root/"untracked.rs").write_text("// dirty source is recorded without a repository copy\n")
        batch=self.directory/"batch"
        batch.mkdir()
        build.prepare_source(root,batch)
        return root,batch

    def test_fib_outputs_do_not_change_e02_source_provenance(self):
        root, first = self.source_fixture()
        before = build.verify_source(first)["files"]
        module = root / "contract-examples/txplane_fib_entry/modules/fib"
        for name in ("target-gen-meta/debug/metadata", "deps/0x1/modules/address"):
            generated = module / name
            generated.parent.mkdir(parents=True)
            generated.write_bytes(b"generated")
        after = self.directory / "after-fib"
        after.mkdir()
        build.prepare_source(root, after)
        self.assertEqual(build.verify_source(after)["files"], before)
        self.assertIn("untracked.rs", before)

    def test_retained_protocol_is_verified_without_the_source_checkout(self):
        root, batch = self.source_fixture()
        shutil.rmtree(root)
        with (batch/"design/e02-oracle.py").open("ab") as stream:
            stream.write(b"\n")
        with self.assertRaisesRegex(ValueError, "public protocol input changed"):
            build.verify_source(batch)

    def test_minimal_inputs_replay_after_original_source_removed(self):
        root,batch=self.source_fixture()
        provenance=build.verify_source(batch)
        self.assertTrue(provenance["dirty"])
        self.assertIn("untracked.rs",(batch/"source.patch").read_text())
        self.assertFalse((batch/"source").exists())
        self.assertEqual(set(build.read(batch/"inputs.json")),set(build.FROZEN_INPUTS))
        shutil.rmtree(root)
        shutil.move(batch,self.directory/"relocated")
        batch=self.directory/"relocated"
        sealed=batch/"inputs/experiments/e02-authorization"
        command=("import sys;from pathlib import Path;"
                 f"sys.path.insert(0,{str(sealed)!r});import build,pipeline;"
                 f"batch=Path({str(batch)!r});build.verify_source(batch);"
                 "report=pipeline.audit(build.source_inputs(batch));"
                 "assert len(report['functions'])==12;"
                 "assert report['no_layout_permission_branch_in_audited_scope']")
        result=subprocess.run([sys.executable,"-B","-c",command],cwd=self.directory,
                              env={k:v for k,v in os.environ.items() if k!="PYTHONPATH"},capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(build.verify_source(batch),provenance)

    def test_sealed_runner_times_the_first_subprocess_without_pythonpath(self):
        root, batch = self.source_fixture()
        shutil.rmtree(root)
        runner = batch / "inputs/experiments/support/runner"
        log = self.directory / "timing.md"
        command = (
            "import sys\n"
            "from process_budget import run\n"
            "run([sys.executable, '-V'], cwd='.', timeout=5)"
        )
        result = subprocess.run(
            [sys.executable, "-B", "-S", "-c", command], cwd=runner,
            env={"TXPLANE_TIMING_LOG": str(log)}, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        events = [json.loads(line) for line in log.with_suffix(".jsonl").read_text().splitlines()]
        self.assertEqual([event["event"] for event in events], ["START", "END"])
        self.assertEqual(events[-1]["status"], "finished: 0")

    def test_new_snapshot_requires_timing_module_even_if_removed_from_manifest(self):
        _, batch = self.source_fixture()
        name = "experiments/support/runner/experiment_timing.py"
        (batch / "inputs" / name).unlink()
        manifest = batch / "inputs.json"
        sealed = build.read(manifest)
        del sealed[name]
        manifest.write_text(json.dumps(sealed))
        with self.assertRaisesRegex(ValueError, "frozen replay inputs differ"):
            build.verify_source(batch)

    def test_patch_input_changes_and_extra_executable_fail_closed(self):
        _,batch=self.source_fixture()
        path=batch/"source.patch"
        original=path.read_bytes();path.write_bytes(original+b"corruption")
        with self.assertRaisesRegex(ValueError,"patch changed"):
            build.verify_source(batch)
        path.write_bytes(original)
        oracle=batch/"inputs/experiments/e02-authorization/oracle.py"
        original=oracle.read_bytes();oracle.write_bytes(original+b"\n# changed\n")
        with self.assertRaisesRegex(ValueError,"inventory changed"):
            build.verify_source(batch)
        oracle.write_bytes(original)
        (oracle.parent/"shadow.py").write_text("raise RuntimeError('not frozen')\n")
        with self.assertRaisesRegex(ValueError,"inventory changed"):
            build.verify_source(batch)

    def test_new_batch_binds_executable_contract_without_a_readme(self):
        root,batch=self.source_fixture()
        self.assertFalse((root/'experiments/e02-authorization/README.md').exists())
        source = build.verify_source(batch)
        receipt = batch / 'design/E02-identity.json'
        identity = build.read(receipt)
        self.assertEqual(identity['semantic_sha256'], build.DESIGN_CONTRACT_SHA256)
        self.assertEqual(identity['protocol_sha256'], source['files']['experiments/e02-authorization/design-source.json'])
        identity['protocol_sha256'] = '0'*64
        receipt.write_text(json.dumps(identity))
        with self.assertRaisesRegex(ValueError, 'protocol identity'):
            build.verify_source(batch)
        bad=self.directory/'bad';bad.mkdir()
        with patch.object(build,'semantic_identity',return_value='0'*64):
            with self.assertRaisesRegex(ValueError,'semantic contract'):build.prepare_source(root,bad)
    def artifact_fixture(self,directory,inputs,tools,layout):
        for name in ("driver","kernel.elf","kernel-symbols.txt","workload.bpa",
                     "policy-0.elf","policy-1.elf","policy-2.elf","policy-3.elf"):
            (directory/name).write_bytes(("synthetic "+name).encode())
        (directory/"driver").chmod(0o755)
        build.dump(directory/"toolchains.json",tools)
        build.dump(directory/"commands.json",dict(commands=[dict(argv=["synthetic-build"])]))
        build.dump(directory/"manifest.json",dict(recipe=build.RECIPE,
                   cache_key=build.cache_key(build.RECIPE,inputs,build.tool_identity(tools),TEST_OPTIONS,layout),
                   contract=build.CONTRACT,suite=7,inputs=inputs,source_layout=layout,tools=build.tool_identity(tools),options=TEST_OPTIONS,
                   protocol_adapter=build.protocol_identity(TEST_OPTIONS),
                   files={p.name:build.sha(p) for p in directory.iterdir()}))

    def test_legacy_broad_inventory_imports_without_building_or_rewriting_original(self):
        from compile_policy import importer, metadata
        files={'kernel/src/lib.rs':'a'*64,'kernel/README.md':'b'*64,
               'experiments/e02-authorization/build.py':'c'*64,'scripts/tests/check.py':'d'*64}
        old_inputs=build.historical_inputs(files)
        layouts={n:dict(mode='100644',target=None) for n in files}
        tools=dict(toolchains={},linker={})
        old=self.directory/'cache/old';old.mkdir(parents=True)
        self.artifact_fixture(old,old_inputs,tools,layouts)
        original={p.name:p.read_bytes() for p in old.iterdir()}
        current=dict(files,**{'kernel/README.md':'e'*64,'experiments/e02-authorization/build.py':'f'*64})
        inputs=build.compilation_inputs(current);layout={n:layouts[n] for n in inputs}
        self.assertEqual(set(inputs),{'kernel/src/lib.rs'})
        key=build.cache_key(build.RECIPE,inputs,build.tool_identity(tools),TEST_OPTIONS,layout)
        cache=old.parent/key
        restore=importer(cache,build.check_cache,inputs,layout,build.tool_identity(tools),TEST_OPTIONS,
            metadata(inputs,build.historical_inputs(current)),layout_field='source_layout',
            update=lambda row:row.update(cache_key=key,options=TEST_OPTIONS,protocol_adapter=build.protocol_identity(TEST_OPTIONS)))
        with build.artifact_cache(cache,lambda p:build.validate_cache(p,inputs,tools,layout,TEST_OPTIONS),reuse=restore) as (_,hit):
            self.assertTrue(hit,'migration must not request a compiler')
        self.assertEqual(original,{p.name:p.read_bytes() for p in old.iterdir()})
        self.assertEqual((cache/'driver').read_bytes(),(old/'driver').read_bytes())
        self.assertIn('compiler_reuse_origin',build.check_cache(cache))
        (cache/'driver').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError,'cache changed'):build.check_cache(cache)

    def test_cache_hit_batches_are_independent_of_cache_and_prior_batch(self):
        files={"kernel/src/lib.rs":"a"*64}
        inputs=build.compilation_inputs(files)
        layout={n:dict(mode="100644",target=None) for n in files}
        tools=dict(toolchains={"host":dict(config=dict(path="/checkout/config",sha256="identity"))},linker=dict(sha256="linker"))
        cache=self.directory/"cache"
        compiled=0
        for index in range(2):
            with build.artifact_cache(cache,lambda p:build.validate_cache(p,inputs,tools,layout,TEST_OPTIONS)) as (directory,hit):
                if not hit:
                    compiled+=1
                    self.artifact_fixture(directory,inputs,tools,layout)
            batch=self.directory/f"batch-{index}"
            batch.mkdir()
            build.dump(batch/"source.json",dict(files=files,layout=layout))
            build.dump(batch/"build-options.json",TEST_OPTIONS)
            build.bind_artifacts(batch,cache,hit)
            self.assertEqual(build.read(batch/"artifacts.json")["cache_hit"],bool(index))
            self.assertFalse((batch/"raw").exists(),"artifact reuse must not create transaction evidence")
        self.assertEqual(compiled,1)
        shutil.rmtree(cache)
        shutil.rmtree(self.directory/"batch-0")
        artifacts,_=build.verify_artifacts(batch)
        self.assertEqual(artifacts,batch/"artifacts")
        provenance=build.read(batch/"source.json")
        changed=copy.deepcopy(provenance)
        changed["layout"]["kernel/src/lib.rs"]["mode"]="100755"
        (batch/"source.json").write_text(json.dumps(changed))
        with self.assertRaisesRegex(ValueError,"inputs/toolchain/options changed"):
            build.verify_artifacts(batch)
        (batch/"source.json").write_text(json.dumps(provenance))
        (artifacts/"driver").write_text("corrupted")
        with self.assertRaisesRegex(ValueError,"cache changed"):
            build.verify_artifacts(batch)

    def test_same_bytes_nonexecutable_driver_rejected_in_cache_and_batch(self):
        inputs={"kernel/src/lib.rs":"a"*64}
        layout={n:dict(mode="100644",target=None) for n in inputs}
        tools=dict(toolchains={},linker=dict(sha256="tool"))
        cache=self.directory/"cache";cache.mkdir()
        self.artifact_fixture(cache,inputs,tools,layout)
        batch=self.directory/"batch";batch.mkdir()
        build.dump(batch/"source.json",dict(files=inputs,layout=layout))
        build.dump(batch/"build-options.json",TEST_OPTIONS)
        build.bind_artifacts(batch,cache,False)
        for driver in (cache/"driver",batch/"artifacts/driver"):
            checksum=build.sha(driver)
            driver.chmod(0o644)
            self.assertEqual(build.sha(driver),checksum)
        with patch.dict(os.environ, TXPLANE_ARTIFACT_POLICY='reuse-only'), self.assertRaisesRegex(ValueError,"driver is not executable"):
            with build.artifact_cache(cache,lambda p:build.validate_cache(p,inputs,tools,layout,TEST_OPTIONS)):
                self.fail("non-executable driver became a cache hit")
        with self.assertRaisesRegex(ValueError,"driver is not executable"):
            build.verify_artifacts(batch)

    def test_acceptance_footprint_ignores_own_reports_but_detects_source_side_outputs(self):
        path=ROOT/"experiments/support/runner/tests/check_build_storage.py"
        spec=importlib.util.spec_from_file_location("storage_acceptance_harness",path)
        harness=importlib.util.module_from_spec(spec);spec.loader.exec_module(harness)
        root=self.directory/"footprint";root.mkdir()
        results=root/"experiments/results";results.mkdir(parents=True)
        (root/"target").mkdir()
        (root/"sdk-and-tools").mkdir()
        with patch.object(harness,"ROOT",root),patch.object(harness,"RESULTS",results):
            before=harness.footprint()
            report=results/"validation/reports";report.mkdir(parents=True)
            (report/"acceptance.json").write_text("report keeps changing")
            (root/"target/opt004-performance.lock").write_text("")
            self.assertEqual(harness.footprint(),before)
            generated=root/"sdk-and-tools/crates/txplane-runtime/out/package.abi"
            generated.parent.mkdir(parents=True);generated.write_text("unexpected output")
            (root/".cargo").mkdir()
            after=harness.footprint()
            self.assertIn(generated.relative_to(root).as_posix(),after.keys()-before.keys())
            self.assertIn(".cargo",after.keys()-before.keys())

    def test_cache_key_covers_templates_tools_and_build_options(self):
        template="contract-examples/txplane_foundation_acceptance/.cargo/config.toml"
        files={template:"a"*64,"experiments/e02-authorization/oracle.py":"b"*64}
        inputs=build.compilation_inputs(files)
        self.assertEqual(set(inputs),{template})
        self.assertNotIn(template,build.compilation_inputs(files,legacy=True))
        tools=dict(toolchains={},linker=dict(sha256="first"))
        original=build.cache_key(build.RECIPE,inputs,build.tool_identity(tools),build.OPTIONS)
        self.assertNotEqual(original,build.cache_key(build.RECIPE,{template:"c"*64},build.tool_identity(tools),build.OPTIONS))
        changed=copy.deepcopy(tools);changed["linker"]["sha256"]="second"
        self.assertNotEqual(original,build.cache_key(build.RECIPE,inputs,build.tool_identity(changed),build.OPTIONS))
        self.assertNotEqual(original,build.cache_key(build.RECIPE,inputs,build.tool_identity(tools),{**build.OPTIONS,"profile":"debug"}))

    def test_configuration_capacity_cannot_reuse_or_relabel_artifact_cache(self):
        inputs={"kernel/src/lib.rs":"a"*64}
        layout={n:dict(mode="100644",target=None) for n in inputs}
        tools=dict(toolchains={},linker=dict(sha256="tool"))
        cache=self.directory/"cache";cache.mkdir()
        self.artifact_fixture(cache,inputs,tools,layout)
        changed=copy.deepcopy(TEST_OPTIONS)
        changed["configuration"]["projections"]["abi"]["protocol.objects.grant_history_rows"]=48
        with self.assertRaisesRegex(ValueError,"inputs/toolchain/options changed"):
            build.validate_cache(cache,inputs,tools,layout,changed)
        manifest=build.read(cache/"manifest.json")
        manifest["protocol_adapter"]=build.protocol_identity(changed)
        (cache/"manifest.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError,"protocol adapter"):
            build.validate_cache(cache,inputs,tools,layout,TEST_OPTIONS)


if __name__=="__main__":
    unittest.main()
