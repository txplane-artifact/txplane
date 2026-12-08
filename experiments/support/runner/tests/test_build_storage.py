"""Small real Git/file fixtures for storage invariants; no VM verdicts are cached."""
import io
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import build_storage as storage
from acceptance_reuse import _git_source, snapshot
from workspace_paths import experiment_status
import real_build
import real_evidence


def write_json(path,value):
    path.write_text(json.dumps(value,sort_keys=True)+"\n")


class StorageTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base=Path(temporary.name)

    def git(self,root,*args):
        return subprocess.check_output(["git","-C",str(root),*args],stderr=subprocess.STDOUT)

    def commit(self,root):
        self.git(root,"add","--all")
        self.git(root,"-c","user.name=Storage test","-c","user.email=test@invalid","commit","-qm","fixture")

    def repository(self):
        root=self.base/"repository"
        root.mkdir();self.git(root,"init","-q")
        (root/"main.rs").write_text("fn main() {}\n")
        self.commit(root)
        return root

    def test_binary_patch_replays_all_working_tree_states_without_index_mutation(self):
        root=self.repository()
        (root/"staged.txt").write_text("base\n")
        (root/"removed.txt").write_text("remove me\n")
        (root/"renamed.txt").write_text("rename me\n")
        (root/"binary.bin").write_bytes(b"initial\0binary\xff")
        (root/"script.sh").write_text("#!/bin/sh\ntrue\n")
        (root/"link").symlink_to("staged.txt")
        (root/".gitignore").write_text("*.ignored\n")
        prebuilt=root/"sdk-and-tools/prebuilt-tools/stage1/payload"
        prebuilt.parent.mkdir(parents=True);prebuilt.write_text("excluded prebuilt\n")
        self.commit(root)
        baseline=self.git(root,"archive","HEAD")
        (root/"staged.txt").write_text("staged\n")
        self.git(root,"add","staged.txt")
        (root/"staged.txt").write_text("staged plus unstaged\n")
        (root/"binary.bin").write_bytes(b"changed\0binary\x80\xff")
        (root/"removed.txt").unlink()
        self.git(root,"mv","renamed.txt","renamed-final.txt")
        (root/"untracked file.txt").write_text("new untracked input\n")
        (root/"new-link").symlink_to("untracked file.txt")
        (root/"link").unlink();(root/"link").symlink_to("binary.bin")
        (root/"script.sh").chmod(0o755)
        (root/"irrelevant.ignored").write_text("not a source input\n")
        prebuilt.write_text("changed excluded payload\n")
        before_status=self.git(root,"status","--porcelain=v1","-z")
        before_index=storage._sha(root/".git/index")
        destination=self.base/"evidence"
        provenance=storage.record_source(root,destination)
        self.assertTrue(provenance["dirty"])
        self.assertEqual(storage._sha(root/".git/index"),before_index)
        self.assertEqual(self.git(root,"status","--porcelain=v1","-z"),before_status)
        self.assertNotIn("irrelevant.ignored",provenance["files"])
        self.assertNotIn(str(prebuilt.relative_to(root)),provenance["files"])
        replay=self.base/"replay";replay.mkdir()
        with tarfile.open(fileobj=io.BytesIO(baseline)) as archive:
            # This archive was generated above solely from this test fixture.
            archive.extractall(replay)
        self.git(replay,"init","-q");self.commit(replay)
        self.git(replay,"apply","--binary",str(destination/"source.patch"))
        self.assertEqual(storage.source_identity(replay),provenance["files"])
        self.assertEqual(storage.source_layout(replay),provenance["layout"])
        self.assertTrue((replay/"new-link").is_symlink())
        self.assertEqual((replay/"link").readlink(),Path("binary.bin"))
        self.assertTrue((replay / "script.sh").stat().st_mode & stat.S_IXUSR)
        shutil.rmtree(root)
        self.assertEqual(storage.verify_provenance(destination),provenance)

    def test_generated_outputs_do_not_change_source_identity_in_a_fresh_clone(self):
        import main as runner

        root = self.repository()
        with patch.object(runner, "ROOT", root):
            before = runner.source_identity()
            source_files = storage.source_identity(root)
            for name in ("target/tools/rustup/settings.toml", "contract-examples/demo/target/debug/build.o",
                         "contract-examples/demo/modules/fib/target-gen-meta/meta",
                         "contract-examples/demo/modules/fib/deps/0x1/abi.json",
                         "scripts/build_tools/__pycache__/config.cpython-312.pyc"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"generated")
            self.assertEqual(runner.source_identity(), before)
            self.assertEqual(storage.source_identity(root), source_files)
            source = root / "contract-examples/demo/modules/fib/deps/new input.rs"
            source.write_text("first")
            added = runner.source_identity()
            self.assertTrue(added["dirty"])
            source.write_text("second")
            self.assertNotEqual(runner.source_identity()["untracked_sha256"], added["untracked_sha256"])
            self.assertIn(str(source.relative_to(root)), storage.source_identity(root))

            self.git(root, "add", "-f", "target/tools/rustup/settings.toml")
            self.assertIn(b"A  target/tools/rustup/settings.toml", experiment_status(root, nul=True))

    def test_contract_output_lifecycle_preserves_clean_source_evidence(self):
        import main as runner

        root = self.repository()
        names = ("contract-examples/demo/out/demo.bpa",
                 "contract-examples/demo/out/demo.bpa.provenance.json",
                 "contract-examples/demo/modules/fib/out/.cargo/libfib.so",
                 "contract-examples/demo/modules/fib/out/fib.so",
                 "contract-examples/demo/modules/fib/out/package.abi",
                 "contract-examples/demo/modules/fib/out/txplane-depend-compile.toml",
                 "contract-examples/demo/.make/module-deps.modules_fib.mk")
        with patch.object(runner, "ROOT", root):
            identity = runner.source_identity()
            source = snapshot(root)
            for index, version in enumerate((b"first build", b"rebuilt artifacts", None)):
                with self.subTest(version=version):
                    for name in names:
                        path = root / name
                        if version is None:
                            path.unlink()
                        else:
                            path.parent.mkdir(parents=True, exist_ok=True)
                            path.write_bytes(version)
                    self.assertEqual(experiment_status(root), b"")
                    self.assertEqual(experiment_status(root, nul=True), b"")
                    self.assertEqual(runner.source_identity(), identity)
                    self.assertEqual(snapshot(root), source)
                    destination = self.base / f"evidence-{index}"
                    recorded = storage.record_source(root, destination)
                    self.assertFalse(recorded["dirty"])
                    self.assertEqual(recorded["files"], source["files"])
                    self.assertEqual((destination / "source.patch").read_bytes(), b"")

    def test_contract_output_rules_keep_new_sources_and_other_paths_visible(self):
        import main as runner

        root = self.repository()
        names = ("contract-examples/demo/modules/fib/src/new.rs",
                 "contract-examples/demo/modules/fib/Cargo.toml",
                 "contract-examples/demo/.make/manual.mk",
                 "contract-examples/demo/.make/module-deps.mk",
                 "contract-examples/demo/fixtures/out/input.rs",
                 "other/out/input.rs",
                 "other/.make/module-deps.modules_fib.mk")
        with patch.object(runner, "ROOT", root):
            for name in names:
                with self.subTest(name=name):
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("first source\n")
                    self.assertIn(b"?? " + os.fsencode(name) + b"\0", experiment_status(root, nul=True))
                    before = runner.source_identity()
                    self.assertTrue(before["dirty"])
                    path.write_text("changed source\n")
                    self.assertNotEqual(runner.source_identity()["untracked_sha256"], before["untracked_sha256"])
                    with self.assertRaisesRegex(ValueError, "clean"):
                        snapshot(root)
                    path.unlink()
            self.assertFalse(experiment_status(root))

    def test_tracked_files_in_contract_output_paths_remain_protected(self):
        import main as runner

        root = self.repository()
        names = ("contract-examples/demo/out/input.abi",
                 "contract-examples/demo/modules/fib/out/input.rs",
                 "contract-examples/demo/.make/module-deps.modules_fib.mk")
        for name in names:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("base\n")
        self.assertFalse(experiment_status(root))
        with patch.object(runner, "ROOT", root):
            def check_status(prefix):
                status = experiment_status(root, nul=True)
                for name in names:
                    self.assertIn(prefix + os.fsencode(name) + b"\0", status)
                self.assertTrue(runner.source_identity()["dirty"])
                with self.assertRaisesRegex(ValueError, "clean"):
                    snapshot(root)

            self.git(root, "add", "--", *names)
            check_status(b"A  ")
            self.commit(root)
            self.assertFalse(experiment_status(root))
            for name in names:
                (root / name).write_text("changed\n")
            check_status(b" M ")
            self.git(root, "add", "--", *names)
            check_status(b"M  ")
            for name in names:
                (root / name).unlink()
            check_status(b"MD ")
            self.git(root, "add", "--", *names)
            check_status(b"D  ")

    def test_hidden_index_edits_cannot_be_recorded_as_clean(self):
        root = self.repository()
        path = root / 'main.rs'
        path.write_text('one')
        self.commit(root)
        for flag in ('assume-unchanged', 'skip-worktree'):
            self.git(root, 'update-index', '--' + flag, 'main.rs')
            self.assertFalse(experiment_status(root))
            path.write_text('two')
            with self.assertRaisesRegex(ValueError, 'hidden index flags'):
                storage.record_source(root, self.base / flag)
            with self.assertRaisesRegex(ValueError, 'hidden index flags'):
                snapshot(root)
            self.git(root, 'update-index', '--no-' + flag, 'main.rs')
            path.write_text('one')

    def test_clean_inventory_does_not_enter_binary_diff_arguments(self):
        root = self.repository()
        (root/'edited.rs').write_text('one\n')
        self.commit(root)
        (root/'edited.rs').write_text('two\n')
        with patch.object(storage.subprocess, 'check_output', wraps=subprocess.check_output) as capture:
            storage.record_source(root, self.base/'evidence')
        binary_diff = [call.args[0] for call in capture.call_args_list if '--binary' in call.args[0]]
        self.assertEqual(len(binary_diff), 1)
        self.assertEqual(binary_diff[0][binary_diff[0].index('--') + 1:], ['edited.rs'])

    def test_release_edits_preserve_committed_receipt_and_leave_index_intact(self):
        root = self.repository()
        ignore = root / "experiments/publication/.gitignore"
        exceptions = root / "release/content-exceptions.tsv"
        for path in (ignore, exceptions):
            path.parent.mkdir(parents=True)
            path.write_text("# baseline\n")
        self.commit(root)
        baseline = snapshot(root)
        self.assertEqual(baseline, _git_source(str(root), baseline["base_commit"]))
        ignore.write_text("# staged\n")
        self.git(root, "add", str(ignore))
        ignore.write_text("# staged and unstaged\n")
        exceptions.unlink()
        index = self.git(root, "diff", "--cached", "--binary")
        self.assertEqual(experiment_status(root), b"")
        receipt = storage.record_source(root, self.base / "clean")
        self.assertFalse(receipt["dirty"])
        self.assertEqual((self.base / "clean/source.patch").read_bytes(), b"")
        self.assertEqual(snapshot(root), baseline)
        self.assertEqual(receipt["files"], baseline["files"])
        self.assertEqual(receipt["layout"], baseline["layout"])
        self.assertEqual(self.git(root, "diff", "--cached", "--binary"), index)

        self.git(root, "mv", "main.rs", "release/README.md")
        self.assertIn(b"D  main.rs\0", experiment_status(root, nul=True))
        mixed = storage.record_source(root, self.base / "mixed")
        self.assertTrue(mixed["dirty"])
        patch = (self.base / "mixed/source.patch").read_bytes()
        self.assertIn(b"main.rs", patch)
        self.assertNotIn(b"release/README.md", patch)
        with self.assertRaisesRegex(ValueError, "clean"):
            snapshot(root)

        exceptions.mkdir()
        (exceptions / "new input.rs").write_text("new source\n")
        self.assertIn(b"release/content-exceptions.tsv/new input.rs", experiment_status(root, nul=True))
        with self.assertRaisesRegex(ValueError, "conflicts"):
            storage.record_source(root, self.base / "conflict")

    def test_rename_from_maintenance_to_experiment_is_dirty(self):
        root = self.repository()
        notices = root / "release/content-exceptions.tsv"
        notices.parent.mkdir()
        notices.write_text("fixture\n")
        self.commit(root)
        (root / "sdk-and-tools/prebuilt-tools").mkdir(parents=True)
        self.git(root, "mv", str(notices), "sdk-and-tools/prebuilt-tools/toolchain-notices.json")
        status = experiment_status(root, nul=True)
        self.assertIn(b"sdk-and-tools/prebuilt-tools/toolchain-notices.json\0", status)
        self.assertNotIn(b"content-exceptions.tsv", status)

    def test_staging_new_sources_and_renames_preserves_snapshot_identity(self):
        root=self.repository()
        (root/'main.rs').rename(root/'renamed.rs')
        (root/'new.rs').write_text('pub fn new_source() {}\n')
        (root/'new-link').symlink_to('new.rs')
        first=self.base/'before-staging'
        before=storage.record_source(root,first)
        self.git(root,'add','--all')
        staged_index=storage._sha(root/'.git/index')
        second=self.base/'after-staging'
        after=storage.record_source(root,second)
        self.assertEqual(before,after)
        self.assertEqual((first/'source.patch').read_bytes(),(second/'source.patch').read_bytes())
        self.assertEqual(storage._sha(root/'.git/index'),staged_index)

    def test_external_source_symlink_rejected(self):
        root=self.repository()
        outside=self.base/"external.rs";outside.write_text("not in repository\n")
        (root/"external.rs").symlink_to(outside)
        with self.assertRaisesRegex(ValueError,"external source symlink"):
            storage.record_source(root,self.base/"evidence")

    def test_layout_accepts_name_iterables_and_retains_committed_maintenance(self):
        root = self.repository()
        maintenance = root / "experiments/publication/.gitignore"
        maintenance.parent.mkdir(parents=True)
        maintenance.write_text("# committed\n")
        (root / "main.rs").chmod(0o755)
        (root / "alias.rs").symlink_to("main.rs")
        self.commit(root)
        files = storage.source_identity(root)
        expected = storage.source_layout(root, files)
        maintenance.unlink()
        for names in (set(files), list(files), iter(files), files.keys()):
            with self.subTest(container=type(names).__name__):
                self.assertEqual(storage.source_layout(root, names), expected)
        self.assertEqual(expected["main.rs"], {"mode": "100755", "target": None})
        self.assertEqual(expected["alias.rs"], {"mode": "120000", "target": "main.rs"})
        with self.assertRaisesRegex(ValueError, "invalid source layout path"):
            storage.source_layout(root, {"../outside.rs"})

    def test_modes_and_symlink_targets_invalidate_cache_even_when_bytes_match(self):
        root=self.repository()
        script=root/"script.sh";script.write_text("#!/bin/sh\ntrue\n")
        twin=root/"same.sh";twin.write_bytes(script.read_bytes())
        link=root/"link.sh";link.symlink_to("script.sh")
        files=storage.source_identity(root)
        first=storage.source_layout(root,files)
        key=lambda layout:storage.cache_key("fixture",files,{}, {},layout)
        script.chmod(0o755)
        executable=storage.source_layout(root,files)
        self.assertEqual(storage.source_identity(root),files)
        self.assertNotEqual(key(first),key(executable))
        self.assertEqual(executable["script.sh"],{"mode":"100755","target":None})
        link.unlink();link.symlink_to("same.sh")
        retargeted=storage.source_layout(root,files)
        self.assertEqual(storage.source_identity(root),files)
        self.assertNotEqual(key(executable),key(retargeted))
        link.unlink();link.write_bytes(twin.read_bytes())
        regular=storage.source_layout(root,files)
        self.assertEqual(storage.source_identity(root),files)
        self.assertNotEqual(key(retargeted),key(regular))
        source=storage.record_source(root,self.base/"evidence",files)
        self.assertEqual(storage.verify_provenance(self.base/"evidence"),source)
        source["layout"].pop("script.sh")
        write_json(self.base/"evidence/source.json",source)
        with self.assertRaisesRegex(ValueError,"layout inventory"):
            storage.verify_provenance(self.base/"evidence")

    def test_source_directory_links_and_dangling_links_cannot_escape_inventory(self):
        root=self.repository()
        directory=root/"modules";directory.mkdir()
        (directory/"lib.rs").write_text("pub fn active() {}\n")
        link=root/"selected";link.symlink_to("modules",target_is_directory=True)
        with self.assertRaisesRegex(ValueError,"source symlink must name an existing file"):
            storage.source_identity(root)
        link.unlink();link.symlink_to("missing.rs")
        with self.assertRaisesRegex(ValueError,"source symlink must name an existing file"):
            storage.source_identity(root)

    def test_cache_never_publishes_interruption_or_incomplete_or_corrupt_entry(self):
        cache=self.base/"cache"/"key"
        def validate(directory):
            record=json.loads((directory/"manifest.json").read_text())
            actual={p.name:storage._sha(p) for p in directory.iterdir() if p.name!="manifest.json"}
            if actual!=record:
                raise ValueError("corrupt cache")
        with self.assertRaisesRegex(RuntimeError,"interrupted"):
            with storage.artifact_cache(cache,validate) as (stage,hit):
                self.assertFalse(hit)
                (stage/"driver").write_text("partial")
                raise RuntimeError("interrupted")
        self.assertFalse(cache.exists())
        with self.assertRaises(FileNotFoundError):
            with storage.artifact_cache(cache,validate) as (stage,hit):
                (stage/"driver").write_text("missing manifest")
        self.assertFalse(cache.exists())
        with storage.artifact_cache(cache,validate) as (stage,hit):
            self.assertFalse(hit)
            (stage/"driver").write_text("complete artifact")
            write_json(stage/"manifest.json",{"driver":storage._sha(stage/"driver")})
        with storage.artifact_cache(cache,validate) as (stage,hit):
            self.assertTrue(hit);self.assertEqual(stage,cache)
        (cache/"driver").write_text("changed")
        with patch.dict(os.environ, TXPLANE_ARTIFACT_POLICY='reuse-only'):
            with self.assertRaisesRegex(ValueError, "corrupt cache"):
                with storage.artifact_cache(cache, validate):
                    self.fail("invalid artifact used during measurement")
        with storage.artifact_cache(cache, validate) as (stage, hit):
            self.assertFalse(hit)
            (stage/"driver").write_text("rebuilt")
            write_json(stage/"manifest.json", {"driver": storage._sha(stage/"driver")})
        validate(cache)
        self.assertEqual(len(list(cache.parent.glob("." + cache.name + ".invalid-*"))), 1)

    def test_cache_key_covers_source_toolchain_options_and_ignores_checkout_location(self):
        tools={"toolchains":{"host":{"config":{"path":"/a/config","sha256":"config"},"rustc":{"sha256":"rustc"}}},"linker":{"sha256":"lld"}}
        identity=storage.tool_identity(tools)
        original=storage.cache_key("recipe",{"src":"first"},identity,{"profile":"release"})
        tools["toolchains"]["host"]["config"]["path"]="/b/config"
        self.assertEqual(original,storage.cache_key("recipe",{"src":"first"},storage.tool_identity(tools),{"profile":"release"}))
        self.assertNotEqual(original,storage.cache_key("recipe",{"src":"second"},identity,{"profile":"release"}))
        tools["toolchains"]["host"]["rustc"]["sha256"]="new-rustc"
        self.assertNotEqual(original,storage.cache_key("recipe",{"src":"first"},storage.tool_identity(tools),{"profile":"release"}))
        self.assertNotEqual(original,storage.cache_key("recipe",{"src":"first"},identity,{"profile":"debug"}))

    def test_supplemental_tool_identity_records_absence_symlink_and_strict_bytes(self):
        path=Path(__file__).resolve().parents[4]/"scripts/build_tools/check-build-toolchains.py"
        spec=importlib.util.spec_from_file_location("storage_test_toolchains",path)
        checker=importlib.util.module_from_spec(spec);spec.loader.exec_module(checker)
        self.assertEqual(checker.binary_identity(None),{"present":False})
        binary=self.base/"binary"
        missing=checker.binary_identity(binary)
        self.assertFalse(missing["present"])
        binary.write_bytes(b"first tool")
        link=self.base/"llvm-nm";link.symlink_to(binary)
        with patch.dict(os.environ,{"TXPLANE_STRICT_SOURCE":"1"}):
            first=checker.binary_identity(link)
            self.assertTrue(first["present"])
            self.assertEqual(first["path"],str(binary))
            stat=binary.stat()
            binary.write_bytes(b"other tool")
            os.utime(binary,ns=(stat.st_atime_ns,stat.st_mtime_ns))
            second=checker.binary_identity(link)
            self.assertNotEqual(first["sha256"],second["sha256"])
            self.assertNotEqual(storage.cache_key("recipe",{},first,{}),storage.cache_key("recipe",{},second,{}))

    def test_guest_link_inputs_bind_selected_archives_and_compiler_helpers(self):
        path=Path(__file__).resolve().parents[4]/"scripts/build_tools/check-build-toolchains.py"
        spec=importlib.util.spec_from_file_location("storage_guest_toolchains",path)
        checker=importlib.util.module_from_spec(spec);spec.loader.exec_module(checker)
        root=self.base/"toolchain";lib=root/"riscv32-linux-musl/lib";lib.mkdir(parents=True)
        helpers=root/"libexec/gcc/fixture";helpers.mkdir(parents=True)
        selected={"libc.a":lib/"libc.a","libatomic.a":lib/"libatomic.a",
                  "collect2":helpers/"collect2","ld":root/"bin/ld","lto-wrapper":helpers/"lto-wrapper"}
        for item in (*selected.values(),helpers/"liblto_plugin.so"):
            item.parent.mkdir(parents=True,exist_ok=True);item.write_bytes(b"first bytes")
        def lookup(args):
            self.assertIn("-march=rv32im",args)
            self.assertIn("-mabi=ilp32",args)
            self.assertIn(f"--sysroot={root/'riscv32-linux-musl'}",args)
            if args[-1]=="-dumpspecs":return "built-in specs"
            name=args[-1].split("=",1)[1]
            return str(selected.get(name,name))
        with patch.object(checker,"run",side_effect=lookup),patch.dict(os.environ,{"TXPLANE_STRICT_SOURCE":"1"}):
            first=checker.guest_link_inputs(root)
            key=lambda inputs:storage.cache_key("fixture",{},storage.tool_identity({"toolchains":{},"linker":{"guest_inputs":inputs}}),{})
            self.assertFalse(first["specs"]["present"])
            self.assertEqual(first["runtime-libc.a"]["sha256"],first["libc.a"]["sha256"])
            for name,item in {**selected,"liblto_plugin.so":helpers/"liblto_plugin.so"}.items():
                with self.subTest(input=name):
                    stat=item.stat();item.write_bytes(b"other bytes")
                    os.utime(item,ns=(stat.st_atime_ns,stat.st_mtime_ns))
                    self.assertNotEqual(key(first),key(checker.guest_link_inputs(root)))
                    item.unlink()
                    missing=checker.guest_link_inputs(root)
                    self.assertFalse(missing[name]["present"])
                    self.assertNotEqual(key(first),key(missing))
                    item.write_bytes(b"first bytes")

    def test_rust_sysroot_identity_binds_libraries_once_per_installation_and_check(self):
        path=Path(__file__).resolve().parents[4]/"scripts/build_tools/check-build-toolchains.py"
        spec=importlib.util.spec_from_file_location("storage_sysroot_toolchains",path)
        checker=importlib.util.module_from_spec(spec);spec.loader.exec_module(checker)
        root=self.base/"rust";(root/"bin").mkdir(parents=True);(root/"lib").mkdir()
        (root/"bin/rustc").write_bytes(b"compiler")
        library=root/"lib/libstd.rlib";library.write_bytes(b"standard library")
        record=lambda:{"rustc":{"path":str(root/"bin/rustc")}}
        with patch.object(checker,"run",return_value=str(root)), \
             patch.object(checker,"tree_identity",wraps=checker.tree_identity) as scan, \
             patch.dict(os.environ,{"TXPLANE_STRICT_SOURCE":"1"}):
            identities={};kernel=record();sdk=record()
            checker.rust_sysroot_identity(kernel,identities)
            checker.rust_sysroot_identity(sdk,identities)
            self.assertEqual(scan.call_count,1)
            self.assertEqual(kernel["tree"],sdk["tree"])
            stat=library.stat();library.write_bytes(b"modified library")
            os.utime(library,ns=(stat.st_atime_ns,stat.st_mtime_ns))
            changed=record();checker.rust_sysroot_identity(changed,{})
            self.assertNotEqual(changed["tree"],kernel["tree"])
            library.unlink();missing=record();checker.rust_sysroot_identity(missing,{})
            self.assertNotEqual(missing["tree"],changed["tree"])

    def test_e01_local_build_provenance_survives_cache_and_old_batch_removal(self):
        root=self.repository();files=storage.source_identity(root)
        inputs=real_build.legacy_compilation_inputs(files)
        layout={name:entry for name,entry in storage.source_layout(root,files).items() if name in inputs}
        tools={"toolchains":{},"linker":{"sha256":"fixture"}}
        key=storage.cache_key(real_build.RECIPE,inputs,storage.tool_identity(tools),real_build.OPTIONS,layout)
        cache=self.base/"build-cache";cache.mkdir()
        for name in (*real_build.PRODUCTS,"build-0.log","build-0.stderr"):
            (cache/name).write_text("synthetic fixture: "+name)
        (cache/"driver").chmod(0o755)
        origin=dict(recipe=real_build.RECIPE,key=key,inputs=inputs,layout=layout,tools=storage.tool_identity(tools),
                    options=real_build.OPTIONS,commands=[dict(argv=["fixture"],exit_code=0,outcome="finished")],
                    files={p.name:storage._sha(p) for p in cache.iterdir()})
        write_json(cache/"manifest.json",origin)
        self.assertEqual(real_build.check_cache(cache),origin)
        (cache/"driver").chmod(0o644)
        with self.assertRaisesRegex(ValueError,"not executable"):
            real_build.check_cache(cache)
        (cache/"driver").chmod(0o755)
        old=self.base/"old-batch";shutil.copytree(cache,old)
        batch=self.base/"new-batch";batch.mkdir()
        source=storage.record_source(root,batch,files)
        for name in real_build.PRODUCTS:
            shutil.copy2(cache/name,batch/name)
        shutil.copy2(cache/"manifest.json",batch/"build-origin.json")
        (batch/"origin-logs").mkdir()
        for name in ("build-0.log","build-0.stderr"):
            shutil.copy2(cache/name,batch/"origin-logs"/name)
            shutil.copy2(cache/name,batch/name)
        write_json(batch/"toolchains.json",tools)
        (batch/"design").mkdir();(batch/"design/design.md").write_text("frozen design fixture")
        design={"documents":{"design.md":storage._sha(batch/"design/design.md")}}
        write_json(batch/"design/source.json",design)
        manifest=dict(schema_version=2,contract=real_evidence.CONTRACT,suite_id=7,design=design,
                      source_files=files,source_commit=source["base_commit"],compilation_inputs=inputs,
                      recipe=real_build.RECIPE,options=real_build.OPTIONS,cache_key=key,commands=origin["commands"],
                      build_origin={"path":"build-origin.json","sha256":storage._sha(batch/"build-origin.json")},
                      artifacts={str(p.relative_to(batch)):storage._sha(p) for p in batch.rglob("*") if p.is_file()},
                      build_logs={name:storage._sha(batch/name) for name in ("build-0.log","build-0.stderr")})
        write_json(batch/"manifest.json",manifest)
        shutil.rmtree(cache);shutil.rmtree(old);shutil.rmtree(root)
        config={"real":{"artifacts":str(batch),"artifact_manifest_sha256":storage._sha(batch/"manifest.json")}}
        self.assertEqual(real_evidence.check_artifacts(config),(batch,manifest))
        original_source=(batch/"source.json").read_bytes()
        mismatched=json.loads(original_source)
        mismatched["files"]["main.rs"]="0"*64
        write_json(batch/"source.json",mismatched)
        manifest["source_files"]=mismatched["files"]
        manifest["artifacts"]["source.json"]=storage._sha(batch/"source.json")
        write_json(batch/"manifest.json",manifest)
        config["real"]["artifact_manifest_sha256"]=storage._sha(batch/"manifest.json")
        with self.assertRaisesRegex(ValueError,"compiled inputs differ"):
            real_evidence.check_artifacts(config)
        (batch/"source.json").write_bytes(original_source)
        manifest["source_files"]=source["files"]
        manifest["artifacts"]["source.json"]=storage._sha(batch/"source.json")
        (batch/"origin-logs/build-0.log").write_text("changed origin log")
        manifest["artifacts"]["origin-logs/build-0.log"]=storage._sha(batch/"origin-logs/build-0.log")
        write_json(batch/"manifest.json",manifest)
        config["real"]["artifact_manifest_sha256"]=storage._sha(batch/"manifest.json")
        with self.assertRaisesRegex(ValueError,"original build log changed"):
            real_evidence.check_artifacts(config)


if __name__=="__main__":
    unittest.main()
