"""Test Guest cache dependencies, content verification and failure isolation without compiling contracts. Run: python3 -B scripts/tests/test_quick_perf_guest_cache.py."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "experiments/support/runner")]
from performance import quick_perf_guest_cache as cache
from t6_scan import encoded, read, require, sha
CHECK_HANDOFF = cache.check_handoff


class GuestCacheTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "checkout"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.put("Cargo.toml", "[workspace]\nmembers=[]\n")
        self.put("Cargo.lock", "root-lock")
        self.put("common/abi/Cargo.toml", '[package]\nname="guest-abi"\nversion="0.1.0"\n')
        self.put("common/abi/src/lib.rs", "pub struct Abi;")
        for contract in {name for names in cache.CONTRACTS.values() for name in names}:
            prefix = "contract-examples/" + contract
            self.put(prefix + "/Cargo.toml", '[workspace]\nmembers=["modules/bench"]\n')
            self.put(prefix + "/modules/bench/Cargo.toml", '[package]\nname="bench"\nversion="0.1.0"\n'
                     '[dependencies]\nabi={path="../../../../common/abi"}\n')
            self.put(prefix + "/modules/bench/src/lib.rs", "fn guest() {}")
            self.put(prefix + "/makefile", "all: build\n")
        for name in cache.RECIPES:
            self.put(name, "fixture recipe " + name)
        self.put("sdk-and-tools/crates/runtime/src/lib.rs", "pub struct Runtime;")
        self.put("experiments/support/runner/fixture.py", "frozen recipe")
        self.put("chain/txplane-chain/src/lib.rs", "fn chain() {}")
        self.put("vm/riscv32_vm/src/lib.rs", "fn unrelated_host_loop() {}")
        self.report = {"status": "PASS", "toolchains": {"host": {"rustc": "host1"},
                       "kernel": {"rustc": "kernel1"}}, "linker": {}}
        self.context = SimpleNamespace(root=self.root, store=Path(temporary.name) / "cache/artifacts/v2",
                                       report=deepcopy(self.report), memory_backend="software-mmu")
        self.profile = {"name": "quick", "repetitions": 3, "warmup": 0, "seeds": [7]}
        self.kernel = self.put("target/fixture/kernel.elf", "kernel")
        self.tools = [self.put("target/fixture/" + name, name) for name in ("packer", "metadata", "security")]
        self.produced = 0
        original_output = subprocess.check_output

        def output(argv, **kwargs):
            return "fixture-commit\n" if argv[-2:] == ["rev-parse", "HEAD"] else original_output(argv, **kwargs)

        for item in (patch.object(cache, "compile_inputs", side_effect=self.sdk_inputs),
                     patch.object(cache, "check_handoff", side_effect=self.check_handoff),
                     patch.object(cache, "_expected_plan", side_effect=lambda root, batch, profile: self.plan(batch, profile)),
                     patch.object(subprocess, "check_output", side_effect=output)):
            item.start()
            self.addCleanup(item.stop)

    def put(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
        return path

    def sdk_inputs(self, root):
        name = "sdk-and-tools/crates/runtime/src/lib.rs"
        return {name: sha((root / name).read_bytes())}

    @staticmethod
    def plan(batch, profile):
        return {"schema": "fixture." + batch, "profile": deepcopy(profile)}

    def produce(self, destination, batch="business", profile=None):
        self.produced += 1
        destination.mkdir(parents=True)
        contents = {"kernel.elf": self.kernel.read_bytes(), "payload.bpa": b"guest-payload",
                    "plan.json": encoded(self.plan(batch, self.profile if profile is None else profile))}
        files = {}
        for name, data in contents.items():
            (destination / name).write_bytes(data)
            files[name] = {"sha256": sha(data), "size": len(data)}
        (destination / "manifest.json").write_bytes(encoded({"files": files}))

    def check_handoff(self, batch, destination):
        manifest = read(destination / "manifest.json")
        for name, item in manifest["files"].items():
            data = (destination / name).read_bytes()
            require(item == {"sha256": sha(data), "size": len(data)}, "fixture snapshot changed")
        return manifest

    def identity(self, batch="business", **kwargs):
        return cache.guest_identity(self.context, batch, self.profile, self.kernel, *self.tools, **kwargs)

    def acquire(self, **kwargs):
        return cache.acquire_guest(self.context, "business", self.profile, self.kernel, *self.tools,
                                   kwargs.pop("produce", self.produce), **kwargs)

    def test_backends_share_same_immutable_guest(self):
        first, first_record = self.acquire()
        self.context.memory_backend = "host-mmu"
        second, second_record = self.acquire(no_build=True)
        self.assertEqual(first, second)
        self.assertEqual(self.produced, 1)
        self.assertFalse(first_record["hit"])
        self.assertTrue(second_record["hit"])
        self.assertEqual(second_record["path"], str(second))
        self.assertEqual(first.parent.parent, self.context.store / "guest-handoff")

    def test_unrelated_chain_and_vm_changes_do_not_invalidate(self):
        before = self.identity()[0]
        self.put("chain/txplane-chain/src/lib.rs", "fn chain_changed() {}")
        self.put("vm/riscv32_vm/src/lib.rs", "fn unrelated_host_changed() {}")
        self.assertEqual(before, self.identity()[0])

    def test_guest_dependency_vm_source_is_not_excluded(self):
        self.put("vm/needed/Cargo.toml", '[package]\nname="needed"\nversion="0.1.0"\n')
        path = self.put("vm/needed/src/lib.rs", "fn needed() {}")
        manifest = self.root / "contract-examples/txplane_perf_business/modules/bench/Cargo.toml"
        manifest.write_text(manifest.read_text() + 'needed={path="../../../../vm/needed"}\n')
        before, inputs = self.identity()
        self.assertIn("vm/needed/src/lib.rs", inputs["files"])
        path.write_text("fn changed_needed() {}")
        self.assertNotEqual(before, self.identity()[0])

    def test_actual_inputs_change_keys(self):
        changes = [(self.root / "contract-examples/txplane_perf_business/modules/bench/src/lib.rs", "fn new_guest() {}"),
                   (self.root / "common/abi/src/lib.rs", "pub struct NewAbi;"),
                   (self.root / "sdk-and-tools/crates/runtime/src/lib.rs", "new SDK"),
                   (self.root / "scripts/performance/quick_perf_preparation.py", "new recipe"),
                   (self.kernel, "new kernel"), (self.tools[0], "new actual validator")]
        for path, new in changes:
            with self.subTest(path=path):
                before = self.identity()[0]
                path.write_text(new)
                self.assertNotEqual(before, self.identity()[0])
        before = self.identity()[0]
        self.context.report["toolchains"]["host"]["rustc"] = "new-host-toolchain"
        self.assertNotEqual(before, self.identity()[0])

    def test_other_contract_is_not_part_of_selected_batch(self):
        before = self.identity()[0]
        self.put("contract-examples/txplane_perf_counter/modules/bench/src/lib.rs", "counter change")
        self.assertEqual(before, self.identity()[0])

    def test_t6_tracks_entryprobe_from_the_makefile_sibling(self):
        before, inputs = self.identity("t6")
        path = "contract-examples/txplane_t7_entryprobe/modules/bench/Cargo.toml"
        self.assertIn(path, inputs["files"])
        self.put(path, (self.root / path).read_text() + "\n# changed type declaration\n")
        self.assertNotEqual(before, self.identity("t6")[0])

    def test_unrelated_preparation_and_workload_keep_cached_guest(self):
        first, _ = self.acquire()
        self.put("scripts/performance/quick_perf_normal.py", "changed normal-only recipe")
        self.put("scripts/performance/quick_perf_shape.py", "changed shape-only recipe")
        self.put("experiments/workloads/t6-scan/v1/plan.json", "changed T6 definition")
        second, record = self.acquire(no_build=True)
        self.assertEqual(first, second)
        self.assertEqual(self.produced, 1)
        self.assertEqual(record["invocation"]["reason"], "validated-hit")
        self.assertEqual(record["invocation"]["producer_seconds"], 0)

    def test_batch_recipe_changes_invalidate_only_consumers(self):
        for name, consumers in (("quick_perf_normal.py", {"normal"}),
                                ("quick_perf_shape.py", {"shape", "application"})):
            before = {b: cache.guest_sources(self.root, b) for b in cache.CONTRACTS}
            self.put("scripts/performance/" + name, "new recipe")
            for batch in cache.CONTRACTS:
                with self.subTest(recipe=name, batch=batch):
                    self.assertEqual(before[batch] != cache.guest_sources(self.root, batch), batch in consumers)

    def test_workload_definitions_invalidate_all_and_only_consumers(self):
        for definition in ("normal", "sensitive", "t6-scan"):
            before = {b: cache.guest_sources(self.root, b) for b in cache.CONTRACTS}
            self.put(f"experiments/workloads/{definition}/v1/plan.json", "new definition")
            for batch in cache.CONTRACTS:
                with self.subTest(definition=definition, batch=batch):
                    self.assertEqual(before[batch] != cache.guest_sources(self.root, batch),
                                     cache.WORKLOADS.get(batch) == definition)

    def test_shared_runner_still_invalidates_every_batch(self):
        before = {b: cache.guest_sources(self.root, b) for b in cache.CONTRACTS}
        self.put("experiments/support/runner/fixture.py", "changed shared implementation")
        for batch in cache.CONTRACTS:
            self.assertNotEqual(before[batch], cache.guest_sources(self.root, batch))

    def test_runtime_abi_module_bytes_invalidate_guest_reuse(self):
        name = "sdk-and-tools/crates/abi-deps/0x1/modules/address"
        self.put(name, "module ABI")
        before = cache.guest_sources(self.root, "original-fib")
        self.put(name, "new layout")
        after = cache.guest_sources(self.root, "original-fib")
        self.assertNotEqual(before[name], after[name])

    def test_all_batches_have_guest_sources_and_original_fib_is_separate(self):
        for batch, contracts in cache.CONTRACTS.items():
            with self.subTest(batch=batch):
                files = cache.guest_sources(self.root, batch)
                for contract in contracts:
                    self.assertIn(f"contract-examples/{contract}/modules/bench/src/lib.rs", files)
                self.assertIn("common/abi/src/lib.rs", files)
        files = cache.guest_sources(self.root, "original-fib")
        self.assertNotIn("contract-examples/txplane_fib_entry1/modules/bench/src/lib.rs", files)

    def test_reuse_only_rejects_damaged_payload_and_preparation_rebuilds_it(self):
        handoff, _ = self.acquire()
        payload = handoff / "payload.bpa"
        original = payload.read_bytes()
        with patch.dict(os.environ, {"TXPLANE_ARTIFACT_POLICY": "reuse-only"}):
            payload.write_bytes(b"tamper")
            with self.assertRaisesRegex(ValueError, "CACHE_INVALID"):
                self.acquire()
            payload.unlink()
            with self.assertRaisesRegex(ValueError, "CACHE_INVALID"):
                self.acquire()
            self.assertEqual(self.produced, 1)
        _, repaired = self.acquire()
        self.assertFalse(repaired["hit"])
        self.assertEqual(self.produced, 2)
        self.assertEqual(payload.read_bytes(), original)

    def test_failed_producer_never_publishes(self):
        key = self.identity()[0]
        def fail(destination):
            destination.mkdir()
            (destination / "partial").write_bytes(b"partial")
            raise RuntimeError("interrupted")
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            self.acquire(produce=fail)
        self.assertFalse((self.context.store / "guest-handoff" / key).exists())

    def test_changed_sources_during_production_are_rejected(self):
        key = self.identity()[0]
        def changed(destination):
            self.produce(destination)
            self.put("common/abi/src/lib.rs", "changed during build")
        with self.assertRaisesRegex(ValueError, "changed while preparing"):
            self.acquire(produce=changed)
        self.assertFalse((self.context.store / "guest-handoff" / key).exists())

    def test_wrong_plan_and_kernel_never_published(self):
        key = self.identity()[0]
        with self.assertRaisesRegex(ValueError, "plan/profile differs"):
            self.acquire(produce=lambda dst: self.produce(dst, profile={"wrong": "profile"}))
        self.assertFalse((self.context.store / "guest-handoff" / key).exists())
        def wrong_kernel(dst):
            self.produce(dst)
            (dst / "kernel.elf").write_bytes(b"another-kernel")
            manifest = read(dst / "manifest.json")
            manifest["files"]["kernel.elf"] = {"size": 14, "sha256": sha(b"another-kernel")}
            (dst / "manifest.json").write_bytes(encoded(manifest))
        with self.assertRaisesRegex(ValueError, "Kernel differs"):
            self.acquire(produce=wrong_kernel)
        self.assertFalse((self.context.store / "guest-handoff" / key).exists())

    def test_dependencies_and_profile_bind_key(self):
        one = self.identity(dependencies={"producer_manifest": "one"})[0]
        two = self.identity(dependencies={"producer_manifest": "two"})[0]
        self.assertNotEqual(one, two)
        self.profile["repetitions"] += 1
        self.assertNotEqual(two, self.identity(dependencies={"producer_manifest": "two"})[0])

    def test_shape_derivation_without_native_tools(self):
        dependencies = {"producer_manifest": "checked-parent"}
        output, record = cache.acquire_guest(self.context, "shape", self.profile, self.kernel,
            None, None, None, lambda dst: self.produce(dst, batch="shape"), dependencies=dependencies)
        self.assertEqual(record["dependencies"], dependencies)
        self.assertTrue(output.is_dir())
        with self.assertRaisesRegex(ValueError, "tools missing"):
            cache.guest_identity(self.context, "shape", self.profile, self.kernel, None, None, None)

    def test_no_build_and_forced_build_policies(self):
        with self.assertRaisesRegex(ValueError, "Guest cache missing"):
            self.acquire(no_build=True)
        self.assertEqual(self.produced, 0)
        cached, _ = self.acquire()
        forced, record = self.acquire(rebuild=True)
        self.assertNotEqual(cached, forced)
        self.assertEqual(self.produced, 2)
        self.assertEqual(record["policy"], "source")
        self.assertEqual(self.acquire(no_build=True)[0], cached)
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            self.acquire(no_build=True, rebuild=True)

    def test_missing_tool_or_recipe_rejected(self):
        self.tools[0].unlink()
        with self.assertRaisesRegex(ValueError, "missing Guest build input"):
            self.identity()
        (self.root / cache.RECIPES[0]).unlink()
        with self.assertRaisesRegex(ValueError, "missing Guest preparation recipe"):
            cache.guest_sources(self.root, "business")

    def test_canonical_checker_selected_for_every_batch(self):
        for batch, module in {"normal": "performance.quick_perf_normal", "t6": "t6_scan",
                              **{name: name + "_workloads" for name in
                                 ("sensitive", "shape", "application", "business", "counter")}}.items():
            with self.subTest(batch=batch):
                checker = Mock(return_value={"checked": batch})
                with patch.object(cache, "import_module", return_value=SimpleNamespace(check_snapshot=checker)) as imported:
                    self.assertEqual(CHECK_HANDOFF(batch, self.root), {"checked": batch})
                imported.assert_called_once_with(module)
                checker.assert_called_once_with(self.root)

    def test_cached_source_provenance_is_checked(self):
        path, _ = self.acquire()
        manifest_path = path.parent / "manifest.json"
        manifest = read(manifest_path)
        manifest["source_digest"] = "wrong-source"
        manifest_path.write_bytes(encoded(manifest))
        with patch.dict(os.environ, {"TXPLANE_ARTIFACT_POLICY": "reuse-only"}), self.assertRaisesRegex(ValueError, "source provenance"):
            self.acquire()
        _, repaired = self.acquire()
        self.assertFalse(repaired["hit"])
        self.assertEqual(repaired["source_digest"], sha(encoded(self.identity()[1]["files"])))


if __name__ == "__main__":
    unittest.main()
