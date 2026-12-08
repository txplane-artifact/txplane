"""Verify the original Fib Guest cache across host bundle changes, Guest/tool invalidation, BPA/ABI corruption and failed builds. Run: python3 -B scripts/tests/test_quick_perf_original.py."""
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import subprocess
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "experiments/support/runner")]
from performance import quick_perf_original as original
from t6_scan import encoded, read, sha


class OriginalFibTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "repo"
        self.root.mkdir()
        self.base = self.root / "target/native-build-a"
        self.source_names = [original.SOURCE + "/modules/fib/src/lib.rs", "common/abi.rs", "sdk-and-tools/generator.py"]
        for name in self.source_names:
            self.put(name, b"source")
        self.put("vm/runtime.rs", b"runtime")
        self.entry = {"name": original.FUNCTION, "entry_id": 19, "rva_symbol": "fib_entry",
                      "parameters": [], "returns": []}
        self.abi = self.abi_bytes(self.entry)
        for name in original.MEMBER_FILES:
            self.put(original.SOURCE + "/modules/fib/" + name, self.abi if name == "out/package.abi" else name.encode())
        self.put(original.SOURCE + "/out/txplane_fib_entry.bpa", b"original Fib BPA")
        self.report = {"status": "PASS", "toolchains": {"host": {"rustc": "host1"}, "guest": {"rustc": "guest1"}}, "linker": {}}
        self.context = SimpleNamespace(root=self.root, report=self.report, records=[], no_build=False, rebuild=False,
            store=self.root / "cache/artifacts/v2", acquire=self.acquire)
        self.tool_versions = {"rust_bpa_pack": b"packer1", "gen_contract_meta": b"meta1"}
        self.available = set(self.tool_versions)
        self.acquired, self.commands, self.make_commands = [], [], []
        self.environments = []
        self.source = patch.object(original, "guest_inputs", side_effect=lambda root: {
            name: sha((root / name).read_bytes()) for name in self.source_names})
        self.source.start()
        self.addCleanup(self.source.stop)
        for replacement in (patch.object(original, "exclusive", side_effect=nullcontext),
                            patch.object(original.subprocess, "run", side_effect=self.run_command)):
            replacement.start()
            self.addCleanup(replacement.stop)

    @staticmethod
    def abi_bytes(entry):
        return encoded([{"metadata": [{"key": list(b"txplane.contract-manifest.v1"),
                        "value": list(encoded({"manifest": {"entries": [entry]}}))}]}])

    def put(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)
        return path

    def acquire(self, kind, manifests, options, outputs, produce, extra=()):
        self.acquired.append((kind, manifests, options))
        name = kind.removeprefix("tool-")
        self.assertIn(name, self.tool_versions)
        hit = name in self.available and not self.context.rebuild
        if not hit:
            if self.context.no_build:
                raise ValueError("component missing: " + kind)
            produce()
            self.available.add(name)
        for path in outputs.values():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.tool_versions[name])
        self.context.records.append({"kind": kind, "hit": hit, "build_key": sha(self.tool_versions[name])})

    def run_command(self, argv, **kwargs):
        argv = list(map(str, argv))
        self.commands.append(argv)
        self.environments.append(kwargs["env"])
        self.assertEqual(kwargs["cwd"], self.root)
        self.assertEqual(kwargs["env"]["TXPLANE_STRICT_SOURCE"], "1")
        if argv[0] == "make":
            self.make_commands.append(argv)
            self.assertEqual(argv[2], original.SOURCE)
            self.assertIn("TXPLANE_TARGET_PROFILE=stable-v1", argv)
            self.assertFalse(any("KERNEL_ELF=" in value for value in argv))
        elif "pack" in argv:
            output = Path(argv[argv.index("-o") + 1])
            self.assertEqual(Path(argv[argv.index("--module") + 1]).name, "fib")
            output.write_bytes((self.root / original.SOURCE / "out/txplane_fib_entry.bpa").read_bytes())
            # Match the production packer's real side product, not just its BPA.
            output.with_name(output.name + ".provenance.json").write_bytes(encoded({"artifact_sha256": sha(output.read_bytes())}))
        return subprocess.CompletedProcess(argv, 0)

    def prepare(self, base=None, **kwargs):
        return original.prepare_original(self.context, base or self.base, **kwargs)

    def cache_folder(self, record):
        return Path(record["bpa"]).parent

    def reseal(self, folder):
        (folder / "files.json").write_bytes(encoded(original.inventory(folder)))

    def test_warm_guest_reuse_survives_native_change_and_other_bundle_base(self):
        first = self.prepare()
        self.put("vm/runtime.rs", b"new native runtime")
        second = self.prepare(self.root / "target/native-build-b", no_build=True)
        self.assertEqual(first["bpa"], second["bpa"])
        self.assertFalse(first["component_cache"]["hit"])
        self.assertTrue(second["component_cache"]["hit"])
        self.assertEqual(len(self.make_commands), 1)
        self.assertEqual(len(self.commands), 3)
        self.assertEqual({item[0] for item in self.acquired}, {"tool-rust_bpa_pack", "tool-gen_contract_meta"})
        self.assertEqual(first["entry_id"], self.entry["entry_id"])

    def test_cold_explicit_tool_make_prepares_configuration(self):
        sys.path.insert(0, str(ROOT / "vm/scripts"))
        from configuration_fixture import seed
        seed(self.root)
        environment = {k: v for k, v in os.environ.items()
                       if not k.startswith("TXPLANE_PREPARED_") and k not in
                       ("TXPLANE_CONFIG", "TXPLANE_LOCAL_CONFIG", "TXPLANE_RUNTIME_MANIFEST")}
        environment["TXPLANE_CONFIG_RECIPES"] = "host diagnostic"
        with patch.dict(os.environ, environment, clear=True):
            self.prepare()
        env = self.environments[0]
        self.assertEqual(self.commands[0][0], "make")
        self.assertEqual(env["TXPLANE_CONFIG_RECIPES"], "software")
        for name in ("ABI", "SDK"):
            self.assertTrue(Path(env["TXPLANE_PREPARED_" + name]).is_dir())
        manifest = read(Path(env["TXPLANE_RUNTIME_MANIFEST"]))
        self.assertEqual(manifest["effective"]["vm"]["backend_build"], "software-only")
        self.assertFalse(manifest["effective"]["build"]["diagnostics"])

    def test_tool_components_use_existing_exact_recipes(self):
        self.prepare()
        for (kind, manifests, options), release in zip(self.acquired, (True, False)):
            manifest = f"sdk-and-tools/tools/source/{kind.removeprefix('tool-')}/Cargo.toml"
            expected = ["cargo", "build", "--locked", *(["--release"] if release else ["--profile", "perf-tool"]), "--manifest-path", manifest]
            self.assertEqual(manifests, [manifest])
            self.assertEqual(options, {"argv": expected, "lto": release, "codegen_units": 1 if release else None})

    def test_repack_provenance_is_outside_payload_and_cleaned(self):
        record = self.prepare()
        folder = self.cache_folder(record)
        command = next(argv for argv in self.commands if "pack" in argv)
        repacked = Path(command[command.index("-o") + 1])
        self.assertFalse(repacked.is_relative_to(folder))
        self.assertFalse(repacked.parent.exists())
        self.assertEqual(set(original.inventory(folder)), original.PAYLOAD_FILES)
        self.assertFalse(list(folder.rglob("repacked*")))
        self.assertTrue(self.prepare(no_build=True)["component_cache"]["hit"])

    def test_inventory_failures_name_missing_extra_and_changed_files(self):
        folder = self.cache_folder(self.prepare())
        bpa = folder / "fib.bpa"
        old = bpa.read_bytes()
        bpa.unlink()
        with self.assertRaisesRegex(ValueError, "missing=\\['fib.bpa'\\]"):
            self.prepare()
        bpa.write_bytes(old + b"changed")
        with self.assertRaisesRegex(ValueError, "mismatched=\\['fib.bpa'\\]"):
            self.prepare()
        bpa.write_bytes(old)
        extra = folder / "repacked.bpa.provenance.json"
        extra.write_bytes(b"unexpected payload")
        # Even an inventory containing the extra file must fail the exact role set.
        self.reseal(folder)
        with self.assertRaisesRegex(ValueError, "extra=\\['repacked.bpa.provenance.json'\\]"):
            self.prepare()
        extra.unlink()
        self.reseal(folder)
        self.assertTrue(self.prepare(no_build=True)["component_cache"]["hit"])

    def test_guest_dependency_changes_invalidate_but_do_not_compile_host(self):
        first = self.prepare()
        self.put(self.source_names[0], b"different Fib")
        second = self.prepare()
        self.assertNotEqual(first["bpa"], second["bpa"])
        self.assertEqual(len(self.make_commands), 2)
        self.assertFalse(any(argv[0] == "cargo" for argv in self.commands))

    def test_actual_validated_tool_bytes_and_toolchain_changes_invalidate(self):
        first = self.prepare()
        self.tool_versions["rust_bpa_pack"] = b"packer2"
        second = self.prepare()
        self.report["toolchains"]["guest"]["rustc"] = "guest2"
        third = self.prepare()
        self.assertEqual(len({row["bpa"] for row in (first, second, third)}), 3)

    def test_no_build_requires_both_tool_and_fib_components(self):
        self.available.clear()
        with self.assertRaisesRegex(ValueError, "component missing: tool"):
            self.prepare(no_build=True)
        self.assertEqual(self.commands, [])
        self.assertFalse(self.context.no_build)
        self.available.update(self.tool_versions)
        with self.assertRaisesRegex(ValueError, "original Fib component missing"):
            self.prepare(no_build=True)
        self.assertEqual(self.commands, [])
        self.assertFalse(list((self.context.store / "original-fib").glob("*/build.json")))

    def test_corruption_is_rejected_without_make_or_silent_rebuild(self):
        record = self.prepare()
        folder = self.cache_folder(record)
        for name in ("fib.bpa", "package.abi", "members/fib/out/fib.so", "build.json"):
            with self.subTest(name=name):
                path = folder / name
                old = path.read_bytes()
                path.write_bytes(b"corrupt")
                with self.assertRaisesRegex(ValueError, "inventory"):
                    self.prepare()
                path.write_bytes(old)
        self.assertEqual(len(self.make_commands), 1)

    def test_modified_entry_and_inputs_rejected_even_after_file_reseal(self):
        first = self.prepare()
        folder = self.cache_folder(first)
        record = read(folder / "build.json")
        record["entry_id"] += 1
        (folder / "build.json").write_bytes(encoded(record))
        self.reseal(folder)
        with self.assertRaisesRegex(ValueError, "entry changed"):
            self.prepare()
        record["entry_id"] -= 1
        (folder / "build.json").write_bytes(encoded(record))
        (folder / "inputs.json").write_bytes(encoded({"changed": "identity"}))
        self.reseal(folder)
        with self.assertRaisesRegex(ValueError, "dependency identity"):
            self.prepare()

    def test_abi_permission_change_and_duplicate_entry_are_rejected(self):
        path = self.root / original.SOURCE / "modules/fib/out/package.abi"
        for entry in ({**self.entry, "object_slots": [{}]}, {**self.entry, "parameters": ["u32"]}):
            with self.subTest(entry=entry):
                path.write_bytes(self.abi_bytes(entry))
                with self.assertRaisesRegex(ValueError, "implicit objects|signature"):
                    self.prepare()
                self.assertFalse(list((self.context.store / "original-fib").glob("*/build.json")))
        duplicate = [{"metadata": [{"key": list(b"txplane.contract-manifest.v1"),
            "value": list(encoded({"manifest": {"entries": [self.entry, self.entry]}}))}]}]
        path.write_bytes(encoded(duplicate))
        with self.assertRaisesRegex(ValueError, "duplicated"):
            self.prepare()
        self.assertFalse(list((self.context.store / "original-fib").glob("*/build.json")))

    def test_interrupted_or_failed_make_is_never_published(self):
        for failure in (KeyboardInterrupt, ValueError("interrupted")):
            with self.subTest(failure=failure), patch.object(original.subprocess, "run", side_effect=failure):
                with self.assertRaises((KeyboardInterrupt, ValueError)):
                    self.prepare()
            self.assertFalse(list((self.context.store / "original-fib").glob("*/build.json")))

    def test_source_change_during_make_is_never_published(self):
        def changing(argv, **kwargs):
            result = self.run_command(argv, **kwargs)
            if argv[0] == "make":
                self.put(self.source_names[0], b"changed during build")
            return result
        with patch.object(original.subprocess, "run", side_effect=changing):
            with self.assertRaisesRegex(ValueError, "dependencies changed"):
                self.prepare()
        self.assertFalse(list((self.context.store / "original-fib").glob("*/build.json")))

    def test_bpa_sidecar_repack_mismatch_is_rejected(self):
        def mismatch(argv, **kwargs):
            result = self.run_command(argv, **kwargs)
            if "pack" in argv:
                Path(argv[argv.index("-o") + 1]).write_bytes(b"different packed content")
            return result
        with patch.object(original.subprocess, "run", side_effect=mismatch):
            with self.assertRaisesRegex(ValueError, "BPA/sidecar mismatch"):
                self.prepare()
        self.assertFalse(list((self.context.store / "original-fib").glob("*/build.json")))

    def test_rebuild_publishes_separately_and_preserves_immutable_cache(self):
        first = self.prepare()
        immutable = self.cache_folder(first)
        old = original.inventory(immutable)
        rebuilt = self.prepare(rebuild=True)
        self.assertNotEqual(first["bpa"], rebuilt["bpa"])
        self.assertEqual(rebuilt["component_cache"]["policy"], "source")
        self.assertEqual(original.inventory(immutable), old)
        self.assertFalse(self.context.rebuild)
        again = self.prepare(no_build=True)
        self.assertEqual(again["bpa"], first["bpa"])

    def test_current_base_legacy_record_remains_reusable_without_new_tools(self):
        folder = self.base / "original-fib"
        folder.mkdir(parents=True)
        (folder / "fib.bpa").write_bytes(b"legacy BPA")
        (folder / "package.abi").write_bytes(self.abi)
        record = {"bpa": str(folder / "fib.bpa"), "bpa_sha256": sha(b"legacy BPA"),
            "entry_id": self.entry["entry_id"], "source": original.SOURCE, "function": original.FUNCTION,
            "commands": [["make", "legacy"]]}
        (folder / "build.json").write_bytes(encoded(record))
        self.available.clear()
        result = self.prepare(no_build=True)
        self.assertEqual(result["bpa"], record["bpa"])
        self.assertEqual(result["component_cache"]["policy"], "current-bundle-legacy")
        self.assertEqual(self.acquired, [])
        with self.assertRaisesRegex(ValueError, "component missing"):
            self.prepare(self.root / "target/another-base", no_build=True)

    def test_conflicting_flags_rejected_before_any_work(self):
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            self.prepare(no_build=True, rebuild=True)
        self.assertEqual(self.acquired, [])
        self.report["status"] = "FAIL"
        with self.assertRaisesRegex(ValueError, "verified toolchains"):
            self.prepare()
        self.assertEqual(self.acquired, [])


if __name__ == "__main__":
    unittest.main()
