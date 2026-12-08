"""Validate the four normal quick-perf scenarios, their entry and Kernel dependencies, and rejection of missing or corrupted artifacts. Run: python3 -B scripts/tests/test_quick_perf_normal.py."""
from copy import deepcopy
from pathlib import Path
import shutil
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "experiments/support/runner")]
from performance import quick_perf_normal as scoped
import normal_workloads as normal
from t6_scan import encoded, read, sha


class ScopedNormalTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "source"
        shutil.copytree(ROOT / "experiments/workloads/normal/v1", self.root / "experiments/workloads/normal/v1")
        self.profile = {"warmup": 0, "repetitions": 2, "seeds": [0, 1]}
        self.plan = scoped.plan(self.profile, self.root)
        self.kernel = self.put("kernel.elf", b"\x7fELF:TXPLANE_ABI_SUITE_7")
        self.bpa_packer = self.put("tools/bpa", b"bpa packer")
        self.module_packer = self.put("tools/module", b"module packer")
        for role in scoped.ROLES:
            artifact = self.plan["definitions"][role]["artifact"]
            self.put(artifact["bpa"], role.encode())
            for relative in artifact["modules"]:
                member = Path(relative).name
                cell = next(c for c in self.plan["cells"] if c["workload"] == role and c["module"] == member)
                entry = {"name": cell["function"], "entry_id": 42, "rva_symbol": "entry",
                         "parameters": cell["parameters"], "returns": cell["returns"]}
                abi = [{"metadata": [{"key": list(b"txplane.contract-manifest.v1"),
                        "value": list(encoded({"manifest": {"entries": [entry]}}))}]}]
                for name in scoped.member_files(member):
                    self.put(f"{relative}/{name}", encoded(abi) if name == "out/package.abi" else name.encode())
        for cell in self.plan["cells"]:
            if cell.get("security_txar"):
                self.put(cell["hook"]["checked_elf"], cell["id"].encode())
        service = self.plan["definitions"]["function"]["service"]
        self.put(service["elf"], b"function ELF")
        self.put(service["txar"], b"function TXAR")
        self.commands, self.packer_calls = [], []
        self.packer_patch = patch.object(scoped, "packer", side_effect=self.pack)
        self.packer_patch.start()
        self.addCleanup(self.packer_patch.stop)
        subprocess.run(["git", "init", "-q", self.root], check=True)
        subprocess.run(["git", "-C", self.root, "add", "."], check=True)
        subprocess.run(["git", "-C", self.root, "-c", "user.name=Test",
                        "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"], check=True)

    def put(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)
        return path

    def pack(self, binary, *arguments):
        args = list(arguments)
        self.packer_calls.append((binary, args))
        if args[0] == "pack" and "-o" in args:
            path = Path(args[args.index("-o") + 1])
            path.write_bytes(path.stem.encode())
        elif args[0] in ("pack", "pack-function"):
            path = Path(args[args.index("--output") + 1])
            path.write_bytes(b"function TXAR" if args[0] == "pack-function" else b"checked TXAR")

    def prepare(self):
        self.output = Path(self.temporary.name) / "handoff"
        return scoped.prepare_handoff(self.output, self.profile, self.kernel, self.bpa_packer,
                                      self.module_packer, self.commands.append, root=self.root)

    def rewrite_manifest(self, manifest):
        (self.output / "manifest.json").write_bytes(encoded(manifest))

    def reseal_file(self, name, value):
        (self.output / name).write_bytes(value)
        manifest = read(self.output / "manifest.json")
        manifest["files"][name] = {"size": len(value), "sha256": sha(value)}
        if name == "plan.json":
            manifest["plan_sha256"] = sha(value)
        self.rewrite_manifest(manifest)

    def test_exact_projection_preserves_scene_semantics_and_source_profile(self):
        full = normal.plan(self.profile, self.root / "experiments/workloads/normal/v1")
        self.assertEqual(self.plan["cells"], [c for c in full["cells"] if c["id"] in scoped.CELL_IDS])
        self.assertEqual(len(full["cells"]), 17)
        self.assertEqual(self.plan["coverage"]["cells"], 4)
        self.assertEqual(self.plan["coverage"]["independent_sequences"], 16)
        self.assertEqual(self.plan["coverage"]["foundation"], 0)
        self.profile["seeds"].append(3)
        self.assertEqual(self.plan["source_profile"]["seeds"], [0, 1])

    def test_preparation_builds_only_required_targets_and_freezes_exact_files(self):
        manifest = self.prepare()
        self.assertEqual(len(self.commands), 4)
        self.assertEqual([Path(command[2]).name for command in self.commands],
                         ["txplane_fib_entry1", "txplane_t8_function_kcall", "security-modules",
                          "txplane_t8_security_kernel_upgrade"])
        self.assertEqual([command[-1] for command in self.commands],
                         ["all", "all", "out/effect_commitment_guard.elf", "out/security_upgrade_guard.elf"])
        self.assertEqual(set(manifest["entries"]), set(scoped.CELL_IDS))
        self.assertEqual(set(manifest["files"]), scoped.expected_files(self.plan))
        self.assertNotIn("artifacts/foundation.bpa", manifest["files"])
        self.assertEqual(scoped.check_snapshot(self.output, self.root), manifest)
        security_packs = [args for binary, args in self.packer_calls
                          if binary == self.module_packer and args[0] == "pack"]
        self.assertEqual(len(security_packs), 2)
        for args in security_packs:
            self.assertEqual(args[-4:-2], ["--target-profile", "stable-v1"])
            self.assertEqual(args[-2], "--kernel")
        self.assertEqual(sum(args[0] == "verify" for _, args in self.packer_calls), 4)

    def test_cached_snapshot_rejects_corruption_missing_extra_and_symlink(self):
        self.prepare()
        path = self.output / "artifacts/security.bpa"
        original = path.read_bytes()
        for mode in ("corrupt", "missing", "extra", "symlink"):
            with self.subTest(mode=mode):
                if mode == "corrupt":
                    path.write_bytes(b"different bytes")
                elif mode == "missing":
                    path.unlink()
                elif mode == "extra":
                    (self.output / "unexpected").write_bytes(b"extra")
                else:
                    path.unlink()
                    path.symlink_to(self.kernel)
                with self.assertRaises(ValueError):
                    scoped.check_snapshot(self.output, self.root)
                if path.is_symlink():
                    path.unlink()
                path.write_bytes(original)
                (self.output / "unexpected").unlink(missing_ok=True)

    def test_wrong_scope_cannot_be_promoted_to_scoped_or_full_normal(self):
        manifest = self.prepare()
        with self.assertRaises(ValueError):
            normal.check_snapshot(self.output)
        for value in ("txplane.normal.artifacts.v1", "unknown"):
            changed = deepcopy(manifest)
            changed["schema"] = value
            self.rewrite_manifest(changed)
            with self.assertRaisesRegex(ValueError, "scope"):
                scoped.check_snapshot(self.output, self.root)

    def test_self_consistent_plan_mutation_still_fails_exact_projection(self):
        self.prepare()
        changed = deepcopy(self.plan)
        changed["cells"][0]["payload_hex"] = "06000000"
        self.reseal_file("plan.json", encoded(changed))
        with self.assertRaisesRegex(ValueError, "plan changed"):
            scoped.check_snapshot(self.output, self.root)

    def test_entry_metadata_tampering_is_rejected(self):
        manifest = self.prepare()
        manifest["entries"][scoped.CELL_IDS[0]]["entry_id"] = 43
        self.rewrite_manifest(manifest)
        with self.assertRaisesRegex(ValueError, "entry metadata"):
            scoped.check_snapshot(self.output, self.root)

    def test_invalid_entry_permissions_rejected_even_with_updated_file_checksum(self):
        self.prepare()
        name = "members/security/fib/out/package.abi"
        abi = read(self.output / name)
        data = {"manifest": {"entries": [{"name": "fib_boot_with_argument", "entry_id": 42,
            "rva_symbol": "entry", "parameters": ["u32"], "returns": [], "security_bindings": [{}]}]}}
        abi[0]["metadata"][0]["value"] = list(encoded(data))
        self.reseal_file(name, encoded(abi))
        with self.assertRaisesRegex(ValueError, "implicit objects/security"):
            scoped.check_snapshot(self.output, self.root)

    def test_wrong_kernel_is_rejected_before_publication(self):
        self.kernel.write_bytes(b"\x7fELF:TXPLANE_ABI_SUITE_4")
        with self.assertRaisesRegex(ValueError, "Suite7"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_bpa_repack_mismatch_is_rejected_without_partial_handoff(self):
        self.put(self.plan["definitions"]["security"]["artifact"]["bpa"], b"stale BPA")
        with self.assertRaisesRegex(ValueError, "stale BPA/sidecar"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_function_repack_mismatch_is_rejected_without_partial_handoff(self):
        self.put(self.plan["definitions"]["function"]["service"]["txar"], b"stale FUNCTION")
        with self.assertRaisesRegex(ValueError, "stale FUNCTION"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_existing_snapshot_is_never_overwritten_or_built_again(self):
        self.prepare()
        self.commands.clear()
        with self.assertRaisesRegex(ValueError, "overwrite"):
            scoped.prepare_handoff(self.output, self.profile, self.kernel, self.bpa_packer,
                                   self.module_packer, self.commands.append, root=self.root)
        self.assertEqual(self.commands, [])


if __name__ == "__main__":
    unittest.main()
