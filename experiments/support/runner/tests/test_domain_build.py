"""Build evidence rejection tests; synthetic fixtures are never E03 samples."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import domain_build as build


class DomainBuildTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def archive(self, entries):
        path = self.root / "source.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for name, contents in entries:
                info = tarfile.TarInfo(name)
                info.size = len(contents)
                archive.addfile(info, io.BytesIO(contents))
        return path

    def test_archive_requires_exact_source_closure_and_rejects_duplicates(self):
        expected = {"uncommitted.rs": hashlib.sha256(b"reviewed").hexdigest()}
        path = self.archive([("uncommitted.rs", b"reviewed")])
        build.check_source_archive(path, expected)
        for entries in ([], [("uncommitted.rs", b"changed")],
                        [("uncommitted.rs", b"reviewed"), ("extra.rs", b"extra")],
                        [("uncommitted.rs", b"reviewed"), ("uncommitted.rs", b"reviewed")]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                build.check_source_archive(self.archive(entries), expected)

    def test_archive_rejects_links_without_following_them(self):
        path = self.root / "source.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            info = tarfile.TarInfo("source.rs")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            archive.addfile(info)
        with self.assertRaises(ValueError):
            build.check_source_archive(path, {"source.rs": "not-used"})

    def elf(self, code=b"\x13\x00\x00\x00", address=0x1000):
        data = bytearray(96 + len(code))
        data[:6] = b"\x7fELF\x01\x01"
        struct.pack_into("<I", data, 32, 52)
        struct.pack_into("<HH", data, 46, 40, 1)
        struct.pack_into("<10I", data, 52, 0, 1, 6, address, 96, len(code), 0, 0, 4, 0)
        data[96:] = code
        path = self.root / f"{address}-{code.hex()}.elf"
        path.write_bytes(data)
        return path

    def test_symbols_bind_instruction_addresses_and_bytes_not_only_file_names(self):
        original = build.executable_sections(self.elf())
        self.assertNotEqual(original, build.executable_sections(self.elf(address=0x2000)))
        self.assertNotEqual(original, build.executable_sections(self.elf(code=b"\x67\x00\x00\x00")))
        invalid = self.root / "invalid.elf"
        invalid.write_bytes(b"not ELF")
        with self.assertRaises(ValueError):
            build.executable_sections(invalid)

    def test_static_requires_actual_three_business_bodies(self):
        symbols = "\n".join(f"0000100{i} 00000020 t e03_a::e03_a::{name}" for i, name in enumerate("abc"))
        result = build.static_symbols(symbols)
        self.assertEqual(set(result["business_functions"]), set("abc"))
        with self.assertRaises(ValueError):
            build.static_symbols(symbols.replace("::b", "::renamed"))
        with self.assertRaises(ValueError):
            build.static_symbols(symbols.replace(" t ", " U "))

    def test_size_projection_reuses_member_pool_without_fictitious_static_members(self):
        for variant in build.VARIANTS:
            for size in build.SIZES:
                names = build.member_names(variant, size)
                self.assertTrue(set(names) <= set(build.member_names(variant, 8)))
                self.assertEqual(len(names), 2 if variant == "static" else size + 1)
        for variant, size in (("legacy", 3), ("group", 7)):
            with self.assertRaises(ValueError):
                build.member_names(variant, size)

    def test_internal_pool_preserves_n8_without_an_external_ninth_member(self):
        for variant in build.VARIANTS:
            pool = build.member_names(variant, 8, "internal")
            self.assertNotIn("e03_x", pool)
            self.assertEqual(len(pool), 1 if variant == "static" else 8)
            for size in build.SIZES:
                self.assertTrue(set(build.member_names(variant, size, "internal")) <= set(pool))
        with self.assertRaises(ValueError):
            build.member_names("group", 8, "unknown")

    def test_source_pools_and_packages_follow_actual_frozen_cases(self):
        selected = build.plan("quick")
        # The separate unloaded-member boundary needs a full group N8 pool,
        # while full separate/static keep their three-member logical scope.
        selected["cases"].append(dict(variant="group", flavor="full", size=8, declared=3))
        pools = build.source_pools(selected)
        self.assertEqual(pools[("full", "group")], 8)
        self.assertEqual(pools[("full", "separate")], 3)
        self.assertEqual(pools[("full", "static")], 3)
        for variant in build.VARIANTS:
            self.assertEqual(pools[("internal", variant)], 8)
        names = {row[0] for row in build.package_selections(selected)}
        self.assertIn("group-8-declared-3", names)
        self.assertNotIn("group-8", names)
        self.assertIn("internal-group-8-declared-3", names)
        self.assertIn("internal-group-8-declared-4", names)
        self.assertIn("internal-group-8", names)
        self.assertNotIn("internal-group-8-declared-8", names)
        self.assertEqual(len(names), len(build.package_selections(selected)))

    def test_reference_is_relative_and_rejects_replaced_build_manifest(self):
        bundle = self.root / "artifacts"
        bundle.mkdir()
        (bundle / "build.json").write_text("sealed")
        reference = self.root / "run/config/build-reference.json"
        with patch.object(build, "check_build") as check:
            build.write_reference(reference, bundle)
            value = json.loads(reference.read_text())
            self.assertFalse(Path(value["path"]).is_absolute())
            self.assertEqual(build.resolve_reference(reference), bundle)
            self.assertEqual(check.call_count, 2)
            (bundle / "build.json").write_text("replacement")
            with self.assertRaises(ValueError):
                build.resolve_reference(reference)
        self.assertEqual(list(bundle.iterdir()), [bundle / "build.json"])

    def test_offline_validator_imports_without_a_repository_or_compiler(self):
        files = build.identity(build.ROOT)
        destination = self.root / "inputs"
        names = build.replay_inputs(files)
        self.assertIn(build.CURRENT_DESIGN, names)
        self.assertIn('scripts/txplane_config/integration.py', names)
        self.assertIn('experiments/support/runner/execution_symbol_timing.py', names)
        self.assertIn('experiments/support/runner/lifecycle_protocol.py', names)
        self.assertIn('experiments/support/runner/e06_completeness.py', names)
        self.assertIn('experiments/support/runner/strict_artifacts.py', names)
        self.assertNotIn('experiments/support/runner/strict_artifacts.py', build.replay_inputs(files, replay_version=1))
        self.assertNotIn('experiments/support/runner/lifecycle_protocol.py', build.replay_inputs(files, build.R07_INITIAL_RECIPE))
        self.assertFalse(any('/target/' in name or '/results/' in name for name in names))
        build.seal_inputs(build.ROOT, destination, names, files)
        command = [sys.executable, "-I", "-B", "-c",
                   "import sys; sys.path.insert(0, sys.argv[1]); "
                   "import workspace_paths; workspace_paths.repository_root=lambda _: None; "
                   "import domain_experiment, domain_acceptance, domain_statistics, domain_build, lifecycle_protocol, e06_completeness, intra_execution, intra_qualification; "
                   "import control_strict, strict_artifacts, acceptance_reuse, source_applicability; "
                   "assert domain_statistics.quantile([1, 2, 3], .5) == 2; "
                   "assert 'formal_matrix' not in sys.modules; "
                   "assert len(domain_experiment.workload.plan('quick')['cases']) == 193",
                   str(destination / "experiments/support/runner")]
        result = subprocess.run(command, cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((destination / "Cargo.toml").exists())
        self.assertFalse((destination / ".git").exists())

    def test_sampling_profile_and_oracle_edits_do_not_recompile_but_build_inputs_do(self):
        options = build.build_options(build.plan("quick"))
        for profile in ("debug", "perf", "paper"):
            self.assertEqual(build.build_options(build.plan(profile)), options)
        files = {"kernel/src/main.rs": "kernel", "contract-examples/txplane_domain_tradeoff/business.rs": "business",
                 "contract-examples/txplane_trust_group/module_artifacts.mk": "make",
                 "contract-examples/txplane_domain_tradeoff/generate.py": "generator",
                 "experiments/support/runner/domain_build.py": "builder",
                 "experiments/support/runner/domain_workloads.py": "cases",
                 "experiments/support/runner/domain_oracle.py": "oracle", "experiments/README.md": "docs"}
        inputs = build.compilation_inputs(files)
        self.assertEqual(set(inputs), {"kernel/src/main.rs", "contract-examples/txplane_domain_tradeoff/business.rs",
                                      "contract-examples/txplane_trust_group/module_artifacts.mk",
                                      "contract-examples/txplane_domain_tradeoff/generate.py"})
        for name in inputs:
            self.assertNotEqual(inputs, build.compilation_inputs({**files, name: "changed"}))
        for name in files.keys() - inputs.keys():
            self.assertEqual(inputs, build.compilation_inputs({**files, name: "changed"}))

    def test_legacy_t6_build_is_not_reinterpreted_as_e03(self):
        (self.root / "build.json").write_text(json.dumps({"schema": "txplane.local-build.v1", "workload": "t6"}))
        with self.assertRaises(ValueError):
            build.check_build(self.root)


if __name__ == "__main__":
    unittest.main()
