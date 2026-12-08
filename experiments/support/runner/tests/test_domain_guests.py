"""Deployment source contracts; real guest execution is the E03 acceptance gate."""
import importlib.util
from itertools import product
import json
import subprocess
from pathlib import Path
import tempfile
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
import unittest

ROOT = Path(__file__).resolve().parents[4]
SPEC = importlib.util.spec_from_file_location(
    "domain_guest_generator", ROOT / "contract-examples/txplane_domain_tradeoff/generate.py")
generator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(generator)


class DomainGuestSources(unittest.TestCase):
    def test_full_boundary_and_business_guests_share_the_registered_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = product(("separate", "group", "static"), (3, 4, 8), ("full", "internal"), (False, True))
            for variant, size, flavor, business_only in cases:
                with self.subTest(variant=variant, size=size, flavor=flavor, business_only=business_only):
                    modules = generator.materialize(ROOT, Path(tmp) / f"{variant}-{size}-{flavor}-{business_only}",
                                                    variant, size, flavor, business_only=business_only)
                    for module in modules:
                        claim = tomllib.loads((module / "Cargo.toml").read_text())["package"]["metadata"]["txplane"]["contract_manifest"]
                        if module.name == "e03_a":
                            self.assertEqual(claim["creatable_object_types"], [1])
                            self.assertNotIn("object_type_imports", claim)
                        elif module.name.startswith("e03_idle"):
                            self.assertNotIn("creatable_object_types", claim)
                            self.assertNotIn("object_type_imports", claim)
                        else:
                            self.assertNotIn("creatable_object_types", claim)
                            self.assertEqual(claim["object_type_imports"], [dict(local_type_id=1,
                                defining_contract="self::e03_a", defining_type_id=1)])
                    root_source = (modules[0] / "src/lib.rs").read_text()
                    self.assertEqual("fn fault(" in root_source, flavor == "full" and not business_only)

    def test_all_deployments_preserve_one_business_source_and_frozen_layout(self):
        business = (ROOT / "contract-examples/txplane_domain_tradeoff/business.rs").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            for variant in ("separate", "group", "static"):
                for size in (3, 4, 8):
                    with self.subTest(variant=variant, size=size):
                        output = Path(tmp) / f"{variant}-{size}"
                        modules = generator.materialize(ROOT, output, variant, size)
                        self.assertEqual((output / "business.rs").read_bytes(), business)
                        claims = []
                        for module in modules:
                            cargo = tomllib.loads((module / "Cargo.toml").read_text())
                            claim = cargo["package"]["metadata"]["txplane"]["contract_manifest"]
                            self.assertEqual((claim["heap_size"], claim["stack_size"]), (65536, 65536))
                            claims.append((claim["domain_id"], claim["member_index"]))
                        self.assertEqual(claims[-1], (220, 0))
                        expected = ([(200, i) for i in range(size)] if variant == "group"
                                    else [(200 + i, 0) for i in range(size)] if variant == "separate"
                                    else [(200, 0)])
                        self.assertEqual(claims[:-1], expected)
                        composition = json.loads((output / "composition.json").read_text())
                        self.assertEqual(len(composition["logical_members"]), size)
                        self.assertEqual(len(composition["physical_modules"]), len(modules))
                        if variant == "static":
                            source = (modules[0] / "src/lib.rs").read_text()
                            self.assertEqual(composition["static_required_business_symbols"], ["a", "b", "c"])
                            for idle in composition["inactive_logical_members"]:
                                self.assertIn(f"fn {idle}(value: u32)", source)

    def test_invalid_deployments_and_existing_builds_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "workspace"
            for variant, size in (("partial", 3), ("group", 2), ("static", 9)):
                with self.assertRaises(ValueError):
                    generator.materialize(ROOT, destination, variant, size)
                self.assertFalse(destination.exists())
            generator.materialize(ROOT, destination, "group", 3)
            marker = destination / "build-evidence"
            marker.write_text("immutable")
            with self.assertRaises(FileExistsError):
                generator.materialize(ROOT, destination, "static", 3)
            self.assertEqual(marker.read_text(), "immutable")

    def test_internal_pool_fits_eight_primary_entries_without_external_closure(self):
        with tempfile.TemporaryDirectory() as tmp:
            for variant in ("separate", "group", "static"):
                workspace = Path(tmp) / variant
                modules = generator.materialize(ROOT, workspace, variant, 8, flavor="internal")
                self.assertEqual(len(modules), 1 if variant == "static" else 8)
                self.assertFalse((workspace / "modules/e03_x").exists())
                composition = json.loads((workspace / "composition.json").read_text())
                self.assertEqual(composition["flavor"], "internal")
                self.assertIsNone(composition["outside_member"])
                for module in modules:
                    claim = tomllib.loads((module / "Cargo.toml").read_text())["package"]["metadata"]["txplane"]["contract_manifest"]
                    for call in claim.get("call_imports", []):
                        self.assertEqual(call["target_entry_id"], 0)
                        self.assertNotEqual(call["target_contract"], "self::e03_x")
                        policy = 2 if call["target_contract"] == "self::e03_a" else 1
                        self.assertEqual(call["object_slots"][0]["policy_id"], policy)
                    if "idle" not in module.name:
                        self.assertEqual([entry["name"] for entry in claim["entries"]], ["run"])
                        self.assertEqual(claim["entries"][0]["object_slots"][0]["policy_id"],
                                         2 if module.name == "e03_a" else 1)
                self.assertEqual((workspace / "business.rs").read_bytes(),
                                 (ROOT / "contract-examples/txplane_domain_tradeoff/business.rs").read_bytes())
            with self.assertRaises(ValueError):
                generator.materialize(ROOT, Path(tmp) / "invalid", "group", 8, flavor="adaptive")

    def test_cache_hit_and_partial_dependency_mirror_use_the_same_runtime_abi(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "workspace"
            module = generator.materialize(ROOT, workspace, "group", 8)[0]
            out = module / "out"
            out.mkdir()
            (out / "e03_a.so").write_bytes(b"same executable")
            (out / "package.abi").write_text("member ABI")
            expected = ROOT / "sdk-and-tools/crates/abi-deps/0x1"
            installed = module / "deps/0x1"

            def capture(argv, cwd):
                if argv[0] == "make":
                    subprocess.run(argv, cwd=cwd, check=True, capture_output=True)
                else:
                    files = lambda tree: {p.relative_to(tree): p.read_bytes()
                                          for p in tree.rglob("*") if p.is_file()}
                    self.assertEqual(files(installed), files(expected))

            for declared in (3, 4):
                with self.subTest(declared=declared):
                    generator.freeze_package_members(ROOT, workspace, Path(tmp) / str(declared),
                                                     "group", 8, declared, capture)
                (installed / "package.abi").write_text("stale")
                (installed / "package.layouts").unlink()
                (installed / "modules/obsolete").touch()

    def test_declaration_freeze_rejects_changed_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "workspace"
            modules = generator.materialize(ROOT, workspace, "group", 8)
            out = modules[0] / "out"
            out.mkdir()
            elf = out / "e03_a.so"
            elf.write_bytes(b"original executable")

            def bad_metadata_tool(_command, _cwd):
                elf.write_bytes(b"unexpected recompiled executable")

            with self.assertRaisesRegex(ValueError, "changed executable bytes"):
                generator.freeze_package_members(ROOT, workspace, Path(tmp) / "stage",
                                                 "group", 8, 4, bad_metadata_tool)
            self.assertFalse((Path(tmp) / "stage/declaration.json").exists())


if __name__ == "__main__":
    unittest.main()
