"""The synthesis input boundary test for the four-group control measurement framework does not generate measurements or utilize evidence."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from group_matrix import freeze, load_protocol, read_build


def protocol_text(**overrides):
    base = {
        "schema_version": 1,
        "status": "planned",
        "source_baseline": "e" * 64,
        "comparison_kind": "paired",
        "build": {"rustc": "1.96.1", "llvm": "22.1.2", "target": "x86_64-unknown-linux-gnu"},
        "measurement": {"pairs": 7, "warmup_per_variant": 5, "order": "alternating-R-O-O-R",
                        "serial": True, "cpu": 0, "cpu_model": "unit-cpu"},
        "groups": {"software": ["R-S", "O-S"], "hardware": ["R-H", "O-H"],
                   "hardware_requires": "accepted-OPT-002-backend",
                   "software_page_cache_in_hardware": "not_applicable", "missing_pmu": "unavailable"},
    }
    base.update(overrides)
    lines = []
    for key, value in base.items():
        if isinstance(value, dict):
            lines.append(f"[{key}]")
            for subkey, subvalue in value.items():
                lines.append(_toml(subkey, subvalue))
        else:
            lines.append(_toml(key, value))
    return ("\n".join(lines) + "\n").encode()


def _toml(key, value):
    if isinstance(value, bool):
        return f"{key} = {str(value).lower()}"
    if isinstance(value, int):
        return f"{key} = {value}"
    if isinstance(value, list):
        return f"{key} = [" + ", ".join(f'"{item}"' for item in value) + "]"
    return f'{key} = "{value}"'


class GroupMatrixTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.protocol = self.root / "protocol.toml"
        self.build = self.root / "build"
        self.build.mkdir()
        (self.build / "binaries.sha256").write_text(
            "a" * 64 + "  target/build-unit/reference\n" + "b" * 64 + "  target/build-unit/candidate\n")
        (self.build / "head").write_text("e" * 64 + "\n")
        (self.build / "toolchain").write_text("rustc 1.96.1\ncargo 1.96.1\n")
        self.protocol.write_bytes(protocol_text())

    def freeze(self):
        return freeze(self.protocol, self.build, self.root / "groups.json")

    def test_software_measurable_hardware_not_applicable_not_zero(self):
        result = self.freeze()
        self.assertEqual(result["software"], {"reference": "R-S", "candidate": "O-S",
                                              "availability": "measurable", "driver": "loop-measure-paired"})
        self.assertEqual(result["hardware"]["reference"], "R-H")
        self.assertEqual(result["hardware"]["candidate"], "O-H")
        self.assertEqual(result["hardware"]["availability"], "not-applicable")
        self.assertEqual(result["pmu"], "unavailable")
        self.assertEqual(result["missing_metric_policy"], "unavailable-not-zero")
        self.assertFalse(result["science_pass"])
        self.assertFalse(result["adoption_eligible"])

    def test_records_cpu_build_and_toolchain_identity(self):
        result = self.freeze()
        self.assertEqual(result["measurement"]["pairs"], 7)
        self.assertEqual(result["measurement"]["warmup_per_variant"], 5)
        self.assertEqual(result["measurement"]["cpu"], 0)
        self.assertEqual(result["build_identity"]["reference_sha256"], "a" * 64)
        self.assertEqual(result["build_identity"]["candidate_sha256"], "b" * 64)
        self.assertEqual(result["build_identity"]["head"], "e" * 64)
        self.assertIn("rustc 1.96.1", result["build_identity"]["toolchain"])

    def test_head_must_match_source_baseline(self):
        (self.build / "head").write_text("f" * 64 + "\n")
        with self.assertRaises(ValueError):
            self.freeze()

    def test_fewer_than_seven_pairs_rejected(self):
        self.protocol.write_bytes(protocol_text(measurement={"pairs": 6, "warmup_per_variant": 5,
            "order": "alternating-R-O-O-R", "serial": True, "cpu": 0, "cpu_model": "unit-cpu"}))
        with self.assertRaises(ValueError):
            self.freeze()

    def test_missing_pmu_zero_fill_rejected(self):
        self.protocol.write_bytes(protocol_text(groups={"software": ["R-S", "O-S"], "hardware": ["R-H", "O-H"],
            "hardware_requires": "accepted-OPT-002-backend",
            "software_page_cache_in_hardware": "not_applicable", "missing_pmu": "0"}))
        with self.assertRaises(ValueError):
            load_protocol(self.protocol)

    def test_output_is_new_file_only(self):
        self.freeze()
        with self.assertRaises(FileExistsError):
            self.freeze()

    def test_build_requires_reference_and_candidate(self):
        (self.build / "binaries.sha256").write_text("a" * 64 + "  reference\n")
        with self.assertRaises(ValueError):
            read_build(self.build)


if __name__ == "__main__":
    unittest.main()