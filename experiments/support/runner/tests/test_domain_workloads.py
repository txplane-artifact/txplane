"""Logical curve labels must not duplicate independent E03 populations."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from domain_workloads import canonical_performance_cases, plan, sampling_aliases


class DomainWorkloadTests(unittest.TestCase):
    def test_all_profiles_preserve_193_cases_and_share_only_28_anchors(self):
        for profile in ("quick", "debug", "perf", "paper"):
            with self.subTest(profile=profile):
                selected = plan(profile)
                before = deepcopy(selected)
                aliases = sampling_aliases(selected)
                canonical = canonical_performance_cases(selected)
                self.assertEqual(len(selected["cases"]), 193)
                self.assertEqual(len(aliases), 126)
                self.assertEqual(len(canonical), 98)
                self.assertEqual(set(aliases.values()), {row["id"] for row in canonical})
                self.assertEqual(selected["performance_aliases"], aliases)
                self.assertEqual(sum(row["temperature"] == "cold" for row in canonical), 49)
                self.assertEqual(selected, before)
        self.assertEqual((selected["blocks"], selected["measured_transactions"]), (20, 50))
        self.assertEqual(selected["tails"], dict(p95_minimum=1000, clusters_minimum=20))

    def test_common_anchors_share_but_internal_and_full_artifacts_do_not(self):
        aliases = plan("paper")["performance_aliases"]
        for shape in ("no-callback", "callback"):
            for temperature in ("cold", "warm"):
                suffix = f"{shape}-{temperature}"
                for variant in ("separate", "group", "static"):
                    anchor = f"deployment-{variant}-{variant}-{suffix}"
                    self.assertEqual(aliases[f"depth-2-{variant}-{suffix}"], anchor)
                    self.assertEqual(aliases[f"external-ratio-0-{variant}-{suffix}"], anchor)
                    self.assertNotEqual(aliases[f"size-3-{variant}-{suffix}"], anchor)
                self.assertEqual(aliases[f"declaration-8-group-{suffix}"], f"size-8-group-{suffix}")
                self.assertNotEqual(aliases[f"declaration-3-group-{suffix}"], f"size-3-group-{suffix}")

    def test_every_control_including_future_controls_prevents_aliasing(self):
        original = canonical_performance_cases(plan("paper"))[0]
        for field, value in original.items():
            if field in ("id", "factor", "value"):
                continue
            changed = deepcopy(original)
            changed["id"] = "different-case"
            if isinstance(value, list):
                changed[field] = value + ["different-member"]
            elif isinstance(value, bool):
                changed[field] = not value
            elif isinstance(value, int):
                changed[field] = value + 1
            else:
                changed[field] = value + "-different"
            with self.subTest(field=field):
                self.assertEqual(len(set(sampling_aliases({"cases": [original, changed]}).values())), 2)
        changed = dict(original, id="future-case", future_control=1)
        self.assertEqual(len(set(sampling_aliases({"cases": [original, changed]}).values())), 2)

    def test_representative_is_first_and_labels_are_not_new_samples(self):
        original = canonical_performance_cases(plan("paper"))[0]
        alias = dict(original, id="another-plot", factor="depth", value=2)
        selected = {"cases": [alias, original]}
        self.assertEqual(sampling_aliases(selected), {alias["id"]: alias["id"], original["id"]: alias["id"]})
        self.assertEqual(canonical_performance_cases(selected), [alias])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            sampling_aliases({"cases": [original, deepcopy(original)]})


if __name__ == "__main__":
    unittest.main()
