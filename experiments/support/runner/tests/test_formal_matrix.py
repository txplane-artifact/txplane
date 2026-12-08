import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from formal_matrix import frozen, tail, validate_cells


def cells():
    matrix = frozen()
    names = list(matrix["dimensions"])
    values = {name: levels[0] for name, levels in matrix["dimensions"].items()}
    result = []
    for name, levels in matrix["dimensions"].items():
        for level in levels:
            row = dict(values); row[name] = level; row["warmup_transactions"] = 5
            result.append(row)
    return result


class FormalMatrixTests(unittest.TestCase):
    def test_all_factor_levels_are_explicitly_covered(self):
        report = validate_cells(cells())
        self.assertEqual(report["status"], "COVERAGE_DECLARED_NOT_RUN")
        self.assertFalse(report["science_pass"])

    def test_missing_factor_level_fails_closed(self):
        value = cells(); value.pop()
        with self.assertRaises(ValueError): validate_cells(value)

    def test_tail_is_null_until_all_gates_hold(self):
        self.assertIsNone(tail({str(i): [10] * 100 for i in range(7)}, 95)["value"])
        self.assertIsNone(tail({str(i): [10] * 1000 for i in range(7)}, 99)["value"])
        result = tail({str(i): [10] * 100 for i in range(7)}, 95)
        self.assertIsNone(result["value"])
        self.assertIn(result["status"], ("INSUFFICIENT_SAMPLES", "INSUFFICIENT_SAMPLES_PER_SEQUENCE"))


if __name__ == "__main__":
    unittest.main()
