"""Publishing retained measurements must reach the paper exporter without rerunning them."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e09_holdout


class HoldoutPublish(unittest.TestCase):
    def test_publishes_summary_table_plot_and_paper_outputs(self):
        rows = [
            dict(backend="software-mmu", contract="sample", category="sample",
                 speedup=1.1, ci95=[1.05, 1.15], direction="speedup"),
            dict(backend="host-mmu", contract="sample", category="sample",
                 speedup=0.9, ci95=[0.85, 0.95], direction="regression"),
        ]
        result = dict(smoke=False, rows=rows, aggregate=[
            dict(backend=row["backend"], geomean=row["speedup"], ci95=row["ci95"]) for row in rows
        ])
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            e09_holdout.publish(output, result)
            self.assertEqual(json.loads((output / "summary.json").read_text()), result)
            self.assertIn("speedup_off_over_on", (output / "speedups.csv").read_text())
            self.assertIn("<svg", (output / "speedups.svg").read_text())
            paper = output / "paper"
            manifest = json.loads((paper / "figures_manifest.json").read_text())
            for name in ("figures/eval-e09-pgo.pdf", "figures/eval-e09-pgo.png", "derived/eval_numbers_e09_pgo.tex"):
                self.assertIn(name, manifest["outputs_sha256"])
                self.assertGreater((paper / name).stat().st_size, 0)
            macros = (paper / "derived/eval_numbers_e09_pgo.tex").read_text()
            self.assertIn(r"\newcommand{\EvalPgoSoftGeoMean}{1.100\times}", macros)
            self.assertIn(r"\newcommand{\EvalPgoHostGeoMean}{0.900\times}", macros)


if __name__ == "__main__":
    unittest.main()
