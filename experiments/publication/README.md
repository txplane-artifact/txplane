# Paper data and redraw inputs

The published dataset contains the [E01–E10 results from December 8, 2026](e01-e10-fadbef80-20261208/README.md). Its [input index](e01-e10-fadbef80-20261208/paper-inputs.json) records the measured source.
It contains all 16 registered E01–E10 units and 257 original products. Only this
round's results, reports and redraw inputs are supplied; historical comparison
reports and superseded redraw entries are excluded.
A current-source build is not evidence that these measurements were rerun.

The complete Git checkout contains this full result package. A source-only export carries the selected redraw inputs and outputs; the package-wide checksum inventory and native receipts require the full Git package.

## Dataset handoff

Preserve the relative layout. [paper-inputs.json](e01-e10-fadbef80-20261208/paper-inputs.json) identifies
measured inputs, source identity and independent oracle evidence.
[figures_manifest.json](e01-e10-fadbef80-20261208/paper/figures_manifest.json) binds 137 consumed inputs
to 24 artifact entries and 60 outputs, including generation commands and environment.

Keep original verdicts, negative effects, rejected/failed records, missing fields
and selected scopes. Do not invent observations or empty evidence indexes.
Lossless compression is declared in `storage-transforms.json`; original manifests
retain uncompressed hashes. Source paths in receipts are provenance, not URLs.
The [delivery manifest](e01-e10-fadbef80-20261208/delivery-manifest.json) distinguishes Git payloads
from local native raw evidence.

Large raw data requires a fixed asset name, byte size, SHA-256, verified retrieval
location and matching permissions before it can be claimed as delivered.
This round has no verified public raw download. The checked local inventory does
not establish offline native replay. Preserve the original results.

For the native measurement environment, see the [hardware and software summary](../README.md#where-the-published-results-ran). In the complete batch, `evidence/native/E09/apps/protocol.json` records the OS, CPU topology and backend selection for that study; `evidence/native/E02/toolchains.json` records the host and guest compilers.

## Install the frozen plotting environment

For byte-for-byte reproduction, match the `renderer` entry in the [final figure manifest](e01-e10-fadbef80-20261208/paper/figures_manifest.json). It records Python **3.10.12**, Matplotlib **3.10.9**, NumPy **2.2.6** and fontTools **4.65.0**. The archived batch README and [original plotting environment](e01-e10-fadbef80-20261208/plot-environment.txt) describe an earlier rendering with Matplotlib 3.10.1. The PDF checksums below apply to the final rendering.

With Python 3.10.12 available as `python3.10`, create a separate environment from the repository root:

```bash
set -euo pipefail
python3.10 -c 'import platform; assert platform.python_version() == "3.10.12"'
test ! -e target/paper-redraw-venv
python3.10 -m venv target/paper-redraw-venv
target/paper-redraw-venv/bin/python -m pip --isolated install --no-cache-dir \
  --index-url https://pypi.org/simple \
  matplotlib==3.10.9 numpy==2.2.6 fonttools==4.65.0 tomli==2.2.1
export TXPLANE_PLOT_PYTHON="$PWD/target/paper-redraw-venv/bin/python"
```

For an existing matching environment, set `TXPLANE_PLOT_PYTHON` to its executable.
Rendering is offline after installation.

## Redraw and check the result

```bash
set -euo pipefail
batch=experiments/publication/e01-e10-fadbef80-20261208
if test -f "$batch/SHA256SUMS"; then
  (cd "$batch" && sha256sum --check --quiet SHA256SUMS)
fi
python3 -B scripts/check-release-inputs.py --dataset "$batch"
mkdir -p target/redraw
out=$(mktemp -d target/redraw/master-fadbef80.XXXXXXXX)
./experiments/run.sh reproduce --from-archived --include-composites --verify-reproducible \
  --dataset "$batch" --output "$out"
(cd "$out" && sha256sum --check "$OLDPWD/$batch/paper/outputs.sha256")
```

`Reproducibility verified` means two independent renders agree. The final checksum
command separately compares the 60 outputs to this frozen batch. The default is
this dataset. Its registered inputs include the R13 source-count macros.
See the [plot guide](../support/plot/README.md).

## Result scope

The [oracle index](e01-e10-fadbef80-20261208/oracle-evidence.json) identifies each unit's receipts and
scope. E02 full C1 remains `MISSING_EVIDENCE`; E08 general H6 is not established.
G7's statistics-only flag is not its final acceptance receipt. Publication readiness
is distinct from execution and redraw success. See the [batch limitations](e01-e10-fadbef80-20261208/README.md#result-scope).

## What can be checked from the export?

The following read-only example checks the current recorded E02 gas differences
and G4 outcomes, using relative input references. Run it from the repository root.

```bash
python3 - <<'PY'
from collections import Counter
import csv
import json
from pathlib import Path

batch = Path("experiments/publication/e01-e10-fadbef80-20261208")
inputs = json.loads((batch / "paper-inputs.json").read_text())["inputs"]
e02 = json.loads((batch / inputs["e02_summary"]).read_text())
pairs = e02["xreplay"]
deltas = Counter(row["accounting"]["object_gas"] - row["accounting"]["bind_gas"] for row in pairs)
print("E02 gas delta (object minus bind) and number of pairs:", dict(deltas))
assert len({row["id"] for row in pairs}) == 99 and deltas == {1010: 99}

g4 = batch / inputs["g4_dir"]
with (g4 / "sampling.csv").open() as f:
    rows = list(csv.DictReader(f))
points = {row["point"]: row["classification"] for row in rows}
placements = {"kernel-builtin", "kernel-module", "host-reference"}
assert Counter((r["point"], r["placement"]) for r in rows) == {
    (point, placement): 1 for point in points for placement in placements
}
assert all(row["classification"] == points[row["point"]] for row in rows)
with (g4 / "capacity.csv").open() as f:
    rejected = Counter((r["point"], r["placement"]) for r in csv.DictReader(f))
assert rejected == Counter((r["point"], r["placement"]) for r in rows
                           if r["classification"] == "CAPACITY_REJECTION")
counts = Counter(points.values())
print("G4 outcome and number of distinct points:", dict(counts))
assert counts == {"Committed": 48, "CAPACITY_REJECTION": 4}
PY
```

These checks retain rejected points in their denominator. Recomputing every native
acceptance decision requires original raw attempts and validators. A new native
run produces a new dataset. Use the [current protocol](../CURRENT-PROTOCOL.md).
