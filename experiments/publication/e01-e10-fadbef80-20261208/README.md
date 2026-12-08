# E01–E10 results for December 8, 2026

This is the only active dataset under `experiments/publication/`. Its [input index](paper-inputs.json) records the measured source. Run
`review-20261207T080323Z-9c3e48f1`. All 16 registered units completed local export
and scoped acceptance. The campaign ran from December 7, 16:03:22 to December 8,
12:15:40, 2026, Asia/Shanghai: 20 h 12 m 18 s.

```sh
./experiments/run.sh reproduce --full --output experiments/results/master-fadbef80
```

The observer did not recover the launch process's raw exit status; it remains
`UNKNOWN_PROCESS_EXIT`. Completion is established by the native campaign and final
per-unit receipts, not an invented exit code. E10 explicitly skipped quick.
Packaging collected no new measurements.

The complete Git checkout contains this full result package. A source-only export carries the selected redraw inputs and outputs; the package-wide checksum inventory and native receipts require the full Git package.

## Contents and provenance

| Path | Contents |
|---|---|
| `data/<unit>/` | All 257 original products and 16 manifests; large products use lossless gzip |
| `paper-inputs.json`, `oracle-evidence.json` | Relative plotting inputs and actual native acceptance receipts |
| `paper/` | 24 artifact entries, 137 consumed inputs, 60 outputs and 243 macros (199 experiment + 44 SLOC) |
| `evidence/native/`, `evidence/work/`, `evidence/strict/` | Selected native reports, coordinator transcripts and both strict backends |
| `campaign/` | Original campaign, preflight, plan, macros and separate source-count records |
| `source-files.json`, `storage-transforms.json` | Source/stored paths, sizes, SHA-256 and lossless-compression mappings |
| `native-inventory.json`, `native-files.jsonl.gz` | Checked local native file inventory |
| `delivery-manifest.json` | Actual delivery scope and raw-data availability |
| `publication-files.json`, `SHA256SUMS` | Complete package inventory and payload checksums |
| `verification/` | Product, macro, redraw, relocation and package checks |

Original bytes, numerical observations and verdicts remain unchanged. Unit manifests
retain uncompressed names/hashes; use `storage-transforms.json` to decode compressed
files before checking original hashes. Absolute source paths are provenance, not
retrieval URLs. G7's TSVs project existing statistics fields without new estimates;
`g7-table-derivation.json` records the generator and input identity.

The public package retains this round only. Operator monitoring, progress/timing
records and comparison reports are excluded. `source-files.json` indexes the
retained source files; `verification/collection.json` preserves the original
collection counts, while `verification/package.json` records the retained scope.
The original native inventories and receipts remain unchanged.

## Result scope

`published` means local export completed, not all paper claims proved.

| Unit | Retained interpretation |
|---|---|
| E01 | 9 functional/fault cases and 27 semantic samples |
| E02 | Matrix passes; full C1 remains `MISSING_EVIDENCE`, with recorded cross-layout whole-transaction counterexamples |
| E04 | 399/399 targets and 4/4 ablations; `artifact_ready=false` and `h6_s=false` remain |
| E06 | Production timing and diagnostic attribution are separate; paper residual statistics use five workloads |
| E07 | Expected rejections, denominators, negative benefits and calibration disclosures retained |
| E07-G6 | Registered minimal-return study; raw `PRELIMINARY` scope remains |
| E07-G7 | Final measurement PASS, 480/480 sequences; statistics-only `science_pass=false` retained |
| E08 | Bounded consistency, representatives and crossover pass; general H6/full-event proof unverified |
| E09 | Application service time and PGO holdout results are not ledger TPS |
| E10 | 420 formal samples, `science_pass=true`; `publication_ready=false`, quick skipped |

## Verify and redraw

Recorded environment: Python 3.11.0rc1, Matplotlib 3.10.1, NumPy 2.4.6,
fontTools 4.65.0. Full pins are in `plot-requirements.txt`. To compare the redrawn figures byte for byte with the published files, follow the [final plotting environment instructions](../README.md#install-the-frozen-plotting-environment).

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

Two independent renders used `PYTHONHASHSEED=1` and `2`; all 60 outputs matched.
All 191 original experiment macros matched the publication rendering. Relocation
verification is recorded separately. These checks do not replay native execution.

`publication-files.json` inventories every file except itself. `SHA256SUMS` covers
payload files except itself and `publication-files.json`, avoiding cyclic hashes.

## Native raw availability

The inventory covers 376,606 regular files, 314 symbolic links,
125,389,546,481 logical bytes (116.78 GiB) and 39 retained
run roots. Actual file bytes were hashed, including retained negative records.
Caches/dependencies outside these roots are outside the inventory.

No verified public native-raw retrieval endpoint is configured. Git delivers this
result/redraw package, selected receipts and the inventory. **Complete native raw
download and offline native replay are not delivered or claimed.** Original local
evidence remains in `experiments/results/`. A later raw attachment needs a fixed
asset name, size, SHA-256, verified retrieval and suitable access permissions.
