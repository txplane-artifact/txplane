# TxPlane

TxPlane is a research prototype for running smart contracts on an in-memory ledger. When one contract hands an object to another, the Kernel checks which contract may write it, the RV32 VM enforces access while the contract runs, and the Chain commits the resulting changes. You can follow one such handoff, including a rejected call and rollback, in the [worked example](docs/specification/README.md#who-can-write-after-a-cross-domain-call).

This repository accompanies the anonymous submission *TxPlane: A Transaction-Scoped Microkernel for Safe and Extensible Blockchain Execution*. Choose a starting point:

- **Reviewing a paper result?** [Find the result by experiment title](#find-a-paper-result), then [redraw it from the supplied data](#redraw-a-paper-figure). For a first check with just Python, [inspect the supplied observations](#check-the-supplied-data).
- **Trying the system?** [Build and run Fib(10)](#run-one-transaction) and look for 55 in the transaction output.
- **Taking new measurements?** [Preview the experiment schedule](#collect-new-measurements) before reserving a host for the full run.

## Find a paper result

Choose an experiment result from the **December 8, 2026** dataset. Open its title to inspect the archived figure or table, or pass the target in the last column to the [redraw command](#redraw-a-paper-figure). The [figure manifest][manifest] records input files and output checksums.

| Experiment result | What to look for | Redraw target |
| --- | --- | --- |
| [Execution organization][execution-organization] | Pick one workload on the x-axis and compare its three bars. They show the latency saved relative to per-frame, pooled-process and hybrid execution on the same engine. [Baseline definitions](experiments/baselines/README.md) | `E07-G7` |
| [Policy and service placement][policy-service-placement] | Start with column (a). At 1 MiB, compare host and built-in execution for the security check (top) and service (bottom). Columns (b) and (c) let you vary compute rounds and call or rule count separately. | `composites` · source panels `E07-G3`, `E07-G4` |
| [Transaction costs][transaction-costs] | The quiet build measures a 1.11 ms minimal transaction. A separate diagnostic build attributes Kernel and host-call costs. Adding values across the two builds would double-count work. | `E06` |
| [Decoupled boundaries][decoupled-boundaries] | (a) Trust groups and external calls. (b) Object handoff versus copy and copy-on-write. (c) Slot reclamation with retained history. (d) Dirty-page reset on store and resident paths. Each panel has its own baseline. | `composites` · panels `E03`, `E07-G2`, `E07-G5`, `E07-G1` |
| [Memory-backend crossover][memory-backend-crossover] | Host-MMU time divided by Software-MMU time, varying memory operations (a), active pages (b) and cross-domain calls (c). Below 1 favors Host-MMU. | `E08` |
| [Multicore execution][multicore-execution] | (a) Scaling from 1 to 32 cores. (b) Threads versus processes at eight cores. (c) Eight-core contention over four hot objects. | `E10` |

**Reading the E03 trust-group result.** The external-call sweep uses a three-member trust group (A/B/C) and a call depth of two. Read the left and right ends of the curve together. Grouping reduced latency by 32.0% when both calls stayed inside the group and increased it by 11.7% when both left. Each percentage divides the paired wall-time difference by the separate-domain p50 across 20 independent warm, callback-free pairs. Group members share permitted memory and must trust one another. [Workload definition](experiments/support/runner/domain_workloads.py) · [Estimates and confidence intervals][pairs]

| Design or experiment topic | Where to inspect the evidence |
| --- | --- |
| System design and architectural invariants | [Deployment and commit](docs/specification/chain.md), [component boundaries](docs/specification/README.md), [address space](kernel/docs/kernel-address-space-layouts.md), [authority, mediation and invariants](docs/specification/kernel.md). |
| Authorization, enforcement and live upgrades | [E02 authorization pairs](experiments/e02-authorization/README.md), [E04 coverage and ablations][e04], [E05 composition and replay](experiments/e05-composition-evolution/README.md). E04 covers 399 registered targets. |
| Backend consistency, applications and profile-guided optimization | [E08 consistency](experiments/e08-consistency/README.md) and [E09 application and holdout studies](experiments/e09-application/README.md). Use the holdout results to compare PGO on and off for each of the 22 contracts, then check the geometric mean for each backend. |

## Check the supplied data

From the repository root, run the following with Python 3. It needs no guest toolchain or plotting libraries.

```bash
python3 -B scripts/check-release-inputs.py
```

Expect `status: PASS`, **24 artifact entries, 137 inputs and 60 frozen outputs**, and `scientific_admission: NOT_EVALUATED`. To check a measurement yourself, run the [standard-library example for E02 and G4](experiments/publication/README.md#what-can-be-checked-from-the-export). Across all 99 E02 pairs, the object layout costs 1,010 more gas than the account-bound layout. Across 52 distinct G4 sampling points, 48 commit and four reach the capacity limit.

The artifact supplies the data needed to redraw the figures and recompute selected observations. The complete native run produced 116.78 GiB of files. Only selected observations and receipts are distributed. Reconstructing every original sampling distribution or auditing omitted attempts requires the full raw records. The [E02 results](experiments/e02-authorization/README.md#independent-outcomes-fees-and-family-checks) show how the two ledger layouts handle object access, transfer and revocation in the tested scenarios.

## Redraw a paper figure

For byte-for-byte comparison, use the versions recorded under `renderer` in the [December 8 figure manifest][manifest]. The final figures used Python 3.10.12, Matplotlib 3.10.9, NumPy 2.2.6 and fontTools 4.65.0. With that Python available as `python3.10`, prepare a separate plotting environment once:

```bash
python3.10 -m venv target/paper-redraw-venv
target/paper-redraw-venv/bin/python -m pip install \
  matplotlib==3.10.9 numpy==2.2.6 fonttools==4.65.0 tomli==2.2.1
```

For example, redraw the E07-G7 execution organization figure from the supplied observations and compare its PDF with the published file. Run from the repository root:

```bash
(
  set -e
  export TXPLANE_PLOT_PYTHON="$PWD/target/paper-redraw-venv/bin/python"
  batch=experiments/publication/e01-e10-fadbef80-20261208
  out=$(mktemp -d)
  ./experiments/run.sh reproduce --from-archived --dataset "$batch" \
    --target E07-G7 --verify-reproducible --output "$out"
  cmp "$out/figures/eval-g7-org.pdf" "$batch/paper/figures/eval-g7-org.pdf"
)
```

`Reproducibility verified` means the two independent renders agree. A silent `cmp` with exit code 0 confirms agreement with the archived PDF. For the policy and service placement or decoupled boundaries figure, select `--target composites` and compare the corresponding file in the table. [All plot filenames, units and calculations](experiments/support/plot/README.md#figure-and-table-lookup)

## Run one transaction

On x86-64 Linux, [install the pinned environment](scripts/README.md#build-and-test-environment) as a regular user and activate it with `source target/txplane-env.sh`. Follow the [Chain build and Fib invocation](chain/README.md#build) to compile the Kernel, contract and runner, then evaluate Fib(10). This works from an unpacked distribution with the bundled toolchains. Expect **two `Committed` results**, `returned=37000000` (55 as a little-endian integer) and `fallback_count=0`.

To see how E02 checks cross-domain write authority, [follow an object grant through Kernel, VM and Chain](docs/specification/README.md#who-can-write-after-a-cross-domain-call). On a prepared measurement host, the command below exercises both outcomes. In one case the successor gains write authority and writes 42. In the other, an invalid loan ends in `UserError` and the transaction restores the prior business state.

```bash
./experiments/run.sh --profile debug all E02 --case E02-FAMILY
```

Inspect `authorization_family.status` in the printed batch's `summary.json`. Expect `PASS`, six verified samples and three checked pairs. [Case and rollback criteria](experiments/e02-authorization/README.md#independent-outcomes-fees-and-family-checks)

## Collect new measurements

Fresh collection uses the current source and records a new batch. On a prepared Linux checkout, preview the schedule without starting any measurement:

```bash
./experiments/run.sh reproduce --full --summary
```

For a first native run, [prepare the offline dependencies](scripts/README.md#toolchain-assets-and-dependency-preparation) and allow at least 8 GiB on the E01 build output filesystem. Use a fresh output directory:

```bash
./experiments/run.sh reproduce --quick --target E01 --output experiments/results/reviewer/first-e01
```

A successful quick run reports `1/1 selected groups published`. For the **full campaign**, the December 7–8 run took **20 h 12 min** on a prepared 32-core AMD EPYC 7502. Reserve at least 24 hours of exclusive host access on comparable hardware. Host-MMU requires 4 KiB pages and E10 needs host-control permissions. [Timing by experiment](experiments/README.md#first-run-costs) · [Disk planning](experiments/README.md#disk-planning-for-a-full-campaign) · [E10 host setup](scripts/README.md#e10-host-access-and-topology)

```bash
./experiments/run.sh reproduce --full --output experiments/results/reviewer/full-run
```

## Explore the implementation

| Directory | Role in one transaction |
| --- | --- |
| [Contract SDK](sdk-and-tools/README.md) and [examples](contract-examples/README.md) | Build the package and encode calls. Start with the [byte-buffer round trip](contract-examples/txplane_bytes_roundtrip/README.md). |
| [Kernel](kernel/README.md) and [shared ABI](docs/integration/stable-abi-v1.md) | Mediate calls and grants. Admitted policy and service modules run inside the trusted Kernel boundary. |
| [RV32 VM](vm/README.md) | Execute guest instructions and enforce the memory permissions installed by the Kernel. |
| [Chain](chain/README.md) | Validate and commit staged ledger effects, or discard failed business effects. The in-memory harness excludes consensus and networking. |
| [Experiments](experiments/README.md) and [test guide](scripts/made_script/README.md) | Run workloads, inspect acceptance criteria and locate recorded results. |

For reproduction questions, open a repository issue with the dataset or archive checksum, backend, command and first failing output.

**Prototype safety:** Run experiments with synthetic assets and dedicated test accounts and keys. Do not use real assets, funded production accounts, production private keys or production credentials in the experimental environment. Any production deployment requires an independent assessment of security, reliability and operational controls. These are operational risk warnings; see [Licenses and third-party notices](#licenses-and-third-party-notices) for the terms applicable to each component.

## Licenses and third-party notices

The [OSDI 2027 review terms](LICENSE) apply by default to original TxPlane materials in this release unless a component specifies its own license. Reviewers may build from source, adjust configurations, modify local working copies as reasonably needed, run the experiments, and share relevant excerpts, logs, and results through the conference’s confidential review process. Separately licensed components, including those developed by the TxPlane team, retain their respective terms.

| Component | Source and scope |
| --- | --- |
| VM, Chain and common crates | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) |
| Kernel | The Kernel carries [MPL-2.0](kernel/LICENSE-MPL) and a [copyright notice](kernel/COPYRIGHT). Preserve both with its source. |
| SDK | The SDK workspace and runtime declare `MIT OR Apache-2.0`. Consult each package manifest for its declaration or inheritance. |

### Toolchain downloads

Distribute each toolchain with its matching `.notices.tgz` companion. The [toolchain register](sdk-and-tools/prebuilt-tools/toolchain-notices.json) lists both filenames and both SHA-256 digests. Each companion contains the component notices and a `CONTENTS.json` with the matching binary digest and the checksum of each notice file.

The Rust companion covers the compiler, standard library, Cargo, LLVM, local Move components and registry crates observed during the matching build. The cross-toolchain companion includes notices from the matching GCC, binutils, musl, GMP, MPFR and MPC sources and the build recipe. The [toolchain source distributions](sdk-and-tools/third_party/toolchains/README.md) include the source archives, checksums and build instructions.

<a id="guide-docs-reference-sources"></a>

### Reference sources and attribution

Third-party notices and license texts are supplied with the relevant components. Retain their
original wording and authorship. These links provide background and source attribution; none
replaces required local build steps or the supplied machine inputs.

| Reference | Public source |
| --- | --- |
| cloc counting tool | [Pinned upstream tool](https://raw.githubusercontent.com/AlDanial/cloc/v2.04/cloc) |
| Linux syscall license exception | [SPDX exception text](https://spdx.org/licenses/Linux-syscall-note.html) |

[execution-organization]: experiments/publication/e01-e10-fadbef80-20261208/paper/figures/eval-g7-org.pdf
[policy-service-placement]: experiments/publication/e01-e10-fadbef80-20261208/paper/figures/eval-placement-g3-g4.pdf
[transaction-costs]: experiments/publication/e01-e10-fadbef80-20261208/paper/derived/table-e06-cost-model.tex
[decoupled-boundaries]: experiments/publication/e01-e10-fadbef80-20261208/paper/figures/eval-decoupling-2x2.pdf
[memory-backend-crossover]: experiments/publication/e01-e10-fadbef80-20261208/paper/figures/eval-e08-crossover.pdf
[multicore-execution]: experiments/publication/e01-e10-fadbef80-20261208/paper/figures/eval-e10-scaling.pdf
[e04]: experiments/publication/e01-e10-fadbef80-20261208/paper/derived/table-e04-security.tex
[manifest]: experiments/publication/e01-e10-fadbef80-20261208/paper/figures_manifest.json
[pairs]: experiments/publication/e01-e10-fadbef80-20261208/data/E03/data/e03/paired-wall.tsv
