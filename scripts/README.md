# Repository scripts

| Task | Entry point |
| --- | --- |
| Set up the build and test environment | [Installation](#build-and-test-environment) and [installer modules](environment/) |
| Generate contract test fixtures | [Fixture generators and inputs](fixtures/) |
| Build with the project configuration | [Build wrapper](txplane-build.py) |
| Build the native VM or inspect artifact provenance | [Build tools](build_tools/) |
| Run a single contract or the workspace regression | [Regression runner](regression/regression.sh) |
| Run SDK and contract regressions | [Activate the environment and run the suite](#run-sdk-and-contract-regressions) and [individual checks](regression/) |
| Inspect RV32 code generation or MMU measurements | [Diagnostic tools](diagnostics/) |
| Run script unit tests | [Test modules](tests/), e.g. `python3 -B -m unittest discover -s scripts/tests -p "test_sdk_*.py"` |
| List the T9 acceptance cases | `vm/scripts/e2e-txplane-9.sh --list` ([acceptance tools](acceptance/)) |
| Select verification jobs | [Verification guide](made_script/README.md) |
| Collect performance diagnostics | [Quick performance and Host-MMU](performance/README.md) |
| Train and evaluate VM PGO | [PGO training](performance/pgo.md) |
| Prepare and run E06 operators | [E06 operations guide](../experiments/e06-cost-breakdown/operations.md) and [operator scripts](e06/) |

## Build and test environment

Run from the checkout root on x86-64 Ubuntu or Debian with Python 3.10 or newer. Preview the installation before choosing a writable prefix. For a source-only archive, [prepare the matching toolchain assets](#toolchain-assets-and-dependency-preparation) before the user installation step. Paths containing spaces are supported by the installer.

```sh
bash scripts/install-env.sh --dry-run --install-prefix "$PWD/target/tools"
```

After reviewing the plan, provision the system packages if needed:

```sh
sudo bash scripts/install-env.sh --system-only
```

On a fresh checkout or in a new container, run the following once as the regular user who will build and test TxPlane. The installer creates `target/`, fetches the locked Cargo dependencies, and writes `target/txplane-env.sh` for this checkout. A plain `--check` reopens the installation and reports `ENV_READY` when its checks pass.

```sh
bash scripts/install-env.sh --skip-system --install-prefix "$PWD/target/tools" &&
  bash scripts/install-env.sh --check
```

A regular account with sudo can combine the system and user installation in one invocation. To check a different installation prefix, pass it explicitly with the component overrides used there.

## Run SDK and contract regressions

From the repository root, run this in each new Bash session as the user who installed the tools. This also applies when opening a new shell in an existing container.

```bash
source target/txplane-env.sh &&
  bash scripts/regression-sdk-contracts.sh
```

The regression script inherits the calling shell's environment and uses Cargo offline by default. Sourcing the file selects the prepared Cargo cache (`CARGO_HOME`), Rust toolchains (`RUSTUP_HOME`), cross-toolchain (`RISCV_TOOLCHAIN`) and executable search path (`PATH`). You can run the suite again in the same shell without repeating the activation.

If the file is missing, complete the [user installation](#build-and-test-environment) in this checkout. Rerun the installer if the checkout or toolchains move. Direct Cargo, Make and Python commands use the same shell activation. The experiment and strict entry points load the generated environment themselves.

## E10 host access and topology

Native E10 measures from one physical core to the largest usable budget, with five distinct intermediate budgets when available. A 32-core host retains 1/4/8/12/16/20/32 and must have a spare eligible logical CPU (such as an SMT sibling) to isolate its 32-core endpoint. Smaller allocations with fewer than seven usable cores measure every integer budget once. The host must provide a separate logical CPU for housekeeping and exclusive access to cgroup v2 CPU partitions, readable per-CPU device interrupt counters, a running irqbalance management socket and a cpufreq driver offering the performance governor. The installer provisions a versioned, root-owned guardian under `/usr/local/libexec/txplane-e10/` and a sudoers rule for that executable and the invoking account. Root privileges are limited to host isolation, process attachment and recovery. When the guardian source changes, repeat the administrator step. The optional historical frequency probe additionally needs matching-kernel `perf` (`--with-perf`).

On the dedicated E10 machine, run the administrator step from the account that will collect measurements. Then check the user installation and its host-control access:

```sh
sudo bash scripts/install-env.sh --system-only --with-e10-host-control
bash scripts/install-env.sh --check --with-e10-host-control
```

The following checks are read-only. The first prints the registered sampling points and available host topology. The second checks noninteractive access and the kernel interfaces before a long run. If the cpuset controller or irqbalance socket is unavailable, enable the root cgroup's cpuset controller or start the distribution's irqbalance service on the dedicated host, then repeat the check.

```sh
./experiments/run.sh reproduce --full --target E10 --summary
python3 -B experiments/support/runner/e10_host_access.py preflight
```

## Toolchain assets and dependency preparation

The public distribution includes the Stage1 compiler, the RISC-V musl tools and their two
notice archives under `sdk-and-tools/prebuilt-tools/`. The installer uses these bundled files and verifies the size and SHA-256
of each selected file against the [toolchain catalog](../sdk-and-tools/prebuilt-tools/toolchain-notices.json).
`bash scripts/install-env.sh --dry-run` shows the configured Git source.

For a source-only download or CI, use a supplied asset URL or a verified cache. To assemble
the assets from a maintainer checkout, set `TEAM_ASSET_REMOTE` to the Git URL that contains
the packages, maintainer baseline and supplement inputs. In a clone where `origin` is that repository,
use `export TEAM_ASSET_REMOTE="$(git remote get-url origin)"`. The following command reads the branch in the
[asset manifest](../sdk-and-tools/prebuilt-tools/asset-batch.json) once, takes all four files from that
revision and rebuilds the paper supplement from the same revision. It checks all five
files and their combined Git tree before making the new output directory available.

```sh
mkdir -p target
stage_dir=$(mktemp -d "$PWD/target/toolchain-download.XXXXXXXX")
asset_base=$(python3 -B scripts/environment/toolchain_assets.py stage-git \
  --remote "${TEAM_ASSET_REMOTE:?set the supplied asset Git URL}" \
  --output "$stage_dir/assets") && export TXPLANE_TOOLCHAIN_BASE_URL="$asset_base"
```

For an offline installation, copy the verified assets, set `TXPLANE_TOOLCHAIN_CACHE` to
that directory and unset `TXPLANE_TOOLCHAIN_BASE_URL`. The following commands verify each
tool together with its notices. A size or SHA-256 mismatch means the catalog and the
selected files must be brought back to the same revision before installation.

```sh
python3 -B scripts/environment/toolchain_assets.py resolve stage1
python3 -B scripts/environment/toolchain_assets.py resolve musl
```

Compiler and cross-toolchain sources are distributed in this repository. The first command prints the directory containing all three verified musl components. The second prints the verified Rust source archive. Follow the build instructions in each source directory.

```sh
python3 -B scripts/environment/toolchain_assets.py resolve-source musl
python3 -B scripts/environment/toolchain_assets.py resolve-source stage1
```

Both Python environments use the plotting versions in `experiments/requirements.txt` and the transitive pins in `scripts/toolchain-python-constraints.txt`. Python 3.10 uses compatible versions. Check mode verifies the installed versions against both files. For byte-for-byte figure reproduction, use the [plotting environment recorded for the selected publication dataset](../experiments/publication/README.md#install-the-frozen-plotting-environment). Do not replace the installer's checked dependencies to force a redraw comparison.

The install reads the Rust channels, components and targets from the component configurations. It fetches Cargo dependencies using the workspace locks, including the guest standard libraries used by `build-std`, and checks them with `--locked --offline`. The installer also prepares and verifies the pinned cloc 2.04 used by the full campaign source census. Supply `TXPLANE_CLOC_BIN` if the upstream download is unavailable. The host tools `gen_contract_meta` and `rust_bpa_pack` are built from the checkout. Cold preparation needs the Rust distributions, Cargo and Python package sources. Check mode writes a new report.

| Location or option | Effect |
| --- | --- |
| `--install-prefix DIR` | Installs stage1 under `DIR/stage1` and musl under `DIR/riscv32g-musl-new`. Cargo and rustup default to `DIR/cargo` and `DIR/rustup` for an explicit prefix. Existing explicit `CARGO_HOME`, `RUSTUP_HOME` and `RISCV_TOOLCHAIN` settings take precedence for their respective components. |
| Default user installation | Uses the user's `~/opt` prefix and current Cargo and rustup homes. An existing mismatched stage1 causes an error. Choose a fresh prefix or explicitly use `--replace-stage1` after stopping any builds using it. |
| `target/quick-perf-venv` and `experiments/.venv` | Checkout-local Python environments. Existing incomplete, nonempty environments require inspection before reuse. |
| `target/txplane-env.sh` | Shell settings for the installed tools and caches. [Activate before SDK and contract regressions](#run-sdk-and-contract-regressions) and direct tool commands. |
| `target/environment-setup/<run>/` | Contains `install.log`, `summary.json` and, when produced, the toolchain and lock verification reports. Administrator-only runs log under the system temporary directory. |
| `--with-perf`, `--with-storage-tools` | Request matching performance tools or archive utilities. PMU access, machine settings and data mounts are prepared separately. |
| `--smoke` | After environment verification, run one software/hardware-MMU Fib-10 check and save the results. |

A successful install reports `ENV_READY`. An unpacked source package can then use the
[component build and invocation recipe](../chain/README.md#build) without initializing Git.
The recipe requires the locked Guest standard-library dependencies as well as product workspace
dependencies. The verification scheduler's execution and provenance-dependent collection use a Git
checkout; `--smoke` invokes that scheduler, so run the documented direct example for a source package.
The public functional suites have their own entry point, `./scripts/test.sh --list`. If a cold fetch reports a stale Cargo lock, the install records the workspace and returns failure; resolve the source/lock mismatch and rerun. For a stage1 identity check alone, run `python3 -B scripts/build_tools/check-build-toolchains.py --metadata-root PATH/TO/stage1`. For installer-only tests, run `python3 -B scripts/tests/test_install_env.py`.

## Running checks

List selections in a checkout or unpacked source archive. In a Git checkout, execute the selected checks after activating the environment. The scheduler takes an isolated snapshot and prints the path to its stage report. Check the reported source commit and snapshot kind when sharing a result.

```bash
./scripts/test.sh --list
./scripts/test.sh quick --list
./scripts/test.sh component toolchain
./scripts/test.sh group serial-callbacks --list
./scripts/test.sh integration
```

For automation, `./scripts/test.sh matrix 'smoke,build software-mmu' --list-ids` prints one job ID per line in execution order. If selectors share a job, its ID appears once. Candidate CI uses these IDs to check backend coverage and populate its run summary.

Use `group fib` for a representative contract build, deployment and invocation. Use `dedicated` selections on the machine specified for that check. Interrupting a run leaves its logs in the result directory. Rerunning creates a separate result. To use a fixed source in CI, set `VERIFY_CANDIDATE_SHA` to the full commit and start from a clean checkout.
