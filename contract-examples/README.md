# Contract examples and acceptance fixtures

These projects demonstrate the SDK or supply declared verification/experiment workloads.
Presence or successful compilation is not end-to-end acceptance. Use the
[SDK guide](../sdk-and-tools/README.md#component-usage-recipes) for the current build-to-invocation route,
and the [regression selector](../scripts/regression-sdk-contracts.sh) for its actual covered projects.

## Run an example or inspect a fixture

Run from the repository root after [environment setup](../scripts/README.md). The consumer determines which result to inspect:

| Purpose and projects | Entry | Success and evidence |
| --- | --- | --- |
| First transaction (Fib), byte-buffer call, same-domain parameters | Follow the three [starting examples](#start-here) | Fib returns 55 after a committed transaction. The other examples check returned bytes or typed parameters. |
| SDK and ledger behavior (entry adapters, market, objects, rights, types, governed business, Coin, trust groups and negative jump) | `bash scripts/regression-sdk-contracts.sh` or the focused consumer in the project README | Inspect the final pass/expected-failure counts and the per-case logs in `target/sdk-contract-regression/`. A typed rejection is the expected result for a negative case. Coin has a [placement-specific gate](txplane_coin_acceptance/README.md). |
| Stable acceptance (foundation, T6 market, T7/T8 probes, T9 serial callback, T10 acceptance) | `bash vm/scripts/e2e-txplane-stable-v1.sh` | Read the named stage and case in the run's reported results directory. Building its BPA alone verifies packaging. |
| Domain tradeoff / control security / private reset / IPC object / frame reuse and controls / execution organization and lifecycle | `./experiments/run.sh reproduce --full --target TARGET` with `E03`, `E04`, `E07-G1`, `E07-G2`, `E07-G5` or `E07-G7` respectively | Inspect the selected unit's manifest, native checks and paired results. [Experiment index](../experiments/README.md#directory-and-claim-index) |
| Performance drivers (counter, business, market, sensitive and steady workloads) | [Quick-perf guide](../scripts/performance/README.md#build-and-inspect) and `python3 -B scripts/quick-perf.py --list` for supported cases | The chosen output directory contains the report and underlying observations. For the [orthogonal compute fixture](txplane_perf_orthogonal/README.md) and [loop-mix guest](txplane_loop_mix/README.md), use their own drivers and input bounds. |

## Start here

| Example | What to try |
| --- | --- |
| [Bytes roundtrip](txplane_bytes_roundtrip/README.md) | Follow the build and test commands to pass fixed-size bytes across domains, check every returned byte and exercise the declared heap limit. |
| [Fib](txplane_fib_entry/modules/fib/src/lib.rs) | [Deploy and invoke Fib(10)](../chain/README.md#deploy-and-invoke-fib) for a single scalar transaction. The returned little-endian word represents 55. |
| [Same-domain parameters](txplane_group_parameters/README.md) | Pass a vector, struct or string between members of one domain and run the group ABI checks. |

## SDK capability examples

| Project | Capability |
| --- | --- |
| [Entry adapters](txplane_entry_adapters/README.md) | Shared and independent entry adapters, parameters and cross-domain returns |
| [Market front](txplane_market_front/README.md) | Purchase-request recording |
| [Object market](txplane_object_market/) and [T6 fixture](txplane_object_market_t6/README.md) | Object calls, group calls and settlement across mixed domains |

## Acceptance fixtures

For the T7 probes and T8 governance, function and upgrade fixtures, run
`bash vm/scripts/e2e-txplane-t6-t8.sh` from the repository root.
The standalone run writes `acceptance-cases.txt` and `artifact-manifest.json` under
`target/t6-t8-e2e/runs/<run-id>/`. Match the case verdict to the fixture and entry under test.
For [T9](txplane_t9_serial_callback/README.md) and [T10](txplane_t10_acceptance/README.md),
use their own stage and its reported evidence directory.

| Project | What it checks |
| --- | --- |
| [Fib with an argument](txplane_fib_entry1/modules/fib/src/lib.rs) | `fib_boot_with_argument(u32)` at EntryID 0 returns no value. Used by the SDK, security and parallel fixtures. |
| [Entry probe](txplane_t7_entryprobe/README.md) | Ordinary USER entry, visibility, parameter, event and object-view fixture |
| [Typed module fixture](txplane_t7_entryprobe_v2/README.md) | Entry metadata plus independent SECURITY TXARs; distinct from the ordinary probe |
| [Serial callbacks](txplane_t9_serial_callback/README.md) | Independent coverage manifest, bindings, lifecycle and performance gates |
| [Capacity](txplane_capacity_boundaries/README.md) | Artifact/handoff checks, not authoritative runtime load admission |
| [Object rights](txplane_owner_rights/README.md) | Permission counterexamples and actual-consumer report contract |
| [Governed business](txplane_governed_business/README.md) | Governance/activation/configuration and replay expectations |
| [Frame reuse](txplane_frame_reuse/README.md) | RV32 guest capacity under sequential and nested calls |

## Performance and experiment workloads

[Shared counter](txplane_perf_counter/README.md) measures persistent increments and reads for two
accounts on matching backends. Quick-perf and the ledger benchmark also use the scalar Fib example above.

### Frame-reuse experiment guests

E07 uses separate guests to measure frame reuse and check its correctness. The directories below
are also inputs to recorded experiments; use the capability name to select a guest.

| Capability | Fixture | What it checks |
| --- | --- | --- |
| Private page isolation | [Canary guest](txplane_frame_reuse_p2/README.md) | Checks data, BSS, heap and stack canaries after nested calls return. |
| Effect attribution after slot reuse | [Lineage guest](txplane_frame_reuse_p3/README.md) | Associates an earlier frame's object update and event with that frame after its slot is reused. |
| Recovery after a failed call | [Terminal recovery guest](txplane_frame_reuse_p4/README.md) | Exercises panic, fault, out-of-gas and policy denial, followed by a recovery call. |
| Baseline call cost | [Control guest](txplane_frame_reuse_p5_controls/modules/root_a/src/lib.rs) | Provides a minimal constant return and a runtime Fibonacci control at input 10. |

The [build workspace inventory](../scripts/stable-build-workspaces.json) defines exact consumers.
Do not delete a fixture because its name resembles another or it is absent from one SDK regression.

## Shared build configuration

The canonical configuration files live under
[`txplane-build/config`](../sdk-and-tools/crates/txplane-build/config).
Projects reference them through relative symlinks while Cargo discovers each project's own `.cargo`.

| File | Use |
| --- | --- |
| `contract-domain-entry.toml` | Explicit `__txplane_domain_entry`, including performance projects |
| `contract-build-entry.toml` | Entry selected by project build script |
| `contract-static-runtime.toml` | Static libc/libatomic for foundation/object-market projects |
| `security-entry.toml` | `security_hook_entry` modules |
| `security-entry-no-outliner.toml` | Selected security fixtures with machine outliner disabled |

RV32 target JSONs are under `targets/rv32im` and `targets/rv32im-ilp32`. The latter explicitly selects
ilp32; existing target names/output subdirectories remain meaningful. Do not merge distinct linker
policies or introduce a parent `.cargo/config.toml` that changes independent Cargo configuration scope.
The `RISCV_TOOLCHAIN` override is resolved by the existing module/linker wrappers.

Projects using the common domain layout symlink `.platform/txplane-domain.ld` to the SDK's shared
script; dedicated foundation/object-market/governance/group layouts remain distinct. Source exports
must include symlink targets or dereference them safely. Prepared Guest snapshots record resolved
bytes and original link identity; shared config/linker inputs participate in compilation identity.

Current Stable domain-entry projects enable `txplane_stable_entry` and register its check-cfg.
Their ordinary `#[entry]` exports the checked one-byte metadata marker; actual execution uses
`txplane_domain_entry!`. Collector validates marker and dispatcher, packer validates callable entries.
Build ELF/ABI/BPA with matching current SDK/tools. System runtime and SECURITY/FUNCTION projects
have separate configurations. Metadata-only collection registers the cfg without enabling it.

`make clean` removes only project-generated outputs/metadata/state, retaining shared Cargo caches,
including external `CARGO_TARGET_DIR`. Explicit cache removal is a separate action. Specialized
module package/cache rules follow their own entry points. A failed build must not copy an old ELF;
Cargo JSON identifies actual artifacts, including when cache paths contain spaces.

From the repository root:

```sh
python3 -B scripts/tests/test_contract_build_hygiene.py
python3 -B scripts/tests/test_security_artifact_freshness.py
python3 -B scripts/tests/test_sdk_contract_target_profile.py
python3 -B scripts/tests/test_sdk_contract_cargo_artifacts.py
```

These are build-contract checks. Real deployment, current Grant/fee/effect checks and full experiment
qualification remain with their actual consumers.
