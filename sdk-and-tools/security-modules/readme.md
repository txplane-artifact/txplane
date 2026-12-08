# Security hook fixture builds

These are fixed-policy acceptance fixtures for the current
[Stable V1 descriptor](../../common/txplane_abi/src/suite/mod.rs), typed and
[borrowed SECURITY ABI](../../common/txplane_abi/src/protocol/stable_v1/records/hook/borrowed.rs).
They are not general configurable production security policies.

## Artifacts and build commands

The [Makefile](Makefile) generates 23 ELF files plus source-identity records: 17 assembly variants
from 11 sources and six Rust effect_guards feature variants. Rust effect modules consume shared
typed Effect V2; there is no raw-address compatibility row. See the
[fixture map](#guide-sdk-and-tools-security-modules-fixtures) for exact sources and outputs.
Run from repository root after preparing assembler, readelf, Rust/LLD and offline dependencies:

| Make target | Scope |
| --- | --- |
| all | Generate ABI include, build assembly/effect ELFs, write provenance |
| check-asm-offset | Recompute shared ABI offsets and reject drift |
| check-assembly-offsets | Validate actual assembly source classification/include/offset references |
| check-output-isolation | Build six effects and check security_hook_entry dynamic symbols |
| check | Above checks plus ELF32/RISC-V checks for 17 assembly outputs |
| test-security-hooks | check plus ten exact hook tests, each required to execute once |
| clean | Remove this project's output, generated include and generator Cargo output |

Modify shared ABI/generator and regenerate; do not hand-edit field offsets.
The targeted driver uses foundation-e2e with locked/offline dependencies. It covers payload golden,
allow/deny, parameter constraints, callbacks, caller, no-reentry, GrantShape and short-circuit denial.
It requires matching `kernel/kernel.elf` and Fib BPA, or explicit TXPLANE_RISCV32_KERNEL/TXPLANE_FIB_BPA.
It does not build Kernel. Logs go to target/security-hook-smoke/run-*.

```bash
make -C sdk-and-tools/security-modules test-security-hooks
```

```bash
TXPLANE_RISCV32_KERNEL="$PWD/kernel/kernel.elf" \
python3 -B scripts/txplane-build.py run cargo test --manifest-path chain/txplane-chain/Cargo.toml \
  --features foundation-e2e --locked --offline \
  --test security_hook_profile -- --test-threads=1
```

A check/ELF build is not full real-Guest acceptance; ten tests are not every security test. Full
functional/performance boundaries are defined by the [shared testing guide](../../scripts/made_script/README.md#testing).
Record deployment, invocation, atomicity, actual configuration and timing separately.

<a id="guide-sdk-and-tools-security-modules-fixtures"></a>


## Security fixture build map

Use the current [build and verification entry](readme.md), shared
[typed hook records](../../common/txplane_abi/src/protocol/stable_v1/records/hook/typed.rs)
and [borrowed ABI](../../common/txplane_abi/src/protocol/stable_v1/records/hook/borrowed.rs).
Assembly fixtures consume offsets generated from the shared ABI through `security_hook_v4_asm.inc`.

| Source | Fixture role |
| --- | --- |
| `decision_guard.S` | Allow and deny variants |
| `argument_constraint_guard.S` | General, entryprobe and Fib argument checks |
| `fault_guard.S` | Invalid decision/error, stack overflow and budget exhaustion |
| `no_reentry.S` | Reentry scope |
| `entry_form_guard.S`, `caller_relation_guard.S` | Entry and caller constraints |
| `required_capability_guard.S`, `grant_shape_guard.S` | Capability and Grant shape |
| `callback_topology_guard.S` | Caller, ancestor and depth |
| `event_schema_guard.S`, `kcall_caller_guard.S` | Event input and KCALL caller |

The Makefile builds 17 assembly ELF variants from 11 sources. The six effect modules are generated
from the [Rust effect implementation](../../contract-examples/txplane_t7_entryprobe_v2/security-modules/effect_guards/src/lib.rs):
event obligation, effect quota, asset recipient, recipient, global transfer and Grant lineage.
Their fixed test parameters are not an arbitrary runtime policy engine. No independent current build
target should be claimed for an unlisted conceptual policy.

Update generated includes and offset checks when ABI inputs change. Build/structure checks,
real Guest component execution, chain binding/activation tests and full acceptance remain separate.
A source file or successfully packed ELF does not establish that the module ran in a transaction.
