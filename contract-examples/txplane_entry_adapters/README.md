# Shared dispatch and independent entry adapters

Two members in one BPA perform the same business logic in separate protection domains:

| Member | Mode | External entry symbols |
| --- | --- | --- |
| `shared_probe` | `shared` | Three EntryIDs share `__txplane_domain_entry` |
| `independent_probe` | `independent` | `__txplane_entry_independent_probe_<function>` per entry |

Business functions use `#[txplane_runtime::entry(module = ...)]` and one entry table:

```rust
txplane_runtime::txplane_domain_entry!(
    module = "independent_probe",
    mode = independent,
    entries {
        0 => ping(),
        1 => sum(u32, u32),
        2 => call_peer(u32),
    }
);
```

The default mode is shared. IDs/symbols come from this table and are checked against actual ABI
signatures; do not maintain contradictory IDs or signatures in Cargo metadata. Defining `sum`
before `ping` tests independence from collection order. Common SDK Make/link rules and `build.rs`
select the independent ELF initial entry; external calls still use each EntryID's metadata RVA,
without falling back to ELF `e_entry`.

`ping()` returns 7, `sum(40,2)` returns 42, and `call_peer(41)` performs real cross-domain KCALL_CALL
to the peer's `sum(41,1)`, verifies 42 and prints `peer result=42`. CallImport is cross-domain binding,
not group_call. From repository root, first prepare a matching source-built `kernel/kernel.elf`:

```bash
python3 -B scripts/regression/regression-entry-adapters.py --kernel kernel/kernel.elf
# Add --offline when dependencies are cached. This script does not build the Kernel.

# Inspect already generated SDK ABI/ELF/BPA without executing them:
python3 -B scripts/regression/regression-entry-adapters.py --skip-build --skip-execution

bash scripts/regression/regression.sh --contract contract-examples/txplane_entry_adapters \
  --module independent_probe --function sum --param 40 --param 2 \
  --skip-kernel-build
```

The full regression builds SDK `0x1` ABI and the BPA; SDK component regression also schedules it.
Check names, IDs, signatures, actual ELF symbols, distinct independent RVAs and absence of a shared
stub in independent mode. Temporary mutations check missing/out-of-range/unaligned/non-RX targets;
legal-but-wrong RX targets must deploy, then reject at the SDK without business events or fallback.
Separate CLI argument-count rejection from malformed raw argument packets reaching SDK execution.

Actual deployment covers no/multiple arguments, u32 boundaries and both cross-domain directions.
Related SDK/build/metadata/packer tests reject duplicate/sparse IDs, unknown modes, conflicting
signatures, noninstruction/nonfile-backed targets. Discovery uses deterministic RV32 cfg rules;
macro-generated entry tables and guessed feature/custom cfg are unsupported.

Each expected failure needs nonzero exit and its specific diagnostic. Logs/counts are written under
`target/entry-adapter-regression/`. Skipping execution proves artifact boundaries only. The fixture
uses current `txplane.contract-manifest.v1` fields; it adds no alternate wire or runtime entry protocol.
