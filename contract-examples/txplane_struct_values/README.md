# Struct values and String arguments

The actual contract compiler/collector/BPA/chain/Kernel encode fields in declared order, independently
of Rust memory layout. Plain values carry no object authority. `#[txplane_runtime::entry_value(id=1,
version=1)]` on local `Patch { price:u32, quantity:u32 }` derives entry decoding and BCS support.
Do not stack derives that generate the same traits. Entry tables use ordinary signatures such as
`patch(Patch)`, `order(Order)`, `text(String)` and `mixed(u32,Patch,Patch)`.

| Item | Current rule |
| --- | --- |
| Struct | Local named nongeneric type, 1–64 fields |
| Fixed fields | u32 |
| Dynamic field | At most one final Vec<u32> or SDK String |
| Dynamic parameter | Dynamic struct, vector or String must be final function argument |
| Vector | At most 1,024 u32 / 4,098 encoded bytes |
| String | At most 4,096 UTF-8 bytes / 4,098 encoded bytes |
| Schema | Explicit ID1–32767, version1–255, unique ID/version per member |
| Field name | Unique ASCII identifier, at most 63 bytes |
| Whole call | Also bounded by128 top-level positions, 16 KiB data and actual Profile |

String limits count bytes: 1,024 four-byte emoji exactly fill 4,096. Empty and U+0000 are valid;
invalid UTF-8, excess length, truncation, noncanonical lengths and trailing bytes reject. SDK JSON
has a separate32 KiB parsing-text budget. Nested structs, multiple dynamic fields, bool/other integer
fields, struct arrays/returns, String returns and object-mixed inputs are unsupported here.

Metadata preserves complete ordered schemas, such as `struct_u32<1,1;price,quantity>`,
`struct_u32_string<2,1;id,name>` and `struct_u32_vec<3,1;base,values>`. Fixed u32 values are little-endian;
String uses ULEB128 byte count plus UTF-8, vectors use item count plus u32 bytes. Values do not repeat
schema tags. Import/target ID/version/order/dynamic-kind disagreement rejects deployment. Change
schema version when meaning/order/units change; do not reinterpret another schema silently.

All canonical/length checks precede allocation and handler execution; dynamic-field BCS bounds are
checked before first write. String uses an explicit validated EAP3 plan for inputs without object slots;
it cannot transport object rights. Other declared value kinds keep their own checked wire plans.

The compiler can flatten struct paths in a Rust module named like its crate. This fixture separates
library target from publication identity:

```toml
[package]
name = "struct_probe"
[lib]
name = "struct_probe_guest"
```

Set `CARGO_ARTIFACT_NAME = struct_probe_guest` in its module makefile. Rust internal module,
`#[entry(module = struct_probe)]`, entry table and publication identity still use `struct_probe`.
Formal builds check logical module/package agreement.

```sh
CARGO_NET_OFFLINE=true python3 scripts/regression/regression-struct-values.py
```

With matching current-source artifacts, `--skip-build` is available. Results/commands and BPA/Kernel
hashes are in `target/struct-values-acceptance/results.json`. Coverage includes64-field boundaries,
empty/max String/vector fields, UTF-8/NUL, mixed/repeated/multilevel calls, schema mismatch,
strict JSON fields, malformed payload and nested-call event rollback. CLI examples are
`--param '{"price":7,"quantity":2}'` and `--param 'hello🙂'`; JSON order may differ, wire order may not.
Missing/duplicate/unknown fields and wrong types reject. Use `--payload-hex` for malformed raw input.
