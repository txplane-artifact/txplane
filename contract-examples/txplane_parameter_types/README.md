# Vector argument acceptance

This fixture supports `Vec<u32>` alone or as the final argument after u32 scalars: at most 1,024
items, 4,096 decoded bytes and 4,098 encoded bytes. Canonical encoding is ULEB128 item count plus
little-endian u32 values; an empty vector is `00`. Entry-table signatures use `sum(Vec<u32>)` and
`sum_with_base(u32, Vec<u32>)`. The chain type is `vector<u32>`; one CLI argument can be
`--param '[1,2,3]'`. SDK `codec::to_bytes(&values)` encodes a previously bounded vector.

`value_probe::relay` executes A/B/A with two repeated B-to-A calls. `value_caller::nested_invalid`
supplies malformed child parameters: Kernel must terminate before the handler runs. Invalid Entry
ABI is not a recoverable business error.

From repository root:

```sh
CARGO_NET_OFFLINE=true python3 scripts/regression/regression-parameter-types.py
```

`--skip-build` reuses matching current-source artifacts. Results under
`target/parameter-types-acceptance/` bind BPA/Kernel hashes and cover 0/1/127/128/1,024 items, mixed
parameters, repeated/multilevel nesting, u32 sum overflow and malformed root/child input.
Multiple dynamic vectors, vector returns, other scalar element types and object-mixed inputs reject.
Struct and typed-object coverage belong to separate fixtures; this page makes no claim about them.
