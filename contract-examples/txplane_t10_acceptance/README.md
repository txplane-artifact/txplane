# Real object and execution-cache acceptance workload

Artifacts use the current SDK, collector and BPA packer; no handwritten ABI or substituted ELF.
`cache_probe::object_work` receives the object VIEW bound at key 1 and a u32 mode:

| Mode | Required behavior |
| --- | --- |
| 0 | Read only; no body update |
| 1 | Increment first u32 |
| 2 | Increment then restore; write evidence must remain set |
| 3 | Write then panic; ledger business state rolls back atomically |
| 4 | Transfer without body write to account 77; requires matching transferable type/rights |

From repository root:

```sh
make -C contract-examples/txplane_t10_acceptance all verify-bpa
```

Formal acceptance builds in an independent source checkout through
`vm/scripts/build-stable-t10-artifacts.sh`; leftover local output is not provenance.
`build-cross.py` creates two separate domains borrowing/writing the same object.
`build-observe.py` creates 0/1/2/8/9/20-object entries, a real Observe SECURITY and direct-output FUNCTION.
`cache_probe::direct_work` enters FUNCTION through KCALL and checks SHA output, range/capacity,
OOG, dirty pages and Slot reuse. Multi-member preload uses the three-member trust-group directory
with only two members in the loaded closure. These artifacts serve 46 row-level assertions;
build success does not execute them.

Custom VIEW decoders declare `with: decode_views, parameters: (u32)` (or `decode_view`).
`parameters` describes the Rust business signature; object_slots and decoder validate VIEWs.
A `with:` decoder without parameters declares a zero-argument handler; Cargo metadata cannot replace
the actual Rust function signature.

Run `bash vm/scripts/e2e-txplane-t10.sh` from the repository root. Read the per-case results in the printed evidence directory. A full pass reports zero product failures, infrastructure failures, missing cases and fallbacks.
