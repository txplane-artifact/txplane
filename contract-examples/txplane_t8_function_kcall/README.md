# T8 FunctionKCall fixture

`merkle_verify` is an independent RV32IM PIC `ET_DYN` function module.  It
uses the four-register `FunctionKCallAbiV1` entry contract and calls only the
stable `HCALL_COMPUTE_SHA256` operation.  Its TXAR metadata declares:

- `ModuleID=32`, `ModuleKind=FUNCTION`;
- one export (`ExportID=0`, `abi_ref=1`);
- a 96-byte request (`leaf || sibling || expected_root`) and one-byte result;
- errors `0x8301` (invalid request) and `0x8302` (hash failure);
- HCALL `0x83000001` (SHA-256), current HCALL family version 2
  (packed ABI requirement `0x10002`). The packer derives this requirement from
  the shared Stable ABI V1 descriptor when `--hcall-abi` is omitted.

Run:

```bash
make -C contract-examples/txplane_t8_function_kcall check
```

This produces the standalone FUNCTION artifact
`modules/merkle_verify/out/merkle_verify.txar`, a copy at
`out/merkle_verify.txar`, and the ordinary user-contract BPA
`out/txplane_t8_function_kcall.bpa`. The `function_caller::verify_known_pair`
entry issues dynamic KCALL `0x830` through `txplane-runtime`; it contains no
host shortcut.

The current chain/VM path loads the FUNCTION artifact and the ordinary
caller can execute it. Run from the repository root:

```bash
./scripts/regression/regression.sh --bpa contract-examples/txplane_t8_function_kcall/out/txplane_t8_function_kcall.bpa \
  --module function_caller --function verify_known_pair \
  --function-module contract-examples/txplane_t8_function_kcall/out/merkle_verify.txar \
  --function-kcall-id 0x830
```

Expected: Committed, with the known-pair check succeeding. This dynamic-ID
example complements the constant KCALL 100 caller in txplane_t8_governance;
neither is an expected VM-loader failure. The module includes intentional
fault probes for acceptance testing and is not a general-purpose production
Merkle library. Governance activation is covered by the separate governance
probe and the authoritative vm/scripts/e2e-txplane-t1-t8.sh suite.
