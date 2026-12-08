# Independent Coin FUNCTION module

This RV32IM PIC ET_DYN module shares `common/txplane_coin` and
`txplane-function-sdk::objects::CoreObjects`; it does not implement business through USER KCALLs
or a Host Coin bridge. From repository root:

```bash
make -C sdk-and-tools/crates/system-bpa/coin-service check
```

Outputs are `out/coin-function.so` and `target/coin-function.txar`: ten Coin exports, nine known
Core-leaf imports and no direct business HCALL. `check-format` uses verify-function for format/ELF;
`check-target` adds Stable V1 stack/call-closure checks. `check` runs both. SECURITY verify does not
accept FUNCTION artifacts. Format/static preflight is not runtime capability, governance or execution PASS.

Explicit module placement builds Kernel with FUNCTION_LOCATION=kernel-module and installs the
artifact through runner --basic-coin --coin-function-module. Ten Coin KCALLs bind module exports;
four context services remain Core. Missing modules/bindings do not fall back to built-in Coin.
Current default placement is kernel-builtin. Full recipes and split/join/split checks are in the
[SDK Coin guide](../../../README.md#coin-placement); MMU choice does not select Coin placement.

The synchronous module-to-Core gate is neither USER group calling nor HCALL. Object changes stay
transaction-private until chain validation/commit. Only known Core leaves are resolved; arbitrary
FUNCTION DAGs, automatic new-service wiring and object-operation target hooks are not promised.
