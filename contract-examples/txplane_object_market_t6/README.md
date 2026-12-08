# Mixed same-domain and cross-domain market calls

`market_front` and `settlement_hub` share local Domain 6; `liquidator` uses local Domain 7.
One `liquidator::liquidate_demo` invokes the following actual path:

```text
liquidator (7) --KCALL_CALL--> market_front (6)
              --group_call--> settlement_hub (6) --group_call--> market_front (6)
```

Domain numbers are BPA deployment grouping declarations, not global addresses or authority.
`market_front::buy_demo` is the separate same-domain A/B/A control.
`#[txplane_runtime::group_export(module = market_front)]` declares `market_callback(value: u32)`;
`txplane_runtime::group_call!(settlement_hub::settle_demo(seed))` declares its named import.
The collector derives GroupExportID, ImportID and parameter/return ABI using actual target metadata.

The reverse edge uses the same named macro. Its explicit `group_imports` ABI breaks the circular
build dependency without duplicating a Make edge. Source contains no numeric ImportID; machine
stubs and LinkBindingV1 use the same caller-local ID.

From repository root:

```bash
make -C contract-examples/txplane_object_market_t6 check
make -C contract-examples/txplane_object_market_t6 verify-bpa
scripts/regression/regression.sh --contract contract-examples/txplane_object_market_t6 --module liquidator \
  --function liquidate_demo --param 7
```

Verification emits a deterministic LinkBindingV1 derivation report by domain/member/ImportID,
including both endpoints and signatures. The VM loader uses the chain-frozen table. Expect successful
commit, return `seed + 46` and exactly one `cross_domain_calls`; the two group calls must not allocate
additional cross-domain Frames.
