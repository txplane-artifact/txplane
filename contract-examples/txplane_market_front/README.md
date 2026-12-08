# Single-member market request example

The logical module is `market_front`; deployment assigns PackageID. [The member entry table](modules/market_front/src/lib.rs) declares
`0 => buy_demo(u32,u32)` using `txplane_domain_entry!`. [The handler](modules/market_front/src/market_front.rs) logs the price/fee
request with event-backed printing; it does not execute settlement. For actual cross-domain
`market_front -> settlement_hub`, use the [two-member `txplane_object_market` project](../txplane_object_market/).

`#[entry]` marks the business function and the entry table generates the shared
`__txplane_domain_entry` adapter. Tooling derives EntryID/symbol/parameter metadata from that source;
do not duplicate the table in Cargo metadata or substitute a plain function address.

The relative `.platform/txplane-domain.ld` link selects the SDK common domain layout. `build.rs`
passes it to the musl linker for page-separated RX/R/RW ET_DYN output. Build in this directory with
`make`, `make check`, `make verify-bpa`; or invoke from repository root:

```bash
./scripts/regression/regression.sh --contract contract-examples/txplane_market_front \
  --module market_front --function buy_demo --param 1000 --param 250
```

Expect both deployment/invocation Committed and event text
`market_front: purchase request price=1000 fee_bps=250`. Component regression rebuilds and verifies
the BPA before executing this two-argument entry.
