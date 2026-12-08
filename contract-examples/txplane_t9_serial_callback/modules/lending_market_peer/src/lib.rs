#![no_std]
#![no_main]

mod lending_market_peer {
    include!("../../../fixture_codes.rs");

    fn scope_probe(value: u32) -> u32 {
        txplane_runtime::println!("t9 A.peer scope_probe mode={}", value);
        ReturnMarker::ScopeProbe as u32 | (value & MODE_MARKER_MASK)
    }

    /// H03 target: a deployment-frozen ordinary group export. Calling it must
    /// keep the caller's Frame/Slot and must not dispatch CALL_ENTER.
    #[txplane_runtime::group_export(module = lending_market_peer)]
    pub fn direct_probe(value: u32) -> u32 {
        scope_probe(value)
    }

    /// NR-C02/NR-D01 target: the same DomainID as A.liquidate but a distinct
    /// ContractHandle. B reaches this entry through the normal cross-domain gate.
    #[txplane_runtime::entry(module = lending_market_peer)]
    pub fn external_probe(value: u32) -> u32 {
        scope_probe(value)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "lending_market_peer",
        entries {
            0 => external_probe(u32),
        }
    );
}
