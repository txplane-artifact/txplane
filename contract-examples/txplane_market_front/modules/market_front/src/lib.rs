//! Single-member `market_front` BPA.
//!
//! Entry `market_front::buy_demo` records a purchase request. The executable
//! cross-contract demonstration lives in `txplane_object_market`.

#![no_std]
#![no_main]

extern crate alloc;

pub mod market_front {
    include!("market_front.rs");

    // Generate the CallEnvelope adapter and derive EntryID/signature/symbol
    // metadata from the same declaration, just like the other SDK examples.
    txplane_runtime::txplane_domain_entry!(
        module = "market_front",
        entries {
            0 => buy_demo(u32, u32),
        }
    );
}
