//! Single-source signed prices. Readers fetch the price through a real contract call. Freshness uses the node
//! epoch.
#![no_std]
#![no_main]
include!("../../../signed_quote_words.rs");

mod app_price_oracle {
    include!("../../../business.rs");
    use txplane_runtime::{entry_adapter, object, tx_context, vector::Vec};

    const REPORTER: [u8; 32] = [
        186, 249, 248, 54, 86, 91, 117, 225, 108, 150, 237, 97, 169, 34, 164, 172, 134, 67, 226,
        170, 43, 209, 62, 75, 247, 184, 56, 174, 219, 223, 74, 254,
    ];
    const TTL: u64 = 2;

    fn fresh(published: u64) -> bool {
        tx_context::epoch()
            .checked_sub(published)
            .is_some_and(|age| age <= TTL)
    }

    #[txplane_runtime::entry(module = app_price_oracle)]
    pub fn read_price(feed: u32) -> u32 {
        let [_, expected, sequence, published, price, _] =
            words(object::lookup_by_bound_state_key(1));
        if u64::from(feed) != expected || sequence == 0 || !fresh(published) {
            fail(1190, b"missing or stale feed");
        }
        price as u32
    }

    #[txplane_runtime::entry(module = app_price_oracle)]
    pub fn publish(report: Vec<u32>) -> u32 {
        if report.len() != 22 {
            fail(1191, b"quote shape");
        }
        let feed_object = object::lookup_by_bound_state_key(1);
        let [instance, feed, last, last_epoch, _, _] = words(feed_object);
        let (seq, published, price, confidence) = (
            u64::from(report[2]),
            u64::from(report[3]),
            u64::from(report[4]),
            u64::from(report[5]),
        );
        if u64::from(report[0]) != instance
            || u64::from(report[1]) != feed
            || price == 0
            || price > 1_000_000
            || mul(confidence, 20) > price
        {
            fail(1192, b"quote identity, value or confidence");
        }
        if seq <= last || published < last_epoch || !fresh(published) {
            fail(1193, b"quote sequence or publication epoch");
        }
        if !super::verify_words(b"E09PRC01", &report[..6], &report[6..], &REPORTER) {
            fail(1194, b"quote signature");
        }
        store(
            feed_object,
            &[instance, feed, seq, published, price, confidence],
        );
        event(1, seq, price);
        report[2]
    }

    #[txplane_runtime::entry(module = app_price_oracle)]
    pub fn audit(_: u32) -> u32 {
        let [_, _, seq, _, price, _] = words(entry_adapter::object_input(0));
        event(2, seq, price);
        seq as u32
    }

    txplane_runtime::txplane_domain_entry!(module = "app_price_oracle", entries {
        0 => read_price(u32), 1 => publish(Vec<u32>),
        2 => audit { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
