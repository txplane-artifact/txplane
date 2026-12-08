use txplane_chain::abi::TransactionReceipt;

/// Compare the full receipt except physical cache/observer telemetry.
/// Result, fees, gas, authority, effects, events and semantic trace remain exact.
pub fn assert_canonical_receipt_eq(actual: &TransactionReceipt, expected: &TransactionReceipt) {
    let canonical = |receipt: &TransactionReceipt| {
        let mut receipt = receipt.clone();
        receipt.trace.retain(|line| {
            ![
                "txplane-suite4-cache-v1;",
                "txplane-suite4-observer-v1;",
                "txplane-k20-stack-v1;",
            ]
            .iter()
            .any(|prefix| line.starts_with(prefix))
        });
        receipt
    };
    assert_eq!(canonical(actual), canonical(expected));
}
