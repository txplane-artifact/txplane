//! Prelink manifest tests independent of retired execution backends.

use txplane_chain::abi::{
    ArgumentLayout, EntryAbi, EntryLoader, PrelinkEntrySignature, PrelinkParamKind,
};

#[test]
fn prelink_dynamic_entry_is_versioned_and_signature_driven() {
    let entry = EntryAbi::prelink_dynamic(
        "entry_fib_fib_boot_with_params",
        "fib",
        "fib_boot_with_params",
        ArgumentLayout::RawBytes {
            min_len: 1,
            max_len: 10,
        },
    );
    assert_eq!(entry.abi_version, 2);
    assert!(matches!(entry.loader, EntryLoader::PrelinkDynamic { .. }));

    let signature = PrelinkEntrySignature {
        module: "fib".to_owned(),
        function: "fib_boot_with_params".to_owned(),
        entry_id: 2,
        external_entry_offset: 0,
        visibility: Default::default(),
        caller_contract_artifact_ids: Vec::new(),
        security_bindings: Vec::new(),
        params: vec![PrelinkParamKind::U32],
        returns: Vec::new(),
        access_plan: Default::default(),
    };
    assert_eq!(signature.params, vec![PrelinkParamKind::U32]);
}
