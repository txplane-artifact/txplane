//! The actual HCALL dispatcher must not leak its response or slot binding.
use super::*;
use crate::core::ecall::map_image_tests::{g5_p2_replacement_load, multi_member_load_fixture};
use crate::core::test_support::{
    TxPlaneExecutionObserver, TxPlaneFaultPoint, TxPlaneTestContext, TxPlaneTestController,
};
use host_call::memory::MemoryTransactionOps;
use txplane_abi::suite::stable_v1::memory::MemoryTxnRequestV1;

fn request(state: &mut VMState, bytes: &[u8]) {
    state
        .store_bytes(bytes, 0x1000, bytes.len() as u32)
        .unwrap();
    state.set_register(10, 0x1000);
    state.set_register(11, bytes.len() as u32);
    state.set_register(12, 0x2000);
    state.set_register(13, 0x100);
}

#[test]
fn g5_p2_hcall_before_publish_keeps_response_control_page_and_candidate_handles_private() {
    for replace in [false, true] {
        let (mut state, load, canonical, _, _) = multi_member_load_fixture();
        let replacement_load = g5_p2_replacement_load(&mut state, load, canonical);
        let create = MemoryTxnRequestV1::create_view(2, load, 0, MemoryTxnRequestV1::BYTE_LEN);
        request(&mut state, &create.to_le_bytes());
        assert_eq!(
            default_hcall_memory_batch(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_OK);
        let view = state
            .memory_views
            .backing_probe(2, &state.memory)
            .unwrap()
            .active_view_id
            .unwrap();
        let pages = state.memory_views.canonical_page_order(2).unwrap().to_vec();
        for page in pages {
            state
                .memory
                .write_bytes(page * 4096, &[0x93; 4096])
                .unwrap();
        }
        let mut tx = crate::core::memory_txn::MemoryTransaction::begin_with_images(
            &state.memory_views,
            &state.domain_images,
        );
        tx.retire_backing(view).unwrap();
        tx.commit(&mut state.memory_views, &mut state.memory)
            .unwrap();
        let operation = if replace {
            MemoryTxnRequestV1::replace_backing(
                2,
                replacement_load,
                0,
                MemoryTxnRequestV1::BYTE_LEN,
            )
        } else {
            MemoryTxnRequestV1::create_view_over(2, load, 0, MemoryTxnRequestV1::BYTE_LEN, true)
        };
        request(&mut state, &operation.to_le_bytes());
        state.memory.write_bytes(0x2000, &[0xa5; 256]).unwrap();
        let before_tables = format!("{:?}", state.memory_views);
        let before_bytes = state
            .memory
            .read_bytes(0, state.memory.logical_len())
            .unwrap();
        let before_dirty = state.memory.clone_dirty_words();
        let observer = TxPlaneExecutionObserver::new();
        let controller = TxPlaneTestController::new();
        state.install_test_support(TxPlaneTestContext::new(
            37,
            observer.clone(),
            controller.clone(),
        ));
        controller.arm_fault_for_owner(TxPlaneFaultPoint::MemoryBeforePublish, 2);
        let error = default_hcall_memory_batch(&mut state).unwrap_err();
        assert!(error.contains("injected failure before memory transaction publish"));
        assert_eq!(format!("{:?}", state.memory_views), before_tables);
        assert_eq!(
            state
                .memory
                .read_bytes(0, state.memory.logical_len())
                .unwrap(),
            before_bytes
        );
        assert_eq!(state.memory.clone_dirty_words(), before_dirty);
        assert_eq!(
            controller.fault_hits(TxPlaneFaultPoint::MemoryBeforePublish),
            1
        );
        assert!(
            !observer
                .snapshot()
                .iter()
                .any(|e| e.kind
                    == crate::core::test_support::TxPlaneObservationKind::MemoryPublished)
        );
        // Primitive retry, not continuing a guest transaction classified HostFault.
        request(&mut state, &operation.to_le_bytes());
        assert_eq!(
            default_hcall_memory_batch(&mut state).unwrap(),
            EcallOutcome::Continue
        );
        assert_eq!(state.get_register(10), HCALL_OK);
        assert_ne!(
            state.memory.read_bytes(0x2000, 256).unwrap(),
            vec![0xa5; 256]
        );
        assert!(state.memory_views.resolve_view(view).is_none());
        assert!(
            state
                .memory_views
                .backing_probe(2, &state.memory)
                .unwrap()
                .active_view_id
                .is_some()
        );
    }
}
