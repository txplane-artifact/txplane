//! Synchronous, checked material reads. This is not a Guest load permission:
//! a span may have no USER mapping, while a named view must authorize every byte.

use super::memory_view::{AccessKind, MEMORY_PAGE_SIZE};
use super::vm_state::VMState;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use ledger_interface::PortFault;
use ledger_interface::{Borrow, HcallStatus, MaterialError, SpanBorrow};

impl VMState {
    pub(crate) fn material_backend_ready(&self) -> Result<(), MaterialError> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            use super::memory_backend::MemoryBackendState;
            match self.memory_backend_state() {
                MemoryBackendState::Software => {}
                MemoryBackendState::HostActive => {
                    let runtime = self.host_mmu_runtime.as_ref().expect("active Host owner");
                    if !runtime.matches_publication(&self.memory_views)
                        || runtime.kernel_windows().is_none_or(|windows| {
                            windows.canonical_generation() != runtime.canonical().generation()
                        })
                    {
                        return Err(self.material_host_fault(
                            "missing or stale Host publication or KERNEL generation",
                        ));
                    }
                }
                _ => {
                    return Err(self.material_host_fault(
                        "Host material owner is unpublished, faulted or reclaimed",
                    ));
                }
            }
        }
        Ok(())
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn material_host_fault(&self, detail: impl Into<String>) -> MaterialError {
        if let Some(runtime) = &self.host_mmu_runtime
            && runtime.state() != super::memory_backend::MemoryBackendState::HostReclaimed
        {
            runtime.quarantine();
        }
        MaterialError::HostFault(PortFault::new(detail))
    }

    pub(crate) fn read_view_material(&self, borrow: Borrow) -> Result<Vec<u8>, MaterialError> {
        self.material_backend_ready()?;
        if borrow.length == 0 {
            return Ok(Vec::new());
        }
        let segments = if borrow.view == 0 {
            self.memory_views
                .translate_kernel(borrow.address, borrow.length, AccessKind::Read)
        } else {
            self.memory_views.translate_user(
                borrow.view,
                borrow.address,
                borrow.length,
                AccessKind::Read,
            )
        }
        .map_err(|_| HcallStatus::PermissionDenied)?;
        let epoch = self
            .memory_views
            .resolve_view(borrow.view)
            .map_or(0, |view| view.execution_epoch);
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if let Some(runtime) = &self.host_mmu_runtime
            && borrow.view != 0
            && !runtime.matches_material_view(&self.memory_views, borrow.view, epoch)
        {
            return Err(self.material_host_fault("missing or stale named Host material view"));
        }
        self.read_material_segments(&segments, borrow.length, borrow.view, epoch, borrow.address)
    }

    pub(crate) fn read_span_material(&self, borrow: SpanBorrow) -> Result<Vec<u8>, MaterialError> {
        self.material_backend_ready()?;
        // An empty DELETE body has no span. Still check the backend's lifetime.
        if borrow.length == 0 {
            return Ok(Vec::new());
        }
        let (page, count) = self
            .memory_views
            .span_backend_page(borrow.span)
            .ok_or(HcallStatus::InvalidHandle)?;
        let extent = count
            .checked_mul(MEMORY_PAGE_SIZE)
            .ok_or(HcallStatus::OutOfBounds)?;
        let end = borrow
            .offset
            .checked_add(borrow.length)
            .ok_or(HcallStatus::OutOfBounds)?;
        if end > extent {
            return Err(HcallStatus::OutOfBounds.into());
        }
        let at = page
            .checked_mul(MEMORY_PAGE_SIZE)
            .and_then(|base| base.checked_add(borrow.offset))
            .ok_or(HcallStatus::OutOfBounds)?;
        self.read_material_segments(&[(at, borrow.length)], borrow.length, 0, 0, 0)
    }

    fn read_material_segments(
        &self,
        segments: &[(u32, u32)],
        length: u32,
        _view: u32,
        _epoch: u64,
        _guest_address: u32,
    ) -> Result<Vec<u8>, MaterialError> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if let Some(runtime) = &self.host_mmu_runtime {
            return super::host_mmu::access::read_material_segments(
                runtime,
                segments,
                length,
                _view,
                _epoch,
                _guest_address,
                self.pc,
            )
            .map_err(|error| self.material_host_fault(error));
        }
        let mut output = Vec::with_capacity(length as usize);
        for &(at, len) in segments {
            output.extend(
                self.memory
                    .read_bytes(at, len as usize)
                    .map_err(|_| HcallStatus::OutOfBounds)?,
            );
        }
        Ok(output)
    }
}

#[cfg(all(
    test,
    feature = "host-mmu",
    target_os = "linux",
    target_arch = "x86_64"
))]
mod tests {
    use super::*;
    use crate::core::memory_txn::MemoryTransaction;
    use crate::core::memory_view::MemoryBackendConfig;
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W};

    fn fixture_with_projection(project_user_view: bool) -> (VMState, u32, u32, u32) {
        let mut state = VMState::new(8 * MEMORY_PAGE_SIZE as usize);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 1,
            alloc_limit_page: 8,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (span, _) = state.memory_views.alloc_zero_span(2).unwrap();
        let page = state.memory_views.span_backend_page(span).unwrap().0;
        state
            .memory_views
            .bind_global(0x4000, 2, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        let view = state.memory_views.create_slot_view(0).unwrap();
        if project_user_view {
            state
                .memory_views
                // Material borrows are read-only. Keeping this fixture read-only
                // also avoids claiming a slot-private Host write authority before
                // a backing and its fixed evidence record have been published.
                .set_view_perm(view, 0x4000, 2, PAGE_U | PAGE_R)
                .unwrap();
        }
        state
            .memory
            .write_bytes(
                page * MEMORY_PAGE_SIZE,
                &vec![0x41; MEMORY_PAGE_SIZE as usize],
            )
            .unwrap();
        state
            .memory
            .write_bytes(
                (page + 1) * MEMORY_PAGE_SIZE,
                &vec![0x42; MEMORY_PAGE_SIZE as usize],
            )
            .unwrap();
        publish(&mut state);
        state
            .memory
            .write_bytes(
                page * MEMORY_PAGE_SIZE,
                &vec![0xee; 2 * MEMORY_PAGE_SIZE as usize],
            )
            .unwrap();
        (state, span, page, view)
    }

    fn fixture() -> (VMState, u32, u32, u32) {
        fixture_with_projection(true)
    }

    fn publish(state: &mut VMState) {
        state.initialize_host_mmu_runtime().unwrap();
        let transaction = MemoryTransaction::begin(&state.memory_views);
        let runtime = state.host_mmu_runtime.as_mut().unwrap();
        let prepared = runtime
            .prepare_transaction(transaction, &mut state.memory_views, &state.memory, None)
            .unwrap();
        runtime.install(prepared).unwrap();
    }

    #[test]
    fn host_material_named_view_and_span_read_canonical_across_pages() {
        let (state, span, page, view) = fixture();
        let expected = vec![0x41, 0x41, 0x42, 0x42];
        for named in [0, view] {
            assert_eq!(
                state
                    .read_view_material(Borrow {
                        view: named,
                        address: 0x4ffe,
                        length: 4
                    })
                    .unwrap(),
                expected
            );
        }
        assert_eq!(
            state
                .read_span_material(SpanBorrow {
                    span,
                    offset: MEMORY_PAGE_SIZE - 2,
                    length: 4
                })
                .unwrap(),
            expected
        );
        assert_eq!(
            state.memory.read_bytes(page * MEMORY_PAGE_SIZE, 4).unwrap(),
            vec![0xee; 4]
        );
    }

    #[test]
    fn host_material_and_observer_read_pending_view_without_selecting_user_windows() {
        for initially_projected in [false, true] {
            let (mut state, _, _, view) = fixture_with_projection(initially_projected);
            state.install_private_state(crate::core::call_gate::VmPrivateStateV1::new(100, view));
            let mut shadow = state.memory_views.clone();
            if initially_projected {
                shadow.clear_view_perm(view, 0x4000, 1).unwrap();
            } else {
                shadow.set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R).unwrap();
            }
            let mut transaction = MemoryTransaction::begin(&shadow);
            transaction.set_execution_view(Some(view));
            transaction.defer_user_permissions_until_context(true);
            let runtime = state.host_mmu_runtime.as_mut().unwrap();
            let prepared = runtime.prepare_transaction(
                transaction, &mut state.memory_views, &state.memory, None,
            ).unwrap();
            runtime.install(prepared).unwrap();
            assert!(runtime.user_windows(view).is_none());

            let borrow = Borrow { view, address: 0x4000, length: 4 };
            if initially_projected {
                // The old physical R alias is not authority for a revoked read.
                assert_eq!(state.read_view_material(borrow), Err(HcallStatus::PermissionDenied.into()));
                #[cfg(feature = "test-support")]
                assert!(state.observe_user_output_snapshot(view, 0x4000, 4).is_err());
                assert_eq!(state.read_view_material(Borrow {
                    view, address: 0x5000, length: 4,
                }).unwrap(), vec![0x42; 4]);
            } else {
                // New logical R authority works before a USER alias is installed.
                assert_eq!(state.read_view_material(borrow).unwrap(), vec![0x41; 4]);
                #[cfg(feature = "test-support")]
                assert_eq!(state.observe_user_output_snapshot(view, 0x4000, 4).unwrap().0, vec![0x41; 4]);
            }
            let runtime = state.host_mmu_runtime.as_ref().unwrap();
            assert!(!runtime.is_poisoned());
            assert!(runtime.user_windows(view).is_none(), "material access must not activate USER");
        }
    }

    #[test]
    fn host_material_unprojected_span_is_readable_but_invalid_ranges_are_not() {
        // The no-projection configuration is complete before Host publication.
        // Mutating a published table would correctly quarantine its owner.
        let (state, span, _, view) = fixture_with_projection(false);
        assert_eq!(
            state.read_view_material(Borrow {
                view,
                address: 0x4000,
                length: 1
            }),
            Err(HcallStatus::PermissionDenied.into())
        );
        assert_eq!(
            state
                .read_span_material(SpanBorrow {
                    span,
                    offset: 0,
                    length: 4
                })
                .unwrap(),
            vec![0x41; 4]
        );
        for borrow in [
            SpanBorrow {
                span: u32::MAX,
                offset: 0,
                length: 1,
            },
            SpanBorrow {
                span,
                offset: u32::MAX,
                length: 2,
            },
            SpanBorrow {
                span,
                offset: 2 * MEMORY_PAGE_SIZE - 1,
                length: 2,
            },
        ] {
            assert!(matches!(
                state.read_span_material(borrow),
                Err(MaterialError::Status(_))
            ));
        }
        assert!(!state.host_mmu_runtime().unwrap().is_poisoned());
    }

    #[test]
    fn host_material_missing_active_page_and_stale_view_are_terminal() {
        let (mut state, _, _, _) = fixture();
        let (missing, _) = state.memory_views.alloc_zero_span(1).unwrap();
        assert!(matches!(
            state.read_span_material(SpanBorrow {
                span: missing,
                offset: 0,
                length: 1
            }),
            Err(MaterialError::HostFault(_))
        ));
        assert!(state.host_mmu_runtime().unwrap().is_poisoned());
        let (mut state, _, _, _) = fixture();
        let view = state.memory_views.create_slot_view(0).unwrap();
        state
            .memory_views
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
            .unwrap();
        assert!(matches!(
            state.read_view_material(Borrow {
                view,
                address: 0x4000,
                length: 1
            }),
            Err(MaterialError::HostFault(_))
        ));
    }

    #[test]
    fn host_material_faulted_and_reclaimed_owner_reject_even_empty_borrows() {
        for reclaimed in [false, true] {
            let (mut state, _, _, _) = fixture();
            let runtime = state.host_mmu_runtime.as_mut().unwrap();
            if reclaimed {
                runtime.revoke_user_windows().unwrap();
            } else {
                runtime.quarantine();
            }
            assert!(matches!(
                state.read_view_material(Borrow {
                    view: 0,
                    address: 0,
                    length: 0
                }),
                Err(MaterialError::HostFault(_))
            ));
            assert!(matches!(
                state.read_span_material(SpanBorrow {
                    span: 0,
                    offset: 0,
                    length: 0
                }),
                Err(MaterialError::HostFault(_))
            ));
        }
    }

    #[test]
    fn host_material_second_page_os_fault_discards_copy_and_quarantines_owner() {
        const CHILD: &str = "TXPLANE_HOST_MATERIAL_PAGE_FAULT_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "core::material_access::tests::host_material_second_page_os_fault_discards_copy_and_quarantines_owner", "--nocapture"])
                .env(CHILD, "1").status().unwrap();
            assert!(status.success(), "{status:?}");
            return;
        }
        let (state, span, page, _) = fixture();
        state
            .host_mmu_runtime()
            .unwrap()
            .canonical()
            .force_control_os_protection_for_test(
                (page + 1) * MEMORY_PAGE_SIZE,
                crate::core::host_mmu::HostPageProtection::None,
            )
            .unwrap();
        let error = state
            .read_span_material(SpanBorrow {
                span,
                offset: MEMORY_PAGE_SIZE - 2,
                length: 4,
            })
            .unwrap_err();
        assert!(matches!(error, MaterialError::HostFault(_)), "{error:?}");
        assert!(state.host_mmu_runtime().unwrap().is_poisoned());
        assert!(matches!(
            state.read_span_material(SpanBorrow {
                span: 0,
                offset: 0,
                length: 0
            }),
            Err(MaterialError::HostFault(_))
        ));
        assert_eq!(
            state.memory.read_bytes(page * MEMORY_PAGE_SIZE, 4).unwrap(),
            vec![0xee; 4]
        );
    }
}
