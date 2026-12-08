//! Sequence-local backend admission, outside every transaction timing window.
use riscv32_vm::core::memory_backend::MemoryBackendKind;
use std::cell::Cell;

thread_local! {
    static SELECTED: Cell<Option<MemoryBackendKind>> = const { Cell::new(None) };
}

pub(super) struct Selection;

impl Selection {
    pub(super) fn enter(backend: MemoryBackendKind) -> Result<Self, super::DynError> {
        MemoryBackendKind::resolve_requested(backend)?;
        SELECTED.with(|selected| {
            if selected.get().is_some() {
                return Err("nested sequence backend selection".into());
            }
            selected.set(Some(backend));
            Ok(Self)
        })
    }
}

impl Drop for Selection {
    fn drop(&mut self) {
        SELECTED.with(|selected| selected.set(None));
    }
}

pub(super) fn selected() -> MemoryBackendKind {
    SELECTED.with(|selected| {
        selected
            .get()
            .unwrap_or_else(MemoryBackendKind::compiled_default)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_backend_scope_matches_factory_and_restores_default() {
        for backend in [MemoryBackendKind::SoftwareMmu, MemoryBackendKind::HostMmu] {
            if backend.ensure_available().is_err() {
                assert!(Selection::enter(backend).is_err());
                continue;
            }
            let scope = Selection::enter(backend).unwrap();
            let factory =
                super::super::TxPlaneRv32Factory::new_with_memory_backend(selected()).unwrap();
            assert_eq!(factory.memory_backend_kind(), backend);
            assert_eq!(
                super::super::protocol::configuration(42, false)["engine"]["memory_backend"],
                backend.as_str()
            );
            assert!(Selection::enter(backend).is_err());
            drop(scope);
            assert_eq!(selected(), MemoryBackendKind::compiled_default());
        }
    }
}
