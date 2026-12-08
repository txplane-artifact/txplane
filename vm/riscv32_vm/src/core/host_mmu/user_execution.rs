//! Exclusive G7 USER publication loan. Native D/F windows and canonical
//! storage remain the transaction owner's; only the selected execution table
//! and its prebound write evidence are installed for one USER segment.
use super::*;
use crate::core::host_mmu::publication::PublishedAccessContext;

pub(crate) struct UserPublicationLoan {
    previous: PublishedAccessContext,
    selected_id: u64,
}

impl HostMmuRuntime {
    pub(crate) fn lend_user_publication(
        &mut self,
        canonical: &MemoryViewTable,
        selected: &mut MemoryViewTable,
        view: u32,
    ) -> Result<UserPublicationLoan, String> {
        if self.state() != MemoryBackendState::HostActive || !self.matches_publication(canonical) {
            return Err("G7 Host owner is not the live canonical publication".into());
        }
        selected
            .validate_user_execution_projection(canonical, view)
            .map_err(|e| format!("G7 Host projection mismatch: {e:?}"))?;
        let mut publication =
            PublishedAccessContext::prepare(selected, self.canonical.generation(), None)?;
        publication.engine_id = self.engine_id;
        let selected_id = publication.id();
        let _change = super::super::platform::begin_mapping_change_for(&self.mapping_barrier)
            .map_err(|e| format!("G7 Host scope still active: {e}"))?;
        self.clear_translation_cache();
        let previous = self
            .publication
            .replace(publication)
            .expect("live publication checked");
        Ok(UserPublicationLoan {
            previous,
            selected_id,
        })
    }

    pub(crate) fn return_user_publication(&mut self, loan: UserPublicationLoan) {
        let change = super::super::platform::begin_mapping_change_for(&self.mapping_barrier);
        let valid = change.is_ok()
            && self
                .publication
                .as_ref()
                .is_some_and(|p| p.id() == loan.selected_id)
            && loan.previous.engine_id == self.engine_id
            && loan.previous.canonical_generation == self.canonical.generation()
            && loan.previous.valid();
        if !valid || self.state() != MemoryBackendState::HostActive {
            self.quarantine();
            loan.previous.invalidate();
        }
        if let Some(selected) = self.publication.replace(loan.previous) {
            selected.invalidate();
        }
        self.clear_translation_cache();
    }
}
