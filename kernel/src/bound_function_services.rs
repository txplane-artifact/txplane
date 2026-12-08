//! Transaction-scoped references into the immutable, load-bound SIB1 carrier.
//! No object handles, authorization decisions or module-supplied pointers live here.
use kernel_abi::{
    l2::{module_image_seal, service_bindings as layout},
    wire::execution_profile::ExecutionProfileV5,
};
#[derive(Clone, Copy)]
struct Admission {
    epoch: u32,
    active: bool,
}
static ADMITTED: gkostd::cell::SingleHartCell<Admission> = gkostd::cell::SingleHartCell::new(Admission {
    epoch: 0,
    active: false,
});
fn bytes() -> &'static [u8] {
    &gkostd::mm::guest::ReadOnlyMappedRegion::module_image_seal((layout::OFFSET + layout::BYTE_LEN) as u32)
        .expect("fixed SIB1 reservation")
        .as_slice()[layout::OFFSET..]
}
pub(super) fn begin() {
    ADMITTED.with_mut(|state| {
        state.active = false;
        state.epoch = state.epoch.checked_add(1).unwrap_or_else(|| {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::EXECUTION_PROFILE,
                "txplane: binding epoch exhausted\n",
            )
        });
    });
}
pub(super) fn admit(blob: &[u8], profile: ExecutionProfileV5) -> bool {
    const _: () = assert!(module_image_seal::BYTE_LEN == layout::OFFSET);
    if !layout::matches(blob, profile, bytes()) {
        return false;
    }
    ADMITTED.with_mut(|state| state.active = true);
    true
}
#[derive(Clone, Copy)]
pub(crate) struct BoundFunctionImports {
    slice: layout::ModuleSlice,
    epoch: u32,
    module: u32,
}
pub(super) fn capture(module: u32) -> Option<BoundFunctionImports> {
    let state = ADMITTED.get();
    if !state.active {
        return None;
    }
    Some(BoundFunctionImports {
        slice: layout::module_slice(bytes(), module)?,
        epoch: state.epoch,
        module,
    })
}
impl BoundFunctionImports {
    #[cfg(test)]
    pub(crate) fn test_invalid() -> Self {
        Self {
            slice: layout::ModuleSlice { first: 0, count: 0 },
            epoch: 0,
            module: 0,
        }
    }
    pub(crate) fn get(self, module: u32, import: u32, abi: u32) -> Option<u32> {
        let state = ADMITTED.get();
        if !state.active || self.epoch != state.epoch || self.module != module {
            return None;
        }
        layout::lookup(bytes(), self.slice, import, abi)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_transaction_and_wrong_module_tokens_fail_before_reading_metadata() {
        ADMITTED.set(Admission {
            epoch: 41,
            active: true,
        });
        let old = BoundFunctionImports {
            slice: layout::ModuleSlice { first: 0, count: 1 },
            epoch: 41,
            module: 7,
        };
        assert_eq!(old.get(8, 1, 2), None);
        begin(); // same Profile would still create a new epoch
        ADMITTED.with_mut(|state| state.active = true);
        assert_eq!(old.get(7, 1, 2), None);
        ADMITTED.with_mut(|state| state.active = false);
        assert_eq!(old.get(7, 1, 2), None);
    }
}
