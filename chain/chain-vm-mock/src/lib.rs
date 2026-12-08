//! Stand-in VM backends, written against `chain-vm-api` and nothing else.
//!
//! Two jobs. The first is to let the chain be tested without an interpreter, which is
//! most of what the chain's own tests need: they are about admission, gas, commit and
//! receipts, and a real VM only makes them slow and flaky. The second is to keep the
//! chain honest about its own seam — everything here compiles against the published
//! traits and the model, so if the seam ever stops being implementable from outside the
//! chain crate, this crate stops building.
//!
//! These grew inside the test files first, and `NeverRuns` and the recorder had each been
//! copied out twice before landing here.

use std::sync::{Arc, Mutex};

use chain_types::{
    abi::{
        ExecutionPackage, ExecutionResult, HcallRequest, HcallResponse, NativeUnit, ResourceUsage,
        SealedEffectSet, SealedWrite, VmStatus, decode_execution_package, decode_hcall_response,
        encode_execution_result, encode_hcall_request,
    },
    error::{ChainError, ErrorCode},
};
use chain_vm_api::{
    HostBackend, CandidateActivation, RuntimeCandidate, VmFactory, VmInstance,
};

/// A backend that must never be reached.
///
/// Deployment is the case that matters: it is verified and committed without ever
/// entering a VM, and a test proves that by handing the runner a factory that panics.
/// Returning an error instead would let the mistake arrive as an ordinary failed receipt,
/// which is exactly the shape a passing test would also produce.
pub struct NeverRuns;

impl VmFactory for NeverRuns {
    fn create(&mut self, _package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        unreachable!("this transaction must not create a VM")
    }
}

impl VmInstance for NeverRuns {
    fn execute(
        &mut self,
        _package: &[u8],
        _host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, ChainError> {
        unreachable!("this transaction must not create a VM")
    }

    fn cleanup(&mut self) -> Result<(), ChainError> {
        Ok(())
    }
}

/// Reads back the packages a wrapped factory was asked to run.
///
/// Cloneable and shared with the factory, because the factory is moved into the runner
/// and the assertions happen after.
#[derive(Clone, Default)]
pub struct Recorder {
    packages: Arc<Mutex<Vec<ExecutionPackage>>>,
}

impl Recorder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Wraps a factory so that every package passed to it is recorded, then handed on
    /// unchanged.
    pub fn wrap<F: VmFactory>(&self, inner: F) -> Recording<F> {
        Recording {
            inner,
            recorder: self.clone(),
        }
    }

    /// The packages seen so far, in order.
    ///
    /// # Panics
    ///
    /// If a wrapped factory panicked mid-record and poisoned the lock. A test that gets
    /// here has already failed for another reason.
    #[must_use]
    pub fn packages(&self) -> Vec<ExecutionPackage> {
        self.packages.lock().expect("recorder lock").clone()
    }

    /// The profile each package was frozen against — the usual assertion, since a
    /// transaction must run under the profile it was admitted with.
    ///
    /// # Panics
    ///
    /// As for [`Recorder::packages`].
    #[must_use]
    pub fn profile_ids(&self) -> Vec<u64> {
        self.packages
            .lock()
            .expect("recorder lock")
            .iter()
            .map(|package| package.profile.id)
            .collect()
    }
}

/// A factory that records what it was asked to create, then delegates.
pub struct Recording<F> {
    inner: F,
    recorder: Recorder,
}

impl<F: VmFactory> VmFactory for Recording<F> {
    fn create_preloaded(
        &mut self,
        package: &ExecutionPackage,
        materials: chain_vm_api::PreparedExecutionMaterials,
    ) -> Result<Box<dyn VmInstance>, ChainError> {
        self.recorder
            .packages
            .lock()
            .expect("recorder lock")
            .push(package.clone());
        self.inner.create_preloaded(package, materials)
    }

    fn clear_cached_materials(&mut self) {
        self.inner.clear_cached_materials();
    }

    fn cancel_candidate(&mut self) {
        self.inner.cancel_candidate();
    }

    fn create(&mut self, package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        self.recorder
            .packages
            .lock()
            .expect("recorder lock")
            .push(package.clone());
        self.inner.create(package)
    }

    fn prepare_candidate(
        &mut self,
        suite_id: u32,
        candidate: RuntimeCandidate,
    ) -> Result<(), ChainError> {
        self.inner.prepare_candidate(suite_id, candidate)
    }

    fn activate_candidate(
        &mut self,
        suite_id: u32,
        candidate: &RuntimeCandidate,
    ) -> Result<CandidateActivation, ChainError> {
        self.inner.activate_candidate(suite_id, candidate)
    }
}

/// The backend behind `VmKind::FakeTest`.
///
/// It writes the transaction's arguments into the first writable object it was given, or
/// submits an empty effect set when there is none. That is the smallest behaviour that
/// still exercises the whole round trip — package in, host calls out, effects sealed,
/// result encoded — so the chain's commit path can be driven end to end at a cost that
/// does not depend on any interpreter being built.
pub struct FakeVmFactory;

impl VmFactory for FakeVmFactory {
    fn create(&mut self, _package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        Ok(Box::new(FakeVm))
    }
}

pub struct FakeVm;

impl VmInstance for FakeVm {
    fn execute(
        &mut self,
        encoded_package: &[u8],
        host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, ChainError> {
        let package = decode_execution_package(encoded_package)?;
        let writable = package
            .object_inputs
            .iter()
            .find(|object| object.access_mode.allows_write());

        let status = if let Some(object) = writable {
            let response = dispatch(
                host,
                &HcallRequest::GetObject {
                    object_id: object.id,
                    expected_version: object.version,
                },
            )?;
            let object = match response {
                HcallResponse::Object(object) => object,
                HcallResponse::Error(code) => {
                    return encode_result(&package, VmStatus::Failed(code), false);
                }
                _ => {
                    return Err(ChainError::new(
                        ErrorCode::VmExecutionFailed,
                        "unexpected HCALL object response",
                    ));
                }
            };
            dispatch(
                host,
                &HcallRequest::SubmitEffects {
                    effects: SealedEffectSet {
                        transaction_id: package.transaction_id,
                        writes: vec![SealedWrite {
                            object_id: object.id,
                            expected_version: object.version,
                            data: package.arguments.clone(),
                        }],
                    },
                },
            )?
        } else {
            dispatch(
                host,
                &HcallRequest::SubmitEffects {
                    effects: SealedEffectSet {
                        transaction_id: package.transaction_id,
                        writes: Vec::new(),
                    },
                },
            )?
        };

        match status {
            HcallResponse::EffectsSubmitted => encode_result(&package, VmStatus::Success, true),
            HcallResponse::Error(code) => encode_result(&package, VmStatus::Failed(code), false),
            _ => Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                "unexpected HCALL effect response",
            )),
        }
    }

    fn cleanup(&mut self) -> Result<(), ChainError> {
        Ok(())
    }
}

fn dispatch(
    host: &mut dyn HostBackend,
    request: &HcallRequest,
) -> Result<HcallResponse, ChainError> {
    let encoded = encode_hcall_request(request)?;
    decode_hcall_response(&host.dispatch(&encoded)?)
}

fn encode_result(
    package: &ExecutionPackage,
    status: VmStatus,
    effects_submitted: bool,
) -> Result<Vec<u8>, ChainError> {
    encode_execution_result(&ExecutionResult {
        transaction_id: package.transaction_id,
        status,
        effect_authority: package.profile.target.effect_authority,
        effects_submitted,
        returned: Vec::new(),
        events: Vec::new(),
        object_materials: Vec::new(),
        event_materials: Vec::new(),
        failure: None,
        root_object_projections: Vec::new(),
        resource_usage: ResourceUsage {
            native_unit: NativeUnit::FakeStep,
            native_instructions: 1,
            gas_consumed: 1,
            kcalls: 0,
            hcalls: 2,
            copied_bytes: u64::try_from(package.arguments.len()).unwrap_or(u64::MAX),
            cross_domain_calls: 0,
            peak_memory_bytes: 0,
        },
        trace: vec!["fake-vm".to_owned()],
    })
}
