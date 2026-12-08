pub mod events;

use crate::{
    abi::{
        AccessMode, ArtifactFormat, ArtifactId, BoundObject, ContractManifest, EffectBinding,
        EntryAbi, EntryHookBinding, GasPaymentRequest, ObjectId, ObjectInput,
        PrelinkEntrySignature, Transaction, TransactionId, TransactionPayload, encode_transaction,
    },
    error::{ChainError, ErrorCode},
};

/// Encodes the module/function selector consumed by a dynamic-entry contract.
///
/// This is an artifact entry ABI, independent of the retired pre-TxPlane VM kinds.
#[must_use]
pub fn encode_dynamic_entry_arguments(module: &str, function: &str, payload: &[u8]) -> Vec<u8> {
    let mut arguments = Vec::with_capacity(module.len() + function.len() + payload.len() + 2);
    arguments.extend_from_slice(module.as_bytes());
    arguments.push(0);
    arguments.extend_from_slice(function.as_bytes());
    arguments.push(0);
    arguments.extend_from_slice(payload);
    arguments
}

/// Minimal SDK transaction builder. It creates canonical bytes but has no
/// implicit access to the ledger, VM, or execution package. The opt-in
/// `build_with_preflight` method accepts an explicit runner snapshot source.
#[derive(Clone, Debug)]
pub struct TransactionBuilder {
    id: TransactionId,
    caller: u64,
    resource_limit: u64,
    gas_payment: Option<GasPaymentRequest>,
    kind: Kind,
    /// A misuse noticed while chaining. The builder returns `Self` so it cannot report
    /// one where it happens; holding it here makes `encode` fail instead of the call
    /// quietly doing nothing.
    deferred: Option<ChainError>,
}

#[derive(Clone, Debug)]
enum Kind {
    Invoke {
        entry_contract: ArtifactId,
        contract_dependencies: Vec<ArtifactId>,
        arguments: Vec<u8>,
        object_inputs: Vec<ObjectInput>,
    },
    Deploy {
        format: ArtifactFormat,
        code: Vec<u8>,
        contract_artifact_id: ArtifactId,
        entry_abi: EntryAbi,
        dependencies: Vec<ArtifactId>,
        bound_objects: Vec<BoundObject>,
        entry_hooks: Vec<EntryHookBinding>,
        effect_bindings: Vec<EffectBinding>,
        prelink_entry_signatures: Vec<PrelinkEntrySignature>,
    },
}

impl TransactionBuilder {
    /// Builds a transaction that runs an already-published contract.
    #[must_use]
    pub fn new(id: TransactionId, entry_contract: ArtifactId) -> Self {
        Self {
            id,
            caller: 0,
            resource_limit: 1,
            gas_payment: None,
            deferred: None,
            kind: Kind::Invoke {
                entry_contract,
                contract_dependencies: Vec::new(),
                arguments: Vec::new(),
                object_inputs: Vec::new(),
            },
        }
    }

    /// Builds a transaction that publishes `code` under `contract_artifact_id`.
    ///
    /// The entry ABI is required because a contract without one cannot be invoked, and
    /// deciding it later would mean the published code and its calling convention could
    /// disagree.
    #[must_use]
    pub fn deploy(
        id: TransactionId,
        contract_artifact_id: ArtifactId,
        format: ArtifactFormat,
        code: impl Into<Vec<u8>>,
        entry_abi: EntryAbi,
    ) -> Self {
        Self {
            id,
            caller: 0,
            resource_limit: 1,
            gas_payment: None,
            deferred: None,
            kind: Kind::Deploy {
                format,
                code: code.into(),
                contract_artifact_id,
                entry_abi,
                dependencies: Vec::new(),
                bound_objects: Vec::new(),
                entry_hooks: Vec::new(),
                effect_bindings: Vec::new(),
                prelink_entry_signatures: Vec::new(),
            },
        }
    }

    #[must_use]
    pub fn caller(mut self, caller: u64) -> Self {
        self.caller = caller;
        self
    }

    #[must_use]
    pub fn resource_limit(mut self, resource_limit: u64) -> Self {
        self.resource_limit = resource_limit;
        self
    }

    /// Selects the chain-native object and frozen fee schedule that pay for execution.
    #[must_use]
    pub fn gas_payment(mut self, gas_object_id: ObjectId, fee_terms_handle: u32) -> Self {
        self.gas_payment = Some(GasPaymentRequest {
            gas_object_id,
            fee_terms_handle,
            expected_version: 0,
        });
        self
    }

    /// Sets the gas-object version the payment request must match.
    #[must_use]
    pub fn expected_gas_version(mut self, version: u64) -> Self {
        if let Some(payment) = &mut self.gas_payment {
            payment.expected_version = version;
        }
        self
    }

    /// Sets the invoke arguments. Ignored on a deploy transaction.
    #[must_use]
    pub fn arguments(mut self, value: impl Into<Vec<u8>>) -> Self {
        if let Kind::Invoke { arguments, .. } = &mut self.kind {
            *arguments = value.into();
        }
        self
    }

    /// Declares a contract the transaction may reach.
    ///
    /// On an invoke this is the closure the runner checks against the manifests; on a
    /// deploy it is the new contract's own declared dependency.
    #[must_use]
    pub fn contract_dependency(mut self, artifact_id: ArtifactId) -> Self {
        match &mut self.kind {
            Kind::Invoke {
                contract_dependencies,
                ..
            }
            | Kind::Deploy {
                dependencies: contract_dependencies,
                ..
            } => contract_dependencies.push(artifact_id),
        }
        self
    }

    /// Declares an object input on an invoke.
    ///
    /// A deploy declares its bindings through [`Self::bound_object`] instead, because a
    /// binding names a slot rather than a version, and the two cannot be expressed by
    /// the same arguments. Calling this on a deploy is recorded and fails the encode.
    #[must_use]
    pub fn object(mut self, object_id: ObjectId, version: u64, access_mode: AccessMode) -> Self {
        match &mut self.kind {
            Kind::Invoke { object_inputs, .. } => object_inputs.push(ObjectInput {
                object_id,
                version,
                access_mode,
            }),
            Kind::Deploy { .. } => {
                self.deferred.get_or_insert_with(|| {
                    ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "a deploy binds objects with `bound_object`, which names the slot",
                    )
                });
            }
        }
        self
    }

    /// Declares a static binding on a deploy: which object fills which declared slot.
    #[must_use]
    pub fn bound_object(
        mut self,
        object_id: ObjectId,
        bound_state_key: u32,
        access_mode: AccessMode,
    ) -> Self {
        match &mut self.kind {
            Kind::Deploy { bound_objects, .. } => bound_objects.push(BoundObject {
                object_id,
                bound_state_key,
                access_mode,
            }),
            Kind::Invoke { .. } => {
                self.deferred.get_or_insert_with(|| {
                    ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "an invoke declares object inputs with `object`, which names the version",
                    )
                });
            }
        }
        self
    }

    /// Declares per-entry business argument layouts for a prelink multi-entry deploy.
    #[must_use]
    pub fn prelink_entry_signatures(
        mut self,
        signatures: impl IntoIterator<Item = PrelinkEntrySignature>,
    ) -> Self {
        if let Kind::Deploy {
            prelink_entry_signatures,
            ..
        } = &mut self.kind
        {
            *prelink_entry_signatures = signatures.into_iter().collect();
        }
        self
    }

    #[must_use]
    pub fn entry_hooks(mut self, hooks: impl IntoIterator<Item = EntryHookBinding>) -> Self {
        if let Kind::Deploy { entry_hooks, .. } = &mut self.kind {
            *entry_hooks = hooks.into_iter().collect();
        }
        self
    }

    #[must_use]
    pub fn effect_bindings(mut self, bindings: impl IntoIterator<Item = EffectBinding>) -> Self {
        if let Kind::Deploy {
            effect_bindings, ..
        } = &mut self.kind
        {
            *effect_bindings = bindings.into_iter().collect();
        }
        self
    }

    pub fn build(self) -> Result<Transaction, ChainError> {
        if let Some(error) = self.deferred {
            return Err(error);
        }
        if self.resource_limit == 0 {
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "resource limit must be non-zero",
            ));
        }

        let payload = match self.kind {
            Kind::Invoke {
                entry_contract,
                mut contract_dependencies,
                arguments,
                mut object_inputs,
            } => {
                sort_dependencies(&mut contract_dependencies)?;
                object_inputs.sort_by_key(|input| input.object_id);
                if object_inputs
                    .windows(2)
                    .any(|pair| pair[0].object_id == pair[1].object_id)
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "object input appears more than once",
                    ));
                }
                TransactionPayload::Invoke {
                    entry_contract,
                    contract_dependencies,
                    arguments,
                    object_inputs,
                }
            }
            Kind::Deploy {
                format,
                code,
                contract_artifact_id,
                entry_abi,
                mut dependencies,
                mut bound_objects,
                mut entry_hooks,
                mut effect_bindings,
                prelink_entry_signatures,
            } => {
                if code.is_empty() {
                    return Err(ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "deploy transaction carries no code",
                    ));
                }
                sort_dependencies(&mut dependencies)?;
                bound_objects.sort_by_key(|object| object.object_id);
                entry_hooks.sort_by_key(|hook| hook.binding_id);
                effect_bindings.sort_by_key(|binding| binding.binding_id);
                if bound_objects
                    .windows(2)
                    .any(|pair| pair[0].object_id == pair[1].object_id)
                {
                    return Err(ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "bound object appears more than once",
                    ));
                }
                TransactionPayload::Deploy {
                    format,
                    code,
                    manifest: ContractManifest {
                        event_types: Vec::new(),
                        contract_artifact_id,
                        entry_abi,
                        dependencies,
                        entry_hooks,
                        effect_bindings,
                        bound_state_slots: Vec::new(),
                        bound_objects,
                        creatable_object_types: Vec::new(),
                        prelink_entry_signatures,
                        call_imports: Vec::new(),
                    },
                }
            }
        };

        Ok(Transaction {
            id: self.id,
            caller: self.caller,
            resource_limit: self.resource_limit,
            gas_payment: self.gas_payment,
            payload,
        })
    }

    /// Resolve omitted dependencies against the real ledger and return the
    /// canonical invoke plus its capacity report. Explicit dependency lists are
    /// still checked, never silently repaired. No transaction is submitted.
    pub fn build_with_preflight<F: crate::vm::VmFactory>(
        mut self,
        runner: &crate::chain::runner::TransactionRunner<F>,
    ) -> Result<(Transaction, crate::chain::preflight::InvokePreflightReport), ChainError> {
        if let Some(error) = self.deferred.take() {
            return Err(error);
        }
        match &mut self.kind {
            Kind::Invoke {
                entry_contract,
                contract_dependencies,
                ..
            } => {
                if contract_dependencies.is_empty() {
                    *contract_dependencies = runner.contract_dependency_ids(*entry_contract)?;
                }
            }
            Kind::Deploy { .. } => {
                return Err(ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "transaction capacity planning requires an invoke, not a publication",
                ));
            }
        }
        let transaction = self.build()?;
        let report = runner.preflight_invoke(&transaction)?;
        Ok((transaction, report))
    }

    pub fn encode(self) -> Result<Vec<u8>, ChainError> {
        let transaction = self.build()?;
        encode_transaction(&transaction)
    }
}

fn sort_dependencies(dependencies: &mut [ArtifactId]) -> Result<(), ChainError> {
    dependencies.sort_unstable();
    if dependencies.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            "contract dependency appears more than once",
        ));
    }
    Ok(())
}
