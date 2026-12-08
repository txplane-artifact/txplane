//! Shared setup and Host reference for the orthogonal E1/E2/E3 tools.
//! Execution, instrumentation and timing remain in each binary.
use riscv32_vm::core::MemoryBackendKind;
use std::error::Error;
use txplane_chain::{
    ChainError, ErrorCode, RunnerConfig, TransactionRunner,
    abi::{
        EffectAuthority, ExecutionProfile, ExecutionTarget, FeeTerms, ObjectType,
        TransactionReceipt, VmKind,
    },
    chain::ledger::{GasObject, LedgerObject},
    runtime_bootstrap::{BootstrapIds, install_kernel_domain, kernel_release_artifact},
    vm::{TxPlaneRv32Factory, VmRouter},
};

const PROFILE_ID: u64 = 1;
const KERNEL_ID: u64 = 1;
pub(super) const GAS_OBJECT_ID: u64 = 90;
pub(super) const FIRST_OBJECT_ID: u64 = 1000;
pub(super) const OBJECT_TYPE_ID: u32 = 7;
pub(super) const FEE_TERMS_ID: u32 = 1;
pub(super) const CALLER: u64 = 42;
const GAS_OBJECT_BALANCE: u64 = u64::MAX;
pub(super) const SEED: u32 = 0x12345678;
pub(super) struct Options {
    pub(super) memory_backend: MemoryBackendKind,
    pub(super) resource_limit: u64,
    pub(super) object_bytes: usize,
}

fn read_riscv32_kernel() -> Result<Vec<u8>, ChainError> {
    let path = std::env::var("TXPLANE_RISCV32_KERNEL")
        .map_err(|e| ChainError::new(ErrorCode::ArtifactNotFound, e.to_string()))?;
    std::fs::read(path).map_err(|e| ChainError::new(ErrorCode::ArtifactNotFound, e.to_string()))
}
pub(super) fn build_runner(options: &Options) -> Result<TransactionRunner<VmRouter>, ChainError> {
    let router = VmRouter::new().with_backend(
        VmKind::TxPlaneRv32,
        TxPlaneRv32Factory::new_with_memory_backend(options.memory_backend)?,
    );
    let mut runner = TransactionRunner::new(
        router,
        RunnerConfig {
            max_resource_limit: options.resource_limit,
            // A fixed, non-zero environment: the guest must observe recorded
            // chain context, and a constant keeps runs comparable.
            block_height: 1,
            epoch: 1,
            timestamp: 1,
        },
    )?;

    runner.register_object_type(ObjectType {
        id: OBJECT_TYPE_ID,
        layout_ref: 9,
        max_logical_length: u32::MAX,
        transfer_policy: Default::default(),
    })?;
    runner.register_fee_terms(FeeTerms {
        id: FEE_TERMS_ID,
        gas_price: 1,
        fee_asset: 1,
    })?;
    runner.put_gas_object(GasObject {
        id: GAS_OBJECT_ID,
        version: 0,
        owner: CALLER,
        balance: GAS_OBJECT_BALANCE,
        object_type_id: OBJECT_TYPE_ID,
    })?;
    let genesis_object_count = 1;
    for index in 0..genesis_object_count {
        runner.put_genesis_object(LedgerObject {
            id: object_id(index),
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(CALLER),
            object_type_id: OBJECT_TYPE_ID,
            data: vec![0xA5; options.object_bytes],
        })?;
    }

    let kernel = read_riscv32_kernel()?;
    runner.register_artifact(kernel_release_artifact(KERNEL_ID, &kernel)?)?;
    runner.register_profile(ExecutionProfile {
        id: PROFILE_ID,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(KERNEL_ID),
        ..ExecutionProfile::default()
    })?;
    runner.activate_profile(PROFILE_ID)?;
    {
        install_kernel_domain(
            &mut runner,
            &kernel,
            CALLER,
            OBJECT_TYPE_ID,
            BootstrapIds::STANDALONE,
        )?;
    }
    Ok(runner)
}

const fn object_id(index: u32) -> u64 {
    FIRST_OBJECT_ID + index as u64
}

pub(super) fn checksum(iterations: u32, seed: u32) -> Result<u32, &'static str> {
    if iterations > 65_536 {
        return Err("iteration limit");
    }
    // Separate Host reference, not shared implementation code with the Guest.
    let mut value = seed;
    for index in 0..iterations {
        let rotated = (value << 5) | (value >> 27);
        value = ((u64::from(rotated) * 0x9E37_79B1) as u32) ^ index;
    }
    Ok(value)
}

pub(super) fn returned_checksum(receipt: &TransactionReceipt) -> Result<u32, Box<dyn Error>> {
    let values: Vec<_> = receipt
        .trace
        .iter()
        .filter_map(|s| s.strip_prefix("txplane-suite4-result-v1;returned="))
        .collect();
    if values.len() != 1 || values[0].len() != 8 {
        return Err(format!(
            "expected exactly one four-byte root result: {:?}",
            receipt.trace
        )
        .into());
    }
    let mut bytes = [0; 4];
    for (i, value) in bytes.iter_mut().enumerate() {
        *value = u8::from_str_radix(&values[0][i * 2..i * 2 + 2], 16)?;
    }
    Ok(u32::from_le_bytes(bytes))
}
