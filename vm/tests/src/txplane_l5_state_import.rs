//! L5: trusted boot claims the transaction execution input.
//!
//! The kernel learns what is deployed through the transaction input. These cases drive a real
//! probe kernel through the documented register protocol and then check what the
//! kernel actually received, byte for byte, with the shared validator.
//!
//! In KERNEL mode throughout, the probe calls ecall(HCALL_STATE_IMPORT_TX, a0=a1=0, a2/a3=output buffer)
//!   → `CallGate::handle_ecall` → `EcallDispatcher`
//!   → `default_hcall_state_import_tx` → `HostTransactionContext::claim(capacity)`
//!   then success writes the complete canonical encoding and consumes the single import. Insufficient capacity
//!   reports the required length without writing or consuming the import. The Kernel uses ordinary loads to copy
//!   total_size, contract_import_count and domain_load_handle to scratch, verifying what it actually read.

mod txplane_probe;
use txplane_probe::HCALL_PROBE_USER_REF;

use riscv32_vm::core::test_support::DiagnosticExecutionMode as ExecutionMode;
use riscv32_vm::core::{
    DeploymentPolicyV1, DomainImageCache, EnvironmentSpec, ResourceRequestV1, RootCallSpec,
    Submission, VmExitClass, build_tx_execution_input, verify_deployment,
};
use txplane_abi::suite::stable_v1::core::{
    HCALL_CONFLICT, HCALL_INVALID_ARGUMENT, HCALL_NOT_FOUND, HCALL_OK, HCALL_OUT_OF_BOUNDS,
};
use txplane_abi::suite::stable_v1::hcall::HCALL_STATE_IMPORT_TX;
use txplane_abi::suite::stable_v1::ledger::{
    AddressV1, ContractImportV1, RootCallV1, TxExecutionInputHeaderV1, validate_tx_execution_input,
};

use txplane_probe::{
    Case, KERNEL_SCRATCH, T1, T3, TX_INPUT_BUFFER, TX_INPUT_CAPACITY, UserRef, ViewSelector,
    ecall_with_buffers, li, lw, run, sw,
};

/// Where the probe kernel records what it saw, as byte offsets into scratch.
const OBS_STATUS: u32 = 0x00;
const OBS_LENGTH: u32 = 0x04;
const OBS_TOTAL_SIZE: u32 = 0x08;
const OBS_IMPORT_COUNT: u32 = 0x0C;
const OBS_DOMAIN_LOAD_HANDLE: u32 = 0x10;
const OBS_SECOND_STATUS: u32 = 0x14;

/// Build a transaction input carrying `count` deployment-verified contracts.
fn tx_input(count: u8) -> (Vec<u8>, DomainImageCache) {
    let mut cache = DomainImageCache::new();
    let submissions = (0..count)
        .map(|index| Submission {
            artifact: verify_deployment(
                &synthetic_submission(index),
                ResourceRequestV1::default(),
                &DeploymentPolicyV1::default(),
                txplane_probe::PROFILE.slot_span,
                0x0001_0000,
            )
            .expect("submission verifies"),
        })
        .collect();
    let encoded = build_tx_execution_input(
        submissions,
        &[],
        &RootCallSpec::default(),
        &EnvironmentSpec {
            block_height: 0x1234,
            sender: [0x50; AddressV1::BYTE_LEN].to_vec(),
            ..Default::default()
        },
        &mut cache,
    )
    .expect("input builds");
    (encoded, cache)
}

/// A minimal `ET_DYN` RVA-0 submission whose code bytes differ per `tag`.
fn synthetic_submission(tag: u8) -> riscv32_vm::core::elf_loader::ElfFile {
    let ph_off = 52usize;
    let data_off = ph_off + 32;
    let mut bytes = vec![0u8; data_off];
    bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&0xF3u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&(ph_off as u32).to_le_bytes());
    bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
    bytes[ph_off..ph_off + 4].copy_from_slice(&1u32.to_le_bytes());
    bytes[ph_off + 4..ph_off + 8].copy_from_slice(&(data_off as u32).to_le_bytes());
    bytes[ph_off + 16..ph_off + 20].copy_from_slice(&0x40u32.to_le_bytes());
    bytes[ph_off + 20..ph_off + 24].copy_from_slice(&0x40u32.to_le_bytes());
    bytes[ph_off + 24..ph_off + 28].copy_from_slice(&5u32.to_le_bytes());
    bytes[ph_off + 28..ph_off + 32].copy_from_slice(&4u32.to_le_bytes());
    // Encode complete RV32IM words: ADDI t0, x0, tag + 1. The immediate
    // distinguishes images and stays in 1..=256 even for tag=u8::MAX.
    let instruction = txplane_probe::addi(txplane_probe::T0, 0, i32::from(tag) + 1);
    for _ in 0..(0x40 / 4 - 1) {
        bytes.extend_from_slice(&instruction.to_le_bytes());
    }
    bytes.extend_from_slice(&0x00008067u32.to_le_bytes()); // explicit terminal ret
    riscv32_vm::core::elf_loader::ElfParser::parse_data(&bytes).expect("parses")
}

#[test]
fn synthetic_submissions_verify_and_keep_distinct_image_hashes() {
    let mut hashes = std::collections::BTreeSet::new();
    for tag in [0, 1, u8::MAX] {
        let artifact = verify_deployment(
            &synthetic_submission(tag),
            ResourceRequestV1::default(),
            &DeploymentPolicyV1::default(),
            txplane_probe::PROFILE.slot_span,
            0x0001_0000,
        )
        .unwrap_or_else(|error| panic!("tag={tag}: submission must verify: {error:?}"));
        assert_eq!(artifact.header.layout.code_size, 0x40);
        assert!(
            hashes.insert(artifact.header.image_hash),
            "tag={tag}: different contracts must keep distinct images"
        );
    }
}

/// Boot body: claim the input with `capacity`, record the outcome, decode three
/// header fields with ordinary loads, then attempt the import a second time.
///
/// The harness keeps `t0 = KERNEL_DATA` across the boot body, so these bodies use
/// `t3` for their own scratch base.
///
/// Every observation is taken by the kernel itself, so a passing case proves the
/// kernel can read what it was handed rather than proving the host wrote it.
fn claim_and_inspect(capacity: u32) -> Vec<u32> {
    let mut body = Vec::new();
    body.extend(ecall_with_buffers(
        HCALL_STATE_IMPORT_TX,
        0,
        0,
        TX_INPUT_BUFFER,
        capacity,
    ));
    body.extend(li(T3, KERNEL_SCRATCH));
    body.push(sw(txplane_probe::A0, T3, OBS_STATUS as i32));
    body.push(sw(txplane_probe::A1, T3, OBS_LENGTH as i32));

    // Read the header the way a kernel would: plain loads at documented offsets.
    body.extend(li(T1, TX_INPUT_BUFFER));
    body.push(lw(txplane_probe::T2, T1, 4)); // header.total_size
    body.push(sw(txplane_probe::T2, T3, OBS_TOTAL_SIZE as i32));
    body.push(lw(txplane_probe::T2, T1, 20)); // header.contract_import_count
    body.push(sw(txplane_probe::T2, T3, OBS_IMPORT_COUNT as i32));
    // First ContractImportV1 sits right after the 16-byte RootCallV1, and its
    // domain_load_handle is at +12.
    body.push(lw(
        txplane_probe::T2,
        T1,
        (TxExecutionInputHeaderV1::BYTE_LEN + RootCallV1::BYTE_LEN + 12) as i32,
    ));
    body.push(sw(txplane_probe::T2, T3, OBS_DOMAIN_LOAD_HANDLE as i32));

    // The import is one-shot, so this must be refused.
    body.extend(ecall_with_buffers(
        HCALL_STATE_IMPORT_TX,
        0,
        0,
        TX_INPUT_BUFFER,
        capacity,
    ));
    body.extend(li(T3, KERNEL_SCRATCH));
    body.push(sw(txplane_probe::A0, T3, OBS_SECOND_STATUS as i32));
    body
}

/// The kernel claims the input, reads it, and cannot claim it twice.
#[test]
fn trusted_boot_claims_the_transaction_input_once() {
    let (encoded, cache) = tx_input(2);
    let total = encoded.len() as u32;
    let expected = validate_tx_execution_input(&encoded).expect("host output is valid");

    let probe =
        run(Case::kernel(claim_and_inspect(TX_INPUT_CAPACITY)).with_tx_input(encoded.clone()));

    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert_eq!(
        probe.mode,
        ExecutionMode::Kernel,
        "USER mode is never entered"
    );
    assert_eq!(probe.tx_scratch(OBS_STATUS), HCALL_OK);
    assert_eq!(probe.tx_scratch(OBS_LENGTH), total, "a1 carries total_size");
    assert_eq!(probe.tx_scratch(OBS_TOTAL_SIZE), total);
    assert_eq!(probe.tx_scratch(OBS_IMPORT_COUNT), 2);
    assert_eq!(
        probe.tx_scratch(OBS_SECOND_STATUS),
        HCALL_CONFLICT,
        "the second import must conflict"
    );

    // The handle the kernel read resolves, in the host's own cache, to the
    // artifact that was deployed — that is the whole point of the channel.
    let handle = probe.tx_scratch(OBS_DOMAIN_LOAD_HANDLE);
    let artifact = cache
        .resolve(handle)
        .expect("the handle the kernel read must resolve host-side");
    assert_eq!(artifact.header.layout.code_size, 0x40);
    assert_eq!(
        handle,
        expected
            .contract_import(0)
            .expect("import 0")
            .domain_load_handle
    );

    // What the kernel holds is byte-identical to what the host encoded.
    assert_eq!(probe.tx_input_bytes(total), encoded);
}

/// §2: an insufficient buffer reports the requirement, writes nothing, and leaves
/// the single import unconsumed.
#[test]
fn a_short_buffer_reports_the_requirement_without_consuming_the_import() {
    let (encoded, _cache) = tx_input(1);
    let total = encoded.len() as u32;
    assert!(total > 4, "the input must be longer than the stub buffer");

    // Offer four bytes: too small, so nothing may be written.
    let probe = run(Case::kernel(claim_and_inspect(4)).with_tx_input(encoded));

    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert_eq!(probe.tx_scratch(OBS_STATUS), HCALL_OUT_OF_BOUNDS);
    assert_eq!(
        probe.tx_scratch(OBS_LENGTH),
        total,
        "a1 carries the required size"
    );
    assert_eq!(
        probe.tx_input_bytes(total),
        vec![0u8; total as usize],
        "a refused import writes nothing at all"
    );
    // The opportunity survives the failure, so the retry gets the same refusal
    // rather than a conflict.
    assert_eq!(
        probe.tx_scratch(OBS_SECOND_STATUS),
        HCALL_OUT_OF_BOUNDS,
        "a failed attempt must not consume the import"
    );
}

/// The import takes no request body, so a caller that supplies one is disagreeing
/// with the ABI about what it invoked.
#[test]
fn a_request_body_is_rejected() {
    let (encoded, _cache) = tx_input(1);
    let mut body = Vec::new();
    body.extend(ecall_with_buffers(
        HCALL_STATE_IMPORT_TX,
        KERNEL_SCRATCH,
        4,
        TX_INPUT_BUFFER,
        TX_INPUT_CAPACITY,
    ));
    body.extend(li(T3, KERNEL_SCRATCH));
    body.push(sw(txplane_probe::A0, T3, OBS_STATUS as i32));

    let probe = run(Case::kernel(body).with_tx_input(encoded));
    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert_eq!(probe.tx_scratch(OBS_STATUS), HCALL_INVALID_ARGUMENT);
}

/// A ledger with no transaction to serve reports it instead of faulting the kernel,
/// which would hide the misconfiguration behind a trap. Repeatedly, too: there is
/// nothing to consume, so a second attempt cannot be a conflict.
#[test]
fn a_missing_transaction_input_is_reported() {
    let probe = run(Case::kernel(claim_and_inspect(TX_INPUT_CAPACITY)));
    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert_eq!(probe.tx_scratch(OBS_STATUS), HCALL_NOT_FOUND);
    assert_eq!(probe.tx_scratch(OBS_SECOND_STATUS), HCALL_NOT_FOUND);
}

/// The input is host-side: it exists only in the host's context until the kernel
/// claims it, and it is never projected into a user view.
#[test]
fn the_input_is_not_mapped_into_the_guest() {
    let (encoded, _cache) = tx_input(1);
    let total = encoded.len() as u32;

    // A kernel that never imports sees an untouched buffer.
    let probe = run(Case::kernel(vec![]).with_tx_input(encoded.clone()));
    assert_eq!(
        probe.tx_input_bytes(total),
        vec![0u8; total as usize],
        "the host must not write the input anywhere by itself"
    );

    // After a successful import the bytes live on a kernel page. Ask the host's
    // user-reference service whether the user view can reach them: L2's third
    // permission path, reused here.
    let mut body = claim_and_inspect(TX_INPUT_CAPACITY);
    body.extend(ecall_with_buffers(
        txplane_probe::HCALL_PROBE_USER_REF,
        0,
        0,
        0,
        0,
    ));
    let probe = run(Case::kernel(body)
        .with_tx_input(encoded)
        .with_user_ref(UserRef {
            view: ViewSelector::User,
            ptr: TX_INPUT_BUFFER,
            len: 4,
            write: false,
        }));
    assert!(!probe.user_ran, "USER mode is never entered here");
    assert_eq!(
        probe.status,
        txplane_abi::suite::stable_v1::core::HCALL_PERMISSION_DENIED,
        "the imported input must stay invisible to USER mode"
    );
}

/// One decoded import is enough to prove the kernel's view of the array stride:
/// the second import's handle differs from the first's.
#[test]
fn the_kernel_can_walk_the_contract_import_array() {
    // Two rows are sufficient to prove the stride and keep the canonical
    // Suite 4 input inside this probe's fixed 1 KiB import buffer.
    let (encoded, _cache) = tx_input(2);
    let total = encoded.len() as u32;
    let probe = run(Case::kernel(claim_and_inspect(TX_INPUT_CAPACITY)).with_tx_input(encoded));

    let received = probe.tx_input_bytes(total);
    let input = validate_tx_execution_input(&received).expect("the kernel holds a valid input");
    let handles: Vec<u32> = (0..input.header().contract_import_count)
        .map(|index| {
            input
                .contract_import(index)
                .expect("import")
                .domain_load_handle
        })
        .collect();
    assert_eq!(handles.len(), 2);
    assert_eq!(
        handles
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        2,
        "each import names its own image"
    );
    assert_eq!(
        input.header().contract_imports_offset,
        (TxExecutionInputHeaderV1::BYTE_LEN + RootCallV1::BYTE_LEN) as u32
    );
    assert_eq!(
        ContractImportV1::BYTE_LEN,
        40,
        "the stride the kernel walks"
    );
}
