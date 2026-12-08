//! Building the transaction execution input the kernel claims at boot.
//!
//! The encoding is canonical: one fixed physical order, every
//! offset 4-byte aligned and relative to the header, minimal zero padding, and a
//! `total_size` that covers the last segment exactly. Nothing about the encoding
//! may depend on host handles, cache hits, database iteration order or physical
//! page addresses — otherwise two nodes would hand their kernels different bytes
//! and derive different `ContractHandle`s.
//!
//! What this produces is host-side and is never mapped into the guest. It is handed
//! to a ledger, and the kernel gets a copy from there — once — through
//! `HCALL_STATE_IMPORT_TX`. Holding the input and enforcing the one-shot claim belong
//! to the ledger ([`ledger_interface::TransactionImport`]), not here: encoding a
//! transaction and serving it are different jobs.

use txplane_abi::suite::stable_v1::entry_abi::{EntryAbiAccessPlanV1, EntryAbiRecordV1};
use txplane_abi::suite::stable_v1::entry_abi::{GRANT_READ, GRANT_RIGHTS_MASK, GRANT_WRITE};
use txplane_abi::suite::stable_v1::hook::{
    ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1,
};
use txplane_abi::suite::stable_v1::ledger::{
    ContractImportV1, EventDeclarationV1, ObjectImportV1, RootArgumentAccessV1,
    TxExecutionInputPartsV1,
    encode_tx_execution_input_into, tx_execution_input_encoded_len, validate_tx_execution_input,
};

use super::domain_image::{DomainArtifact, DomainImageCache};

// Demo-local namespaces for host-opaque contract metadata handles. These values are
// deliberately content-order-derived and non-zero: the ready-to-publish ABI validator
// rejects a missing host record or entry ABI table even when this host has no chain
// database behind those records.
const HOST_CONTRACT_RECORD_HANDLE_BASE: u32 = 0x0100_0001;

/// A submission plus the deterministic key it sorts under.
///
/// A real chain adapter orders `ContractImports` by
/// `<CanonicalEncode(ContractRef), CanonicalEncode(CodeArtifactRef)>`. This demo
/// host has no chain records, so it uses the artifact's own digests, which are
/// equally content-derived: the ordering therefore cannot be influenced by the
/// command line or by iteration order.
pub struct Submission {
    pub artifact: DomainArtifact,
}

/// Chain environment for the transaction.
#[derive(Debug, Clone, Default)]
pub struct EnvironmentSpec {
    pub block_height: u64,
    pub epoch: u64,
    pub timestamp: u64,
    pub sender: Vec<u8>,
    pub tx_identity: Vec<u8>,
}

/// One pre-existing object the transaction imports.
///
/// The bytes are the ledger's pre-execution content. This host has no chain, so an
/// operator supplies them; a node's chain adapter would read them from state. Either
/// way the interpreter never takes them from here — it reads them back through the
/// port, because that is the only path a real chain has (see
/// [`object_plane`](super::object_plane)).
#[derive(Debug, Clone, Default)]
pub struct ObjectSpec {
    /// Node-local ledger identity. Opaque to the guest, and never orderable by it
    /// (T4 §3.3).
    pub host_object_handle: u32,
    /// Frozen layout catalogue reference.
    pub layout_ref: u32,
    /// `GRANT_*` bits the root call receives over the object. `GRANT_WRITE` is what
    /// makes the kernel clone the canonical pages into transaction-private ones.
    pub rights: u32,
    pub bytes: Vec<u8>,
}

/// Which member the transaction starts in.
#[derive(Debug, Clone, Default)]
pub struct RootCallSpec {
    /// Zero-based index into the canonically ordered contract imports.
    pub root_contract_handle: u32,
    pub entry_id: u32,
    pub arguments: Vec<u8>,
}

/// Assign dense domain ids and member indices, then encode the input.
///
/// Contract imports are sorted by `(source_hash, image_hash)`, so the transaction
/// numbering follows content rather than the order the operator listed files in.
/// One artifact becomes one domain with a single member in this demo, so
/// `DomainID` equals the import index and `MemberIndex` is always zero.
pub fn build_tx_execution_input(
    submissions: Vec<Submission>,
    objects: &[ObjectSpec],
    root: &RootCallSpec,
    environment: &EnvironmentSpec,
    cache: &mut DomainImageCache,
) -> Result<Vec<u8>, String> {
    build_tx_execution_input_with_events(submissions, objects, root, environment, cache, &[])
}

/// Publish explicit member event authority alongside the ordinary demo input.
/// Declaration handles use the same canonical import order as `RootCallSpec`;
/// callers must take the declarations from admitted member metadata.
pub(super) fn build_tx_execution_input_with_events(
    submissions: Vec<Submission>,
    objects: &[ObjectSpec],
    root: &RootCallSpec,
    environment: &EnvironmentSpec,
    cache: &mut DomainImageCache,
    event_declarations: &[EventDeclarationV1],
) -> Result<Vec<u8>, String> {
    // Do not derive deterministic ordering or publish any handles from unchecked
    // duplicate metadata. A bad later submission must not partially fill the cache.
    for submission in &submissions {
        submission
            .artifact
            .validate()
            .map_err(|error| error.to_string())?;
    }
    let mut ordered = submissions;
    ordered.sort_by(|left, right| {
        (
            left.artifact.header.source_hash,
            left.artifact.header.image_hash,
        )
            .cmp(&(
                right.artifact.header.source_hash,
                right.artifact.header.image_hash,
            ))
    });

    let mut imports = Vec::with_capacity(ordered.len());
    for (index, submission) in ordered.into_iter().enumerate() {
        let domain_id = u32::try_from(index)
            .map_err(|_| "too many contract imports for the wire format".to_string())?;
        let host_contract_record_handle =
            HOST_CONTRACT_RECORD_HANDLE_BASE
                .checked_add(domain_id)
                .ok_or_else(|| "contract record handle space exhausted".to_string())?;
        let handle = cache
            .insert(domain_id, submission.artifact)
            .map_err(|error| error.to_string())?;
        imports.push(ContractImportV1 {
            // A real chain resolves these through its record and ABI catalogues. The
            // demo has no such database, but still publishes stable opaque identities
            // so the same ready-input contract applies at the VM boundary.
            host_contract_record_handle,
            domain_id,
            member_index: 0,
            domain_load_handle: handle,
            // This demo publishes one canonical Entry V2 record per imported
            // member. The index therefore is also the first entry owned by
            // this ContractImport.
            entry_first: domain_id,
            call_binding_first: 0,
            create_type_set_ref: 0,
            // Same reason: no deploy-time record here, so the domain declares no
            // named-slot set and every `bound_state_key` is refused by the kernel.
            bound_state_key_set_ref: 0,
            member_base_offset: 0,
            initial_sp_offset: txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1
                .slot_span
                - 16,
        });
    }
    if root.root_contract_handle as usize >= imports.len() {
        return Err(format!(
            "root_contract_handle {} names no contract import ({} imported)",
            root.root_contract_handle,
            imports.len()
        ));
    }

    // Object imports keep the order the ledger presents them in: `ObjectImportRef` is
    // the index, and T4 §3.4 derives `ObjectID` from it, so reordering here would
    // silently renumber the objects the kernel grants access to.
    let mut object_imports = Vec::with_capacity(objects.len());
    let mut accesses = Vec::with_capacity(objects.len());
    for (index, object) in objects.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| "too many object imports".to_string())?;
        let logical_length = u32::try_from(object.bytes.len())
            .map_err(|_| format!("object {index} is larger than the address space"))?;
        if object.rights & !GRANT_RIGHTS_MASK != 0
            || (object.rights & GRANT_WRITE != 0 && object.rights & GRANT_READ == 0)
        {
            return Err(format!(
                "object {index} rights {:#x} are not a valid GRANT_* set",
                object.rights
            ));
        }
        object_imports.push(ObjectImportV1 {
            host_object_handle: object.host_object_handle,
            // The host has not built the pages yet, and even once it has, recording the
            // handle belongs to the ledger that owns this input (§4.2 step 3).
            page_span_handle: 0,
            // The demo host keeps no object-type catalogue, so nothing here can name a
            // type. Delete and transfer resolve through this field, which is another way
            // of saying this input only carries objects the transaction reads or writes.
            object_type_id: 0,
            object_layout_ref: object.layout_ref,
            logical_length,
        });
        // §3.4: an object introduced by the transaction's parameters carries a
        // frame-level temporary authorization, keyed by its position in the root ABI.
        accesses.push(RootArgumentAccessV1 {
            object_import_ref: index,
            value_path_id: index,
            rights: object.rights,
        });
    }

    let encoded = encode(
        &imports,
        &object_imports,
        &accesses,
        root,
        environment,
        event_declarations,
    )?;
    // The host validates its own output: a producer bug must surface here, not as
    // a kernel fault after the input is already in guest memory.
    validate_tx_execution_input(&encoded)
        .map_err(|error| format!("host produced an invalid tx execution input: {error:?}"))?;
    Ok(encoded)
}

/// Lay the blob out through the Suite 4 canonical encoder.
fn encode(
    imports: &[ContractImportV1],
    object_imports: &[ObjectImportV1],
    accesses: &[RootArgumentAccessV1],
    root: &RootCallSpec,
    environment: &EnvironmentSpec,
    event_declarations: &[EventDeclarationV1],
) -> Result<Vec<u8>, String> {
    let metadata = demo_entry_metadata(imports.len(), root)?;
    let parts = TxExecutionInputPartsV1 {
        event_declarations,
        root_contract_handle: root.root_contract_handle,
        entry_id: root.entry_id,
        contract_imports: imports,
        call_bindings: &[],
        object_imports,
        bound_state_access: &[],
        root_argument_access: accesses,
        block_height: environment.block_height,
        epoch: environment.epoch,
        timestamp: environment.timestamp,
        entry_metadata: &metadata,
        root_arguments: &root.arguments,
        sender: &environment.sender,
        tx_identity: &environment.tx_identity,
    };
    let len = tx_execution_input_encoded_len(&parts)
        .map_err(|error| format!("cannot size transaction input: {error:?}"))?;
    let mut bytes = vec![0u8; len as usize];
    encode_tx_execution_input_into(&mut bytes, &parts)
        .map_err(|error| format!("cannot encode transaction input: {error:?}"))?;
    Ok(bytes)
}

/// Build the smallest canonical Entry ABI V2 directory for the standalone VM
/// demo, which has no deployed entry catalogue of its own.
///
/// Each imported member receives one public entry. The root keeps the
/// transaction-selected EntryID; non-root imports expose their primary entry.
/// ABI and access-plan records remain adjacent and the plan is derived from the
/// authoritative ABI row, exactly as the shared validator requires.
pub(super) fn demo_entry_metadata(
    import_count: usize,
    root: &RootCallSpec,
) -> Result<Vec<u8>, String> {
    let count = u32::try_from(import_count)
        .map_err(|_| "too many entry metadata records for the wire format".to_string())?;
    let records_offset = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
    let abi_offset = records_offset
        .checked_add(
            count
                .checked_mul(EntryMetadataRecordV1::BYTE_LEN as u32)
                .ok_or_else(|| "entry metadata record size overflow".to_string())?,
        )
        .ok_or_else(|| "entry metadata record offset overflow".to_string())?;
    let plans_offset = abi_offset
        .checked_add(
            count
                .checked_mul(EntryAbiRecordV1::BYTE_LEN)
                .ok_or_else(|| "entry ABI size overflow".to_string())?,
        )
        .ok_or_else(|| "entry ABI offset overflow".to_string())?;
    let total_size = plans_offset
        .checked_add(
            count
                .checked_mul(EntryAbiAccessPlanV1::BYTE_LEN)
                .ok_or_else(|| "entry access-plan size overflow".to_string())?,
        )
        .ok_or_else(|| "entry metadata total size overflow".to_string())?;
    let header = EntryMetadataBundleHeaderV1 {
        header_size: records_offset,
        total_size,
        entry_records_offset: records_offset,
        entry_record_count: count,
        bindings_offset: 0,
        binding_count: 0,
        caller_handles_offset: 0,
        caller_handle_count: 0,
    };
    let mut bytes = vec![0u8; total_size as usize];
    bytes[..EntryMetadataBundleHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());

    for index in 0..count {
        let entry_id = if index == root.root_contract_handle {
            root.entry_id
        } else {
            0
        };
        let abi = EntryAbiRecordV1::demo_u32_in_u32_out(index, entry_id);
        let plan = EntryAbiAccessPlanV1::derive(&abi)
            .ok_or_else(|| format!("cannot derive Entry V2 access plan for contract {index}"))?;
        let entry_abi_offset = abi_offset + index * EntryAbiRecordV1::BYTE_LEN;
        let access_plan_offset = plans_offset + index * EntryAbiAccessPlanV1::BYTE_LEN;
        let record = EntryMetadataRecordV1 {
            entry_id,
            external_entry_offset: 4,
            visibility: ENTRY_VISIBILITY_PUBLIC,
            caller_first: 0,
            caller_count: 0,
            entry_abi_offset,
            entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
            access_plan_offset,
            access_plan_length: EntryAbiAccessPlanV1::BYTE_LEN,
            binding_first: 0,
            binding_count: 0,
            reserved: 0,
        };
        let record_start =
            records_offset as usize + index as usize * EntryMetadataRecordV1::BYTE_LEN;
        bytes[record_start..record_start + EntryMetadataRecordV1::BYTE_LEN]
            .copy_from_slice(&record.to_le_bytes());
        let abi_start = entry_abi_offset as usize;
        bytes[abi_start..abi_start + EntryAbiRecordV1::BYTE_LEN as usize]
            .copy_from_slice(&abi.to_le_bytes());
        let plan_start = access_plan_offset as usize;
        bytes[plan_start..plan_start + EntryAbiAccessPlanV1::BYTE_LEN as usize]
            .copy_from_slice(&plan.to_le_bytes());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::domain_image::{DeploymentPolicyV1, ResourceRequestV1, verify_deployment};
    use crate::core::elf_loader::{ElfFile, ElfParser};
    use ledger_interface::{HcallStatus, ImportOutcome};
    use txplane_abi::suite::stable_v1::core::{HCALL_CONFLICT, HCALL_OK, HCALL_OUT_OF_BOUNDS};
    use txplane_abi::suite::stable_v1::ledger::{
        ImportTxStatus, validate_tx_execution_input_ready,
    };

    fn submission_elf(code_byte: u8) -> ElfFile {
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
        let base = ph_off;
        bytes[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[base + 4..base + 8].copy_from_slice(&(data_off as u32).to_le_bytes());
        bytes[base + 16..base + 20].copy_from_slice(&0x40u32.to_le_bytes());
        bytes[base + 20..base + 24].copy_from_slice(&0x40u32.to_le_bytes());
        bytes[base + 24..base + 28].copy_from_slice(&5u32.to_le_bytes());
        bytes[base + 28..base + 32].copy_from_slice(&4u32.to_le_bytes());
        // Distinct, valid RV32IM instructions retain the fixture's different
        // content hashes without relying on arbitrary executable bytes.
        let instruction = (u32::from(code_byte) << 20) | 0x13; // ADDI x0,x0,tag
        bytes.extend(instruction.to_le_bytes().repeat(0x40 / 4 - 1));
        // The complete RX extent has an explicit endpoint, not a fallthrough
        // into unmapped memory. The preceding tag words still distinguish hashes.
        bytes.extend(0x0000_8067u32.to_le_bytes()); // ret
        ElfParser::parse_data(&bytes).expect("submission parses")
    }

    fn submission(code_byte: u8) -> Submission {
        Submission {
            artifact: verify_deployment(
                &submission_elf(code_byte),
                ResourceRequestV1::default(),
                &DeploymentPolicyV1::default(),
                0x0040_0000,
                0x0001_0000,
            )
            .expect("verifies"),
        }
    }

    fn build(count: u8) -> (Vec<u8>, DomainImageCache) {
        build_importing(count, &[])
    }

    fn build_importing(count: u8, objects: &[ObjectSpec]) -> (Vec<u8>, DomainImageCache) {
        let mut cache = DomainImageCache::new();
        let submissions = (0..count).map(submission).collect();
        let encoded = build_tx_execution_input(
            submissions,
            objects,
            &RootCallSpec::default(),
            &EnvironmentSpec {
                block_height: 0x1_0000_0007,
                timestamp: 42,
                sender: [0x53; 32].to_vec(),
                ..Default::default()
            },
            &mut cache,
        )
        .expect("builds");
        (encoded, cache)
    }

    #[test]
    fn corrupt_submissions_are_rejected_before_sorting_or_publishing_handles() {
        for bad_first in [true, false] {
            let valid = submission(1);
            let mut invalid = submission(2);
            invalid.artifact.header.source_hash[0] ^= 1;
            let submissions = if bad_first {
                vec![invalid, valid]
            } else {
                vec![valid, invalid]
            };
            let mut cache = DomainImageCache::new();
            cache.insert(99, submission(3).artifact).unwrap();
            let before = format!("{cache:?}");
            let error = build_tx_execution_input(
                submissions,
                &[],
                &RootCallSpec::default(),
                &EnvironmentSpec::default(),
                &mut cache,
            )
            .unwrap_err();
            assert!(error.contains("decoded DomainImage header"), "{error}");
            assert_eq!(format!("{cache:?}"), before);
        }
    }

    /// The encoding passes the shared validator, so what the kernel will check is
    /// what the host produced.
    #[test]
    fn the_encoding_is_canonical_and_self_describing() {
        let (encoded, _cache) = build(2);
        let input = validate_tx_execution_input(&encoded).expect("valid");

        assert_eq!(input.header().total_size as usize, encoded.len());
        assert_eq!(input.header().contract_import_count, 2);
        assert_eq!(input.header().object_import_count, 0);
        assert_eq!(
            input.header().object_imports_offset,
            0,
            "empty arrays encode as offset = count = 0"
        );
        assert_eq!(input.environment().block_height(), 0x1_0000_0007);
        assert_eq!(input.environment().timestamp(), 42);
        assert_eq!(input.sender(), &[0x53; 32]);
        assert!(input.tx_identity().is_empty());
        assert!(input.root_arguments().is_empty());

        // Canonical physical order: root call, imports, environment, then bytes. The
        // record sizes come from the ABI, so a field added there moves these offsets
        // instead of failing here.
        assert_eq!(input.header().root_call_offset, 80);
        assert_eq!(input.header().contract_imports_offset, 96);
        assert_eq!(
            input.header().environment_offset as usize,
            96 + 2 * ContractImportV1::BYTE_LEN
        );
    }

    /// Every import carries the opaque handle the host cache issued, and the
    /// kernel can resolve a contract handle to an artifact through it.
    #[test]
    fn imports_carry_resolvable_image_handles() {
        let (encoded, cache) = build(2);
        let input = validate_tx_execution_input(&encoded).unwrap();

        for index in 0..input.header().contract_import_count {
            let import = input.contract_import(index).expect("import");
            assert_eq!(import.domain_id, index, "dense domain ids");
            assert_eq!(import.member_index, 0);
            let artifact = cache
                .resolve(import.domain_load_handle)
                .expect("handle resolves to an artifact");
            assert_eq!(artifact.header.layout.code_size, 0x40);
        }
        assert!(input.contract_import(2).is_none());
    }

    /// The runtime validates the ledger payload with the stricter publication gate
    /// before copying it into kernel memory. Host-encoded inputs therefore need real
    /// non-zero opaque identities even though the demo has no chain-side catalogues.
    #[test]
    fn host_encoded_contract_imports_are_ready_for_publication() {
        let (encoded, _cache) = build(2);
        let input = validate_tx_execution_input_ready(&encoded).expect("ready for import");

        for index in 0..input.header().contract_import_count {
            let import = input.contract_import(index).expect("contract import");
            assert_ne!(import.host_contract_record_handle, 0);
            assert_ne!(
                import.host_contract_record_handle, import.domain_load_handle,
                "opaque handle namespaces must remain distinct"
            );
            assert_ne!(import.initial_sp_offset, 0);
        }
    }

    /// Ordering follows content, not the order the operator listed submissions in.
    #[test]
    fn the_import_order_does_not_depend_on_host_iteration_order() {
        let mut forward_cache = DomainImageCache::new();
        let forward = build_tx_execution_input(
            vec![submission(1), submission(2), submission(3)],
            &[],
            &RootCallSpec::default(),
            &EnvironmentSpec::default(),
            &mut forward_cache,
        )
        .unwrap();

        let mut reverse_cache = DomainImageCache::new();
        let reverse = build_tx_execution_input(
            vec![submission(3), submission(2), submission(1)],
            &[],
            &RootCallSpec::default(),
            &EnvironmentSpec::default(),
            &mut reverse_cache,
        )
        .unwrap();

        assert_eq!(forward, reverse, "the encoding must be order-independent");
    }

    /// §2's outcomes mean the same thing on both sides of the seam.
    ///
    /// The one-shot import itself is the ledger's, and `ledger_interface`'s contract suite
    /// pins its behaviour. What has to be checked *here* is that the two vocabularies
    /// agree: the guest kernel reads `txplane_abi`'s `ImportTxStatus`, the
    /// interpreter answers with `ledger_interface`'s `ImportOutcome`, and the port
    /// deliberately shares no crate with the ABI so that a chain need not adopt ours.
    /// Nothing but a test keeps the numbers from drifting apart.
    #[test]
    fn the_port_and_the_shared_abi_agree_on_import_outcomes() {
        let (encoded, _cache) = build(1);
        let total = encoded.len() as u32;

        let pairs = [
            (
                ImportOutcome::Imported(encoded),
                ImportTxStatus::Ok { written: total },
            ),
            (
                ImportOutcome::NeedsCapacity { required: total },
                ImportTxStatus::OutOfBounds { required: total },
            ),
            (ImportOutcome::AlreadyImported, ImportTxStatus::Conflict),
        ];
        for (port, abi) in pairs {
            let (status, value) = port.registers();
            assert_eq!(
                (status.as_u32(), value),
                abi.hcall_pair(),
                "{port:?} and {abi:?} must reach the kernel as the same registers"
            );
        }

        // And the status numbers themselves, since the port restates them.
        assert_eq!(HcallStatus::Ok.as_u32(), HCALL_OK);
        assert_eq!(HcallStatus::OutOfBounds.as_u32(), HCALL_OUT_OF_BOUNDS);
        assert_eq!(HcallStatus::Conflict.as_u32(), HCALL_CONFLICT);
    }

    #[test]
    fn a_root_handle_naming_no_import_is_rejected() {
        let mut cache = DomainImageCache::new();
        let error = build_tx_execution_input(
            vec![submission(1)],
            &[],
            &RootCallSpec {
                root_contract_handle: 3,
                ..Default::default()
            },
            &EnvironmentSpec::default(),
            &mut cache,
        )
        .unwrap_err();
        assert!(error.contains("names no contract import"), "{error}");
    }

    /// Two objects reach the kernel as two imports plus their grants, and the arrays sit
    /// where §1.1's physical order puts them — between the contract imports and the
    /// environment, which is what moves the environment along.
    #[test]
    fn objects_become_imports_and_grants_in_canonical_places() {
        let objects = [
            ObjectSpec {
                host_object_handle: 0xA1,
                layout_ref: 0x11,
                rights: GRANT_READ,
                bytes: vec![7u8; 40],
            },
            ObjectSpec {
                host_object_handle: 0xA2,
                layout_ref: 0x22,
                rights: GRANT_READ | GRANT_WRITE,
                bytes: vec![9u8; 5_000],
            },
        ];
        let (encoded, _cache) = build_importing(1, &objects);
        let input = validate_tx_execution_input(&encoded).expect("valid");

        assert_eq!(input.header().object_import_count, 2);
        assert_eq!(input.header().root_argument_access_count, 2);
        assert_eq!(
            input.header().bound_state_access_count,
            0,
            "inherent state needs a BoundStateKey the domain declared"
        );

        for (index, expected) in objects.iter().enumerate() {
            let index = u32::try_from(index).expect("two objects");
            let import = input.object_import(index).expect("import");
            assert_eq!(import.host_object_handle, expected.host_object_handle);
            assert_eq!(import.object_layout_ref, expected.layout_ref);
            assert_eq!(import.logical_length as usize, expected.bytes.len());
            assert_eq!(
                import.page_span_handle, 0,
                "the pages do not exist yet, and recording them is the ledger's"
            );

            let access = input.root_argument_access(index).expect("grant");
            assert_eq!(
                access.object_import_ref, index,
                "§3.4 derives ObjectID from the import position"
            );
            assert_eq!(access.rights, expected.rights);
        }

        // Canonical order: root call, contract imports, object imports, root argument
        // access, environment.
        let objects_at = 96 + ContractImportV1::BYTE_LEN;
        let accesses_at = objects_at + 2 * ObjectImportV1::BYTE_LEN;
        assert_eq!(input.header().contract_imports_offset, 96);
        assert_eq!(input.header().object_imports_offset as usize, objects_at);
        assert_eq!(
            input.header().root_argument_access_offset as usize,
            accesses_at
        );
        assert_eq!(
            input.header().environment_offset as usize,
            accesses_at + 2 * RootArgumentAccessV1::BYTE_LEN,
            "the arrays push the environment along"
        );
    }

    /// Rights come from the chain's verified ledger relations, so an invalid rights set
    /// is a host bug and must not reach the kernel.
    #[test]
    fn a_grant_set_the_abi_forbids_is_refused() {
        for rights in [GRANT_WRITE, 1 << 8, GRANT_READ | (1 << 5)] {
            let mut cache = DomainImageCache::new();
            let error = build_tx_execution_input(
                vec![submission(1)],
                &[ObjectSpec {
                    host_object_handle: 1,
                    layout_ref: 0,
                    rights,
                    bytes: vec![1],
                }],
                &RootCallSpec::default(),
                &EnvironmentSpec::default(),
                &mut cache,
            )
            .expect_err("an invalid grant set must be refused");
            assert!(error.contains("valid GRANT_* set"), "{error}");
        }
    }

    /// Root arguments and both byte strings land after the environment, in order,
    /// with `total_size` covering the last one exactly.
    #[test]
    fn variable_byte_segments_follow_the_environment_in_order() {
        let mut cache = DomainImageCache::new();
        let encoded = build_tx_execution_input(
            vec![submission(1)],
            &[],
            &RootCallSpec {
                root_contract_handle: 0,
                entry_id: 7,
                arguments: b"arg".to_vec(),
            },
            &EnvironmentSpec {
                sender: [0x77; 32].to_vec(),
                tx_identity: b"txid".to_vec(),
                ..Default::default()
            },
            &mut cache,
        )
        .unwrap();
        let input = validate_tx_execution_input(&encoded).expect("valid");

        assert_eq!(input.root_arguments(), b"arg");
        assert_eq!(input.sender(), &[0x77; 32]);
        assert_eq!(input.tx_identity(), b"txid");
        assert_eq!(input.root_call().entry_id, 7);
        assert!(input.root_call().args_offset > input.header().environment_offset);
        assert!(input.environment().sender_offset > input.root_call().args_offset);
        assert_eq!(
            input.environment().tx_identity_offset + input.environment().tx_identity_length,
            input.header().total_size,
            "no uninterpreted tail"
        );
    }
}
