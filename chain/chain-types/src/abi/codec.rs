mod model;

pub use model::{
    decode_process_execution_package, encode_process_execution_package,
    decode_artifact, decode_contract_manifest, decode_execution_package, decode_execution_profile,
    decode_execution_result, decode_hcall_request, decode_hcall_response, decode_ledger_object,
    decode_receipt, validated_execution_package_len, encode_artifact, encode_contract_manifest, encode_execution_package,
    encode_execution_profile, encode_execution_result, encode_hcall_request, encode_hcall_response,
    encode_hcall_response_v1, encode_ledger_object, encode_receipt,
};

use model::{
    decode_artifact_format, decode_contract_call_imports, decode_entry_metadata,
    decode_manifest_nested, decode_manifest_nested_v1, decode_prelink_entry_signatures_v3,
    decode_prelink_entry_signatures_version, encode_contract_call_imports, encode_entry_metadata,
    encode_manifest_nested, encode_prelink_entry_signatures,
};

use crate::{
    abi::{AccessMode, GasPaymentRequest, ObjectInput, Transaction, TransactionPayload},
    error::{ChainError, ErrorCode},
};

pub(super) const MAX_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_ITEMS: usize = 4_096;
const TRANSACTION_MAGIC: [u8; 4] = *b"TXPL";
const TRANSACTION_VERSION_V1: u16 = 1;
const TRANSACTION_VERSION_V2: u16 = 2;
const TRANSACTION_VERSION_V3: u16 = 3;
const TRANSACTION_VERSION_V4: u16 = 4;
const TRANSACTION_VERSION_V5: u16 = 5;
const TRANSACTION_VERSION_V6: u16 = 6;
const TRANSACTION_VERSION_V7: u16 = 7;
const TRANSACTION_VERSION: u16 = 8;

const PAYLOAD_INVOKE: u8 = 1;
const PAYLOAD_DEPLOY: u8 = 2;

pub fn encode_transaction(transaction: &Transaction) -> Result<Vec<u8>, ChainError> {
    let mut encoder = Encoder::message(TRANSACTION_MAGIC, TRANSACTION_VERSION);
    encoder.u64(transaction.id);
    encoder.u64(transaction.caller);
    encoder.u64(transaction.resource_limit);
    encoder.bool(transaction.gas_payment.is_some());
    if let Some(payment) = transaction.gas_payment {
        encoder.u64(payment.gas_object_id);
        encoder.u32(payment.fee_terms_handle);
        encoder.u64(payment.expected_version);
    }

    match &transaction.payload {
        TransactionPayload::Invoke {
            entry_contract,
            contract_dependencies,
            arguments,
            object_inputs,
        } => {
            ensure_sorted_unique(contract_dependencies, "contract dependencies")?;
            ensure_object_inputs(object_inputs)?;
            encoder.u8(PAYLOAD_INVOKE);
            encoder.u64(*entry_contract);
            encoder.u64_vec(contract_dependencies)?;
            encoder.bytes(arguments)?;
            encoder.len(object_inputs.len())?;
            for input in object_inputs {
                encode_object_input(&mut encoder, input);
            }
        }
        TransactionPayload::Deploy {
            format,
            code,
            manifest,
        } => {
            encoder.u8(PAYLOAD_DEPLOY);
            encoder.u8(*format as u8);
            encoder.bytes(code)?;
            encode_manifest_nested(&mut encoder, manifest)?;
            encode_prelink_entry_signatures(&mut encoder, &manifest.prelink_entry_signatures)?;
            encode_contract_call_imports(&mut encoder, &manifest.call_imports)?;
            encode_entry_metadata(
                &mut encoder,
                &manifest.entry_hooks,
                &manifest.effect_bindings,
            )?;
        }
    }
    Ok(encoder.finish())
}

pub fn decode_transaction(bytes: &[u8]) -> Result<Transaction, ChainError> {
    let (mut decoder, version) = Decoder::message(bytes, TRANSACTION_MAGIC)?;
    decoder.retired_module_layout = version < TRANSACTION_VERSION;
    if !matches!(
        version,
        TRANSACTION_VERSION_V1
            | TRANSACTION_VERSION_V2
            | TRANSACTION_VERSION_V3
            | TRANSACTION_VERSION_V4
            | TRANSACTION_VERSION_V5
            | TRANSACTION_VERSION_V6
            | TRANSACTION_VERSION_V7
            | TRANSACTION_VERSION
    ) {
        return Err(codec_error("unsupported transaction version"));
    }

    let id = decoder.u64()?;
    let caller = decoder.u64()?;
    let resource_limit = decoder.u64()?;
    let gas_payment = if decoder.bool()? {
        Some(GasPaymentRequest {
            gas_object_id: decoder.u64()?,
            fee_terms_handle: decoder.u32()?,
            expected_version: decoder.u64()?,
        })
    } else {
        None
    };

    let payload = match decoder.u8()? {
        PAYLOAD_INVOKE => {
            let entry_contract = decoder.u64()?;
            let contract_dependencies = decoder.u64_vec()?;
            ensure_sorted_unique(&contract_dependencies, "contract dependencies")?;
            let arguments = decoder.bytes()?.to_vec();
            let count = decoder.len()?;
            let object_inputs = decode_object_inputs(&mut decoder, count)?;
            ensure_object_inputs(&object_inputs)?;
            TransactionPayload::Invoke {
                entry_contract,
                contract_dependencies,
                arguments,
                object_inputs,
            }
        }
        PAYLOAD_DEPLOY => {
            let format = decode_artifact_format(decoder.u8()?)?;
            let code = decoder.bytes()?.to_vec();
            let mut manifest = if version == TRANSACTION_VERSION_V1 {
                decode_manifest_nested_v1(&mut decoder)?
            } else {
                decode_manifest_nested(&mut decoder)?
            };
            if version == TRANSACTION_VERSION_V3 {
                manifest.prelink_entry_signatures =
                    decode_prelink_entry_signatures_v3(&mut decoder)?;
            } else if matches!(
                version,
                TRANSACTION_VERSION_V4
                    | TRANSACTION_VERSION_V5
                    | TRANSACTION_VERSION_V6
                    | TRANSACTION_VERSION_V7
                    | TRANSACTION_VERSION
            ) {
                manifest.prelink_entry_signatures = decode_prelink_entry_signatures_version(
                    &mut decoder,
                    version >= TRANSACTION_VERSION_V7,
                )?;
            }
            if matches!(
                version,
                TRANSACTION_VERSION_V5 | TRANSACTION_VERSION_V6 | TRANSACTION_VERSION_V7 | TRANSACTION_VERSION
            ) {
                manifest.call_imports = decode_contract_call_imports(&mut decoder)?;
            }
            if matches!(version, TRANSACTION_VERSION_V6 | TRANSACTION_VERSION_V7 | TRANSACTION_VERSION) {
                (manifest.entry_hooks, manifest.effect_bindings) =
                    decode_entry_metadata(&mut decoder)?;
            }
            TransactionPayload::Deploy {
                format,
                code,
                manifest,
            }
        }
        _ => return Err(codec_error("unknown transaction payload")),
    };

    decoder.end()?;
    Ok(Transaction {
        id,
        caller,
        resource_limit,
        gas_payment,
        payload,
    })
}

fn decode_object_inputs(
    decoder: &mut Decoder<'_>,
    count: usize,
) -> Result<Vec<ObjectInput>, ChainError> {
    let mut inputs = Vec::with_capacity(count);
    for _ in 0..count {
        inputs.push(ObjectInput {
            object_id: decoder.u64()?,
            version: decoder.u64()?,
            access_mode: decode_access_mode(decoder.u8()?)?,
        });
    }
    Ok(inputs)
}

pub(super) fn encode_object_input(encoder: &mut Encoder, input: &ObjectInput) {
    encoder.u64(input.object_id);
    encoder.u64(input.version);
    encoder.u8(input.access_mode as u8);
}

pub(super) fn ensure_object_inputs(inputs: &[ObjectInput]) -> Result<(), ChainError> {
    ensure_sorted_by_key(inputs, |item| item.object_id, "object inputs")
}

pub(super) fn decode_access_mode(value: u8) -> Result<AccessMode, ChainError> {
    match value {
        1 => Ok(AccessMode::Read),
        2 => Ok(AccessMode::Write),
        3 => Ok(AccessMode::WriteDelete),
        _ => Err(codec_error("unknown object access mode")),
    }
}

pub(super) fn ensure_sorted_unique<T: Ord>(values: &[T], name: &str) -> Result<(), ChainError> {
    if values.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(codec_error(format!("{name} must be strictly sorted")));
    }
    Ok(())
}

pub(super) fn ensure_sorted_by_key<T, K: Ord>(
    values: &[T],
    key: impl Fn(&T) -> K,
    name: &str,
) -> Result<(), ChainError> {
    if values.windows(2).any(|pair| key(&pair[0]) >= key(&pair[1])) {
        return Err(codec_error(format!("{name} must be strictly sorted")));
    }
    Ok(())
}

pub(super) fn codec_error(message: impl Into<String>) -> ChainError {
    ChainError::new(ErrorCode::CodecError, message)
}

pub(super) struct Encoder {
    bytes: Vec<u8>,
    count_only: bool,
    counted_len: usize,
    count_overflow: bool,
    artifact_references: bool,
}

impl Encoder {
    pub(super) fn message(magic: [u8; 4], version: u16) -> Self {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&magic);
        bytes.extend_from_slice(&version.to_be_bytes());
        Self { bytes, count_only: false, counted_len: 0, count_overflow: false, artifact_references: false }
    }

    pub(super) fn counting_message() -> Self {
        // Same fixed magic/version prefix as message(), without allocating it.
        Self { bytes: Vec::new(), count_only: true, counted_len: 6, count_overflow: false, artifact_references: false }
    }

    pub(super) fn finish_count(self) -> Result<usize, ChainError> {
        if self.count_overflow { return Err(codec_error("encoded package size overflow")); }
        Ok(self.counted_len)
    }

    #[inline]
    fn append(&mut self, value: &[u8]) {
        if self.count_only {
            match self.counted_len.checked_add(value.len()) {
                Some(length) => self.counted_len = length,
                None => self.count_overflow = true,
            }
        } else {
            self.bytes.extend_from_slice(value);
        }
    }

    pub(super) fn finish(self) -> Vec<u8> {
        self.bytes
    }

    pub(super) fn u8(&mut self, value: u8) {
        self.append(&[value]);
    }

    pub(super) fn bool(&mut self, value: bool) {
        self.u8(u8::from(value));
    }

    pub(super) fn u16(&mut self, value: u16) {
        self.append(&value.to_be_bytes());
    }

    pub(super) fn u32(&mut self, value: u32) {
        self.append(&value.to_be_bytes());
    }

    pub(super) fn u64(&mut self, value: u64) {
        self.append(&value.to_be_bytes());
    }

    pub(super) fn fixed_bytes(&mut self, value: &[u8]) {
        self.append(value);
    }

    pub(super) fn len(&mut self, value: usize) -> Result<(), ChainError> {
        if value > MAX_ITEMS {
            return Err(codec_error("collection exceeds item limit"));
        }
        self.u32(u32::try_from(value).map_err(|_| codec_error("length exceeds u32"))?);
        Ok(())
    }

    pub(super) fn bytes(&mut self, value: &[u8]) -> Result<(), ChainError> {
        if value.len() > MAX_BYTES {
            return Err(codec_error("byte string exceeds limit"));
        }
        self.u32(u32::try_from(value.len()).map_err(|_| codec_error("length exceeds u32"))?);
        self.append(value);
        Ok(())
    }

    pub(super) fn string(&mut self, value: &str) -> Result<(), ChainError> {
        self.bytes(value.as_bytes())
    }

    pub(super) fn u64_vec(&mut self, values: &[u64]) -> Result<(), ChainError> {
        self.len(values.len())?;
        for value in values {
            self.u64(*value);
        }
        Ok(())
    }
}

pub(super) struct Decoder<'a> {
    bytes: &'a [u8],
    offset: usize,
    // Older envelopes containing module rows must not be reinterpreted with
    // the compact layout. Unrelated legacy records remain readable.
    retired_module_layout: bool,
    artifact_contents: Option<&'a std::collections::BTreeMap<[u8; 32], crate::abi::ArtifactContent>>,
}

impl<'a> Decoder<'a> {
    pub(super) fn message(
        bytes: &'a [u8],
        expected_magic: [u8; 4],
    ) -> Result<(Self, u16), ChainError> {
        let mut decoder = Self { bytes, offset: 0, artifact_contents: None, retired_module_layout: false };
        if decoder.take(4)? != expected_magic {
            return Err(codec_error("invalid message magic"));
        }
        let version = decoder.u16()?;
        Ok((decoder, version))
    }

    pub(super) fn end(&self) -> Result<(), ChainError> {
        if self.offset != self.bytes.len() {
            return Err(codec_error("trailing message bytes"));
        }
        Ok(())
    }

    pub(super) fn take(&mut self, len: usize) -> Result<&'a [u8], ChainError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| codec_error("message length overflow"))?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| codec_error("truncated message"))?;
        self.offset = end;
        Ok(value)
    }

    pub(super) fn u8(&mut self) -> Result<u8, ChainError> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn bool(&mut self) -> Result<bool, ChainError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(codec_error("invalid boolean")),
        }
    }

    pub(super) fn u16(&mut self) -> Result<u16, ChainError> {
        Ok(u16::from_be_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| codec_error("invalid u16"))?,
        ))
    }

    pub(super) fn u32(&mut self) -> Result<u32, ChainError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| codec_error("invalid u32"))?,
        ))
    }

    pub(super) fn u64(&mut self) -> Result<u64, ChainError> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| codec_error("invalid u64"))?,
        ))
    }

    pub(super) fn len(&mut self) -> Result<usize, ChainError> {
        let value = usize::try_from(self.u32()?).map_err(|_| codec_error("invalid length"))?;
        if value > MAX_ITEMS {
            return Err(codec_error("collection exceeds item limit"));
        }
        Ok(value)
    }

    pub(super) fn bytes(&mut self) -> Result<&'a [u8], ChainError> {
        let len = usize::try_from(self.u32()?).map_err(|_| codec_error("invalid byte length"))?;
        if len > MAX_BYTES {
            return Err(codec_error("byte string exceeds limit"));
        }
        self.take(len)
    }

    pub(super) fn string(&mut self) -> Result<String, ChainError> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| codec_error("invalid UTF-8"))
    }

    pub(super) fn u64_vec(&mut self) -> Result<Vec<u64>, ChainError> {
        let count = self.len()?;
        (0..count).map(|_| self.u64()).collect()
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;
    use crate::abi::{
        ArtifactFormat, ContractCallImport, ContractManifest, EntryAbi, Transaction,
        TransactionPayload,
    };

    #[test]
    fn transaction_v8_is_emitted_and_v1_deploys_remain_readable() {
        let transaction = Transaction {
            id: 1,
            caller: 2,
            resource_limit: 3,
            gas_payment: None,
            payload: TransactionPayload::Deploy {
                format: ArtifactFormat::FakeBytesV1,
                code: vec![1],
                manifest: ContractManifest {
                    call_imports: vec![ContractCallImport {
                        import_id: 0,
                        target_contract_artifact_id: 9,
                        target_entry_id: 3,
                    }],
                    ..ContractManifest::default()
                },
            },
        };
        assert_eq!(
            &encode_transaction(&transaction).unwrap()[4..6],
            &TRANSACTION_VERSION.to_be_bytes()
        );
        assert_eq!(
            decode_transaction(&encode_transaction(&transaction).unwrap()).unwrap(),
            transaction
        );

        let mut legacy = Encoder::message(TRANSACTION_MAGIC, TRANSACTION_VERSION_V1);
        legacy.u64(1);
        legacy.u64(2);
        legacy.u64(3);
        legacy.bool(false);
        legacy.u8(PAYLOAD_DEPLOY);
        legacy.u8(ArtifactFormat::FakeBytesV1 as u8);
        legacy.bytes(&[1]).unwrap();
        legacy.u64(9);
        legacy.u16(1);
        legacy.u8(1);
        legacy.u32(0);
        legacy.u32(8);
        legacy.u32(0);
        legacy.len(0).unwrap();
        legacy.len(0).unwrap();
        legacy.len(0).unwrap();
        legacy.len(0).unwrap();
        legacy.len(0).unwrap();

        let decoded = decode_transaction(&legacy.finish()).unwrap();
        let TransactionPayload::Deploy { manifest, .. } = decoded.payload else {
            panic!("expected deploy")
        };
        assert_eq!(manifest.contract_artifact_id, 9);
        assert_eq!(
            manifest.entry_abi,
            EntryAbi::single_elf(crate::abi::ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 8
            })
        );
        assert!(manifest.bound_state_slots.is_empty());
    }
}

#[cfg(test)]
mod counting_encoder_tests {
    use super::*;
    #[test]
    fn counting_sink_preserves_prefix_scalars_limits_and_overflow() {
        let mut sink = Encoder::counting_message();
        sink.u8(1); sink.bool(true); sink.u16(2); sink.u32(3); sink.u64(4);
        sink.bytes(&[7; 257]).unwrap();
        assert!(sink.bytes.is_empty());
        assert_eq!(sink.finish_count().unwrap(), 6+1+1+2+4+8+4+257);
        let mut sink = Encoder::counting_message();
        assert!(sink.len(MAX_ITEMS+1).is_err());
        sink.counted_len = usize::MAX;
        sink.u8(0);
        assert!(sink.finish_count().is_err());
    }
}
