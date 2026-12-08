//! Versioned deployment configuration references. Kernel Hook ABI is unchanged:
//! the chain emits only the resolved template into its sealed entry metadata.
use serde::{Deserialize, Serialize};

const PREFIX: &[u8] = b"TXPLANE-CONFIG-REFS\0";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    ContractHandle,
    DomainId,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReferenceV1<T> {
    pub offset: u32,
    pub kind: IdentityKind,
    pub target: T,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReferencesV1<T> {
    pub version: u32,
    pub rows: Vec<ReferenceV1<T>>,
}

impl<T> ReferencesV1<T> {
    pub fn validate(&self, template: &[u8]) -> Result<(), &'static str> {
        if self.version != 1 || self.rows.is_empty() {
            return Err("invalid config reference version/count");
        }
        let mut previous = None;
        for row in &self.rows {
            let offset = row.offset as usize;
            if offset % 4 != 0
                || previous.is_some_and(|p| p >= offset)
                || template.get(offset..offset.checked_add(4).ok_or("reference overflow")?)
                    != Some(&[0, 0, 0, 0])
            {
                return Err("references must be sorted unique aligned zero-filled u32 slots");
            }
            previous = Some(offset);
        }
        Ok(())
    }
}

pub fn is_envelope(bytes: &[u8]) -> bool {
    bytes.starts_with(PREFIX)
}

/// Persist stable artifact IDs inside the existing opaque config byte field.
/// The prefix is reserved: raw module configs using it are rejected at deployment.
pub fn encode(template: &[u8], refs: ReferencesV1<u64>) -> Result<Vec<u8>, &'static str> {
    refs.validate(template)?;
    if is_envelope(template) {
        return Err("nested config envelope");
    }
    let mut bytes = PREFIX.to_vec();
    bytes.extend(serde_json::to_vec(&(template, refs)).map_err(|_| "encode config references")?);
    Ok(bytes)
}

pub fn decode(bytes: &[u8]) -> Result<Option<(Vec<u8>, ReferencesV1<u64>)>, &'static str> {
    let Some(payload) = bytes.strip_prefix(PREFIX) else {
        return Ok(None);
    };
    let (template, refs): (Vec<u8>, ReferencesV1<u64>) =
        serde_json::from_slice(payload).map_err(|_| "invalid config envelope")?;
    refs.validate(&template)?;
    if is_envelope(&template) || refs.rows.iter().any(|r| r.target == 0) {
        return Err("invalid config target/template");
    }
    Ok(Some((template, refs)))
}

pub fn resolve(
    bytes: &[u8],
    mut lookup: impl FnMut(u64, IdentityKind) -> Option<u32>,
) -> Result<Vec<u8>, &'static str> {
    let Some((mut template, refs)) = decode(bytes)? else {
        return Ok(bytes.to_vec());
    };
    for row in refs.rows {
        let value = lookup(row.target, row.kind)
            .filter(|v| *v != u32::MAX)
            .ok_or("config target outside trusted directory")?;
        template[row.offset as usize..row.offset as usize + 4]
            .copy_from_slice(&value.to_le_bytes());
    }
    Ok(template)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn references_are_versioned_bounded_and_directory_resolved() {
        let refs = ReferencesV1 {
            version: 1,
            rows: vec![ReferenceV1 {
                offset: 4,
                kind: IdentityKind::DomainId,
                target: 9,
            }],
        };
        let bytes = encode(&[0; 8], refs.clone()).unwrap();
        assert_eq!(
            resolve(&bytes, |id, kind| (id == 9
                && kind == IdentityKind::DomainId)
                .then_some(3))
            .unwrap(),
            [0, 0, 0, 0, 3, 0, 0, 0]
        );
        assert!(resolve(&bytes, |_, _| None).is_err());
        for offset in [1, 8, u32::MAX] {
            let mut r = refs.clone();
            r.rows[0].offset = offset;
            assert!(r.validate(&[0; 8]).is_err());
        }
        let mut r = refs.clone();
        r.version = 2;
        assert!(r.validate(&[0; 8]).is_err());
        let mut r = refs;
        r.rows.push(r.rows[0].clone());
        assert!(r.validate(&[0; 8]).is_err());
        assert!(decode(PREFIX).is_err());
        assert_eq!(resolve(b"raw", |_, _| None).unwrap(), b"raw");
    }
}
