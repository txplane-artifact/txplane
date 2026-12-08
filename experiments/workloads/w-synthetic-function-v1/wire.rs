// Kernel-marshalled Host packet v1. No guest address is serialized. The actual
// byte count is S + 156, independent of the BSS reservation MAX_PACKET.
use super::model::{self, Identity, Object, Request};
pub const HEADER: usize = 140;
pub const MAX_PACKET: usize = HEADER + model::MAX_SCAN + model::RESULT_BYTES;
const MAGIC: u32 = u32::from_le_bytes(*b"SFN1");

pub fn encode(
    output: &mut [u8],
    request_bytes: &[u8],
    identity: Identity,
    objects: &[Object<'_>; 5],
    copy: impl Fn(&mut [u8], &[u8]),
) -> Option<usize> {
    let request = Request::decode(request_bytes)?;
    let length = HEADER
        .checked_add(request.s as usize)?
        .checked_add(model::RESULT_BYTES)?;
    if output.len() < length {
        return None;
    }
    output[..4].copy_from_slice(&MAGIC.to_le_bytes());
    output[4..8].copy_from_slice(&(length as u32).to_le_bytes());
    for (chunk, word) in output[8..56].chunks_exact_mut(4).zip([
        1, request.s, request.rounds, request.index, request.nonce,
        request.previous, request.flags, request.grants[0], request.grants[1],
        request.grants[2], request.grants[3], request.grants[4],
    ]) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    output[56..60].copy_from_slice(&identity.frame.to_le_bytes());
    output[60..64].copy_from_slice(&identity.contract.to_le_bytes());
    output[64..80].fill(0);
    let mut at = HEADER;
    for (i, object) in objects.iter().enumerate() {
        let n = if i == 4 {
            model::RESULT_BYTES
        } else {
            request.s as usize / 4
        };
        if object.bytes.len() != n {
            return None;
        }
        for (j, word) in [object.id, object.kind, n as u32].into_iter().enumerate() {
            output[80 + i * 12 + j * 4..84 + i * 12 + j * 4].copy_from_slice(&word.to_le_bytes());
        }
        copy(&mut output[at..at + n], object.bytes);
        at += n;
    }
    (at == length).then_some(length)
}

#[cfg(not(target_os = "none"))]
pub fn decode(bytes: &[u8]) -> Option<(Request, Identity, [Object<'_>; 5])> {
    if bytes.len() < HEADER
        || bytes.len() > MAX_PACKET
        || model::word(bytes, 0) != MAGIC
        || model::word(bytes, 4) as usize != bytes.len()
        || bytes[64..80] != [0; 16]
    {
        return None;
    }
    let request = Request::decode(&bytes[8..56])?;
    if bytes.len() != HEADER + request.s as usize + model::RESULT_BYTES {
        return None;
    }
    let identity = Identity {
        frame: model::word(bytes, 56),
        contract: model::word(bytes, 60),
    };
    let mut at = HEADER;
    let mut objects = [Object {
        id: 0,
        kind: 0,
        bytes: &[],
    }; 5];
    for (i, object) in objects.iter_mut().enumerate() {
        let n = if i == 4 {
            model::RESULT_BYTES
        } else {
            request.s as usize / 4
        };
        if model::word(bytes, 88 + i * 12) as usize != n {
            return None;
        }
        *object = Object {
            id: model::word(bytes, 80 + i * 12),
            kind: model::word(bytes, 84 + i * 12),
            bytes: bytes.get(at..at + n)?,
        };
        at += n;
    }
    Some((request, identity, objects))
}
