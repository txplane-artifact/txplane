// Experiment Host material codec v1. A shared schema, not Rust memory layout:
// u32 LE, vectors with canonical ULEB128 lengths (BCS conventions). Objects
// carry IDs/types/bodies, never pointers. Encoding is performed inside the hook.
// The codec is independent of the rule: variable argument/ancestor/grant/object
// counts are supported; only the rule below requires five fixture objects.
use super::rule::{Material, Object};
pub const MAX_PACKET: usize = 1024 * 1024 + 4096;
pub struct Writer<'a, F = fn(&mut [u8], &[u8])> {
    bytes: &'a mut [u8],
    position: usize,
    copy: F,
}
#[cfg(not(target_os = "none"))]
impl<'a> Writer<'a> {
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Self {
            bytes,
            position: 0,
            copy: <[u8]>::copy_from_slice,
        }
    }
}
impl<F: FnMut(&mut [u8], &[u8])> Writer<'_, F> {
    pub fn raw(&mut self, value: &[u8]) -> Option<()> {
        let end = self.position.checked_add(value.len())?;
        (self.copy)(self.bytes.get_mut(self.position..end)?, value);
        self.position = end;
        Some(())
    }
    pub fn u32(&mut self, value: u32) -> Option<()> {
        self.raw(&value.to_le_bytes())
    }
    pub fn length(&mut self, value: usize) -> Option<()> {
        let mut v = u32::try_from(value).ok()?;
        loop {
            let byte = (v & 127) as u8;
            v >>= 7;
            self.raw(&[byte | if v != 0 { 128 } else { 0 }])?;
            if v == 0 {
                return Some(());
            }
        }
    }
    pub fn vector(&mut self, bytes: &[u8]) -> Option<()> {
        self.length(bytes.len())?;
        self.raw(bytes)
    }
    pub fn len(&self) -> usize {
        self.position
    }
}
#[cfg(not(target_os = "none"))]
pub struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
#[cfg(not(target_os = "none"))]
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    pub fn raw(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(n)?;
        let b = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(b)
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.raw(4)?.try_into().ok()?))
    }
    pub fn length(&mut self) -> Option<usize> {
        let mut value = 0u32;
        for shift in (0..=28).step_by(7) {
            let b = self.raw(1)?[0];
            if shift == 28 && b > 15 {
                return None;
            }
            value |= u32::from(b & 127) << shift;
            if b & 128 == 0 {
                if shift != 0 && b == 0 {
                    return None;
                }
                return Some(value as usize);
            }
        }
        None
    }
    pub fn vector(&mut self) -> Option<&'a [u8]> {
        let n = self.length()?;
        self.raw(n)
    }
    pub fn finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}
#[cfg(not(target_os = "none"))]
pub fn encode<'a>(
    out: &mut [u8],
    rule_id: u32,
    m: Material<'_>,
    count: usize,
    objects: impl Iterator<Item = Object<'a>>,
) -> Option<usize> {
    encode_with_copy(out, rule_id, m, count, objects, <[u8]>::copy_from_slice)
}
/// Kernel and native encoders share the schema, but can use their platform's
/// bulk-copy primitive. F is monomorphized; there is no per-byte callback.
pub fn encode_with_copy<'a>(
    out: &mut [u8],
    rule_id: u32,
    m: Material<'_>,
    count: usize,
    objects: impl Iterator<Item = Object<'a>>,
    copy: impl FnMut(&mut [u8], &[u8]),
) -> Option<usize> {
    if m.ancestors.len() % 16 != 0 || m.grants.len() % 36 != 0 {
        return None;
    }
    let mut w = Writer {
        bytes: out,
        position: 0,
        copy,
    };
    w.u32(1)?;
    w.u32(rule_id)?;
    for value in m.identity {
        w.u32(value)?;
    }
    w.vector(m.arguments)?;
    w.length(m.ancestors.len() / 16)?;
    w.raw(m.ancestors)?;
    w.length(m.grants.len() / 36)?;
    w.raw(m.grants)?;
    w.length(count)?;
    let mut actual = 0;
    for object in objects {
        w.u32(object.id)?;
        w.u32(object.type_id)?;
        w.vector(object.bytes)?;
        actual += 1;
    }
    (actual == count).then_some(w.len())
}
#[cfg(not(target_os = "none"))]
pub struct Packet<'a> {
    pub rule_id: u32,
    pub material: Material<'a>,
    pub objects: Objects<'a>,
}
#[cfg(not(target_os = "none"))]
pub struct Objects<'a> {
    reader: Reader<'a>,
    remaining: usize,
}
#[cfg(not(target_os = "none"))]
impl<'a> Iterator for Objects<'a> {
    type Item = Object<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some(Object {
            id: self.reader.u32()?,
            type_id: self.reader.u32()?,
            bytes: self.reader.vector()?,
        })
    }
}
#[cfg(not(target_os = "none"))]
pub fn decode(b: &[u8]) -> Option<Packet<'_>> {
    let mut r = Reader::new(b);
    if r.u32()? != 1 {
        return None;
    }
    let rule_id = r.u32()?;
    let mut identity = [0; 7];
    for value in &mut identity {
        *value = r.u32()?;
    }
    let arguments = r.vector()?;
    let n = r.length()?.checked_mul(16)?;
    let ancestors = r.raw(n)?;
    let n = r.length()?.checked_mul(36)?;
    let grants = r.raw(n)?;
    let remaining = r.length()?;
    // Validate transport geometry once. No body scan/copy during decode.
    let start = r.position;
    for _ in 0..remaining {
        r.u32()?;
        r.u32()?;
        r.vector()?;
    }
    if !r.finished() {
        return None;
    }
    Some(Packet {
        rule_id,
        material: Material {
            identity,
            arguments,
            ancestors,
            grants,
        },
        objects: Objects {
            reader: Reader {
                bytes: b,
                position: start,
            },
            remaining,
        },
    })
}
