//! Bounded native Coin transport. Only authenticated Kernel callers may use it.
//! Object snapshots carry preflight results, not caller-created capabilities.
use super::basic::{MAX_RESULT_BYTES, Request, Uid};
pub const HCALL_COIN_NATIVE: u32 = 0x8500_0001;
pub const MAX_PACKET: usize = 2048;
pub const MAX_MATERIALS: usize = 2;
pub const MAX_ACTIONS: usize = 8;
pub const REQUEST_HEADER: usize = 160;
pub const MATERIAL_BYTES: usize = 88;
pub const RESPONSE_HEADER: usize = 32;
pub const CREATE: u32 = 1;
pub const WRITE: u32 = 2;
pub const DELETE: u32 = 3;
pub const TRANSFER: u32 = 4;
pub const FRESH: u32 = 5;
pub const BIND: u32 = 6;
#[derive(Clone, Copy, Debug)]
pub struct Material {
    pub uid: Uid,
    pub access: u32,
    pub error: u32,
    pub object_type: u32,
    pub logical_length: u32,
    pub record: [u8; 40],
}
impl Material {
    pub const EMPTY: Self = Self {
        uid: [0; 32],
        access: 1,
        error: 0,
        object_type: 0,
        logical_length: 0,
        record: [0; 40],
    };
    pub fn encode(self, out: &mut [u8]) {
        out[..32].copy_from_slice(&self.uid);
        for (i, value) in [
            self.access,
            self.error,
            self.object_type,
            self.logical_length,
        ]
        .iter()
        .enumerate()
        {
            put(out, 32 + i * 4, *value);
        }
        out[48..88].copy_from_slice(&self.record);
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            uid: bytes.get(..32)?.try_into().ok()?,
            access: word(bytes, 32)?,
            error: word(bytes, 36)?,
            object_type: word(bytes, 40)?,
            logical_length: word(bytes, 44)?,
            record: bytes.get(48..88)?.try_into().ok()?,
        })
    }
}
#[derive(Clone, Copy)]
pub struct Context {
    pub sender: [u8; 32],
    pub sender_error: u32,
    pub registration_error: u32,
    pub registered: bool,
    pub treasury: Uid,
    pub metadata: Uid,
    pub identity: u64,
    pub ids_created: u64,
}
pub struct Input<'a> {
    pub context: Context,
    pub request: Request<'a>,
    pub capacity: u32,
    pub materials: &'a [u8],
}
impl<'a> Input<'a> {
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > MAX_PACKET
            || bytes.get(..4)? != b"CNR1"
            || word(bytes, 4)? != 1
            || word(bytes, 24)? > 1
            || bytes.get(148..160)?.iter().any(|v| *v != 0)
        {
            return None;
        }
        let count = word(bytes, 28)? as usize;
        if count > MAX_MATERIALS {
            return None;
        }
        let end = REQUEST_HEADER.checked_add(count * MATERIAL_BYTES)?;
        let n = word(bytes, 144)? as usize;
        if end.checked_add(n)? != bytes.len() {
            return None;
        }
        let materials = bytes.get(REQUEST_HEADER..end)?;
        for row in materials.chunks_exact(MATERIAL_BYTES) {
            let m = Material::decode(row)?;
            if !(1..=3).contains(&m.access) {
                return None;
            }
        }
        Some(Self {
            context: Context {
                sender: bytes.get(48..80)?.try_into().ok()?,
                sender_error: word(bytes, 16)?,
                registration_error: word(bytes, 20)?,
                registered: word(bytes, 24)? == 1,
                treasury: bytes.get(80..112)?.try_into().ok()?,
                metadata: bytes.get(112..144)?.try_into().ok()?,
                identity: u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?),
                ids_created: u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?),
            },
            request: Request::decode(word(bytes, 8)?, bytes.get(end..)?)?,
            capacity: word(bytes, 12)?,
            materials,
        })
    }
    pub fn material(&self, index: usize) -> Option<Material> {
        Material::decode(
            self.materials
                .get(index.checked_mul(MATERIAL_BYTES)?..)?
                .get(..MATERIAL_BYTES)?,
        )
    }
}
pub fn encode_input(
    out: &mut [u8],
    context: Context,
    request: Request<'_>,
    capacity: u32,
    materials: &[Material],
) -> Option<usize> {
    if materials.len() > MAX_MATERIALS {
        return None;
    }
    let start = REQUEST_HEADER + materials.len() * MATERIAL_BYTES;
    let length = start.checked_add(request.byte_len())?;
    if length > MAX_PACKET || out.len() < length {
        return None;
    }
    out[..length].fill(0);
    out[..4].copy_from_slice(b"CNR1");
    for (offset, value) in [
        (4, 1),
        (8, request.service() as u32),
        (12, capacity),
        (16, context.sender_error),
        (20, context.registration_error),
        (24, context.registered as u32),
        (28, materials.len() as u32),
        (144, request.byte_len() as u32),
    ] {
        put(out, offset, value);
    }
    out[32..40].copy_from_slice(&context.identity.to_le_bytes());
    out[40..48].copy_from_slice(&context.ids_created.to_le_bytes());
    out[48..80].copy_from_slice(&context.sender);
    out[80..112].copy_from_slice(&context.treasury);
    out[112..144].copy_from_slice(&context.metadata);
    for (i, material) in materials.iter().enumerate() {
        material.encode(
            &mut out
                [REQUEST_HEADER + i * MATERIAL_BYTES..REQUEST_HEADER + (i + 1) * MATERIAL_BYTES],
        );
    }
    request.encode(&mut out[start..length])?;
    Some(length)
}
#[derive(Clone, Copy, Debug)]
pub struct Action<'a> {
    pub tag: u32,
    pub target: u32,
    pub offset: u32,
    pub data: &'a [u8],
}
impl Action<'_> {
    fn valid(&self) -> bool {
        match self.tag {
            CREATE => {
                self.offset == 0 && (32..=32 + super::MAX_METADATA_BYTES).contains(&self.data.len())
            }
            WRITE => {
                self.target < MAX_MATERIALS as u32 && self.offset == 32 && self.data.len() == 8
            }
            DELETE => {
                self.target < MAX_MATERIALS as u32 && self.offset == 0 && self.data.is_empty()
            }
            TRANSFER => {
                self.target < MAX_MATERIALS as u32 && self.offset == 0 && self.data.len() == 32
            }
            FRESH => self.target < 3 && self.offset == 0 && self.data.len() == 32,
            BIND => self.target < MAX_MATERIALS as u32 && self.offset == 0 && self.data.len() == 4,
            _ => false,
        }
    }
}
pub struct Actions<'a> {
    bytes: &'a [u8],
}
impl<'a> Iterator for Actions<'a> {
    type Item = Action<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() {
            return None;
        }
        let n = word(self.bytes, 12)? as usize;
        let end = 16usize.checked_add(n)?;
        let action = Action {
            tag: word(self.bytes, 0)?,
            target: word(self.bytes, 4)?,
            offset: word(self.bytes, 8)?,
            data: self.bytes.get(16..end)?,
        };
        self.bytes = self.bytes.get(end..)?;
        Some(action)
    }
}
pub struct Plan<'a> {
    pub error: u32,
    pub output: &'a [u8],
    actions: &'a [u8],
}
impl<'a> Plan<'a> {
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > MAX_PACKET
            || bytes.get(..4)? != b"CNP1"
            || word(bytes, 4)? != 1
            || bytes.get(24..32)?.iter().any(|v| *v != 0)
        {
            return None;
        }
        let error = word(bytes, 8)?;
        let n = word(bytes, 12)? as usize;
        let count = word(bytes, 16)? as usize;
        let actions_len = word(bytes, 20)? as usize;
        if n > MAX_RESULT_BYTES
            || count > MAX_ACTIONS
            || RESPONSE_HEADER.checked_add(n)?.checked_add(actions_len)? != bytes.len()
        {
            return None;
        }
        if error != 0 && (n != 0 || count != 0 || actions_len != 0) {
            return None;
        }
        let output = bytes.get(RESPONSE_HEADER..RESPONSE_HEADER + n)?;
        let actions = bytes.get(RESPONSE_HEADER + n..)?;
        let mut cursor = actions;
        let mut seen = 0;
        while !cursor.is_empty() {
            let size = 16usize.checked_add(word(cursor, 12)? as usize)?;
            let action = Actions { bytes: cursor }.next()?;
            if !action.valid() {
                return None;
            }
            cursor = cursor.get(size..)?;
            seen += 1;
        }
        if seen != count {
            return None;
        }
        Some(Self {
            error,
            output,
            actions,
        })
    }
    pub fn actions(&self) -> Actions<'a> {
        Actions {
            bytes: self.actions,
        }
    }
}
pub struct PlanBuilder {
    pub bytes: [u8; MAX_PACKET],
    used: usize,
    count: u32,
}
impl Default for PlanBuilder {
    fn default() -> Self {
        Self {
            bytes: [0; MAX_PACKET],
            used: 0,
            count: 0,
        }
    }
}
impl PlanBuilder {
    pub fn push(&mut self, tag: u32, target: u32, offset: u32, data: &[u8]) -> bool {
        let action = Action {
            tag,
            target,
            offset,
            data,
        };
        // Reserve the maximum result prefix so push order never depends on it.
        let at = RESPONSE_HEADER + MAX_RESULT_BYTES + self.used;
        let Some(end) = at.checked_add(16 + data.len()) else {
            return false;
        };
        if !action.valid() || self.count as usize >= MAX_ACTIONS || end > MAX_PACKET {
            return false;
        }
        put(&mut self.bytes, at, tag);
        put(&mut self.bytes, at + 4, target);
        put(&mut self.bytes, at + 8, offset);
        put(&mut self.bytes, at + 12, data.len() as u32);
        self.bytes[at + 16..end].copy_from_slice(data);
        self.used += 16 + data.len();
        self.count += 1;
        true
    }
    pub fn finish(&mut self, error: u32, output: &[u8]) -> Option<usize> {
        if output.len() > MAX_RESULT_BYTES || (error != 0 && !output.is_empty()) {
            return None;
        }
        self.bytes[..RESPONSE_HEADER].fill(0);
        self.bytes[..4].copy_from_slice(b"CNP1");
        put(&mut self.bytes, 4, 1);
        put(&mut self.bytes, 8, error);
        if error != 0 {
            self.used = 0;
            self.count = 0;
        }
        put(&mut self.bytes, 12, output.len() as u32);
        put(&mut self.bytes, 16, self.count);
        put(&mut self.bytes, 20, self.used as u32);
        self.bytes.copy_within(
            RESPONSE_HEADER + MAX_RESULT_BYTES..RESPONSE_HEADER + MAX_RESULT_BYTES + self.used,
            RESPONSE_HEADER + output.len(),
        );
        self.bytes[RESPONSE_HEADER..RESPONSE_HEADER + output.len()].copy_from_slice(output);
        Some(RESPONSE_HEADER + output.len() + self.used)
    }
}
fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
fn put(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_lengths_versions_and_plan_actions_fail_closed() {
        let context = Context {
            sender: [0; 32],
            sender_error: 0,
            registration_error: 0,
            registered: false,
            treasury: [0; 32],
            metadata: [0; 32],
            identity: 2,
            ids_created: 0,
        };
        let mut bytes = [0; MAX_PACKET];
        let n = encode_input(&mut bytes, context, Request::Zero, 40, &[]).unwrap();
        assert_eq!(
            &bytes[..16],
            &[67, 78, 82, 49, 1, 0, 0, 0, 9, 1, 79, 67, 40, 0, 0, 0]
        );
        assert!(Input::decode(&bytes[..n]).is_some());
        for length in 0..n {
            assert!(Input::decode(&bytes[..length]).is_none());
        }
        assert!(Input::decode(&bytes[..n + 1]).is_none());
        for offset in [0, 4, 24, 28, 144, 148] {
            let mut bad = bytes;
            bad[offset] = 255;
            assert!(Input::decode(&bad[..n]).is_none());
        }
        let mut builder = PlanBuilder::default();
        assert!(builder.push(FRESH, 0, 0, &[8; 32]));
        let size = builder.finish(0, &[0; 40]).unwrap();
        assert_eq!(
            Plan::decode(&builder.bytes[..size])
                .unwrap()
                .actions()
                .count(),
            1
        );
        for length in 0..size {
            assert!(Plan::decode(&builder.bytes[..length]).is_none());
        }
        for offset in [0, 4, 12, 16, 20, 24, 72] {
            let mut bad = builder.bytes;
            bad[offset] = 255;
            assert!(Plan::decode(&bad[..size]).is_none());
        }
        let mut failed = PlanBuilder::default();
        assert!(failed.push(FRESH, 0, 0, &[9; 32]));
        let size = failed
            .finish(super::super::COIN_ERROR_AUTHORITY, &[])
            .unwrap();
        let plan = Plan::decode(&failed.bytes[..size]).unwrap();
        assert!(plan.output.is_empty());
        assert_eq!(plan.actions().count(), 0);
    }
}
