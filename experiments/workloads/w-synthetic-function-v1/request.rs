// Shared bounded request and borrowed object descriptors; no computation.
pub const KCALL_ID: u32 = 0x705;
pub const MAX_SCAN: usize = 1024 * 1024;
pub const REQUEST_BYTES: usize = 48;
pub const RESULT_BYTES: usize = 16;
pub const INVALID: u32 = 90;
pub const DENIED_AFTER_WRITE: u32 = 91;

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub s: u32,
    pub rounds: u32,
    pub index: u32,
    pub nonce: u32,
    pub previous: u32,
    pub flags: u32,
    pub grants: [u32; 5],
}
pub fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != REQUEST_BYTES || word(bytes, 0) != 1 {
            return None;
        }
        let request = Self {
            s: word(bytes, 4),
            rounds: word(bytes, 8),
            index: word(bytes, 12),
            nonce: word(bytes, 16),
            previous: word(bytes, 20),
            flags: word(bytes, 24),
            grants: core::array::from_fn(|i| word(bytes, 28 + i * 4)),
        };
        ((64..=MAX_SCAN as u32).contains(&request.s)
            && request.s % 16 == 0
            && (1..=4096).contains(&request.rounds)
            && request.index < 64
            && request.flags <= 1)
            .then_some(request)
    }
}
#[derive(Clone, Copy)]
pub struct Object<'a> {
    pub id: u32,
    pub kind: u32,
    pub bytes: &'a [u8],
}
#[derive(Clone, Copy)]
pub struct Identity {
    pub frame: u32,
    pub contract: u32,
}

