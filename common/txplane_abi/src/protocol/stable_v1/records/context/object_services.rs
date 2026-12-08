//! Checked FUNCTION -> Core object services. This is neither KCALL nor HCALL.
//! A frozen import resolves to a Core service. Caller identity is Kernel-owned.
pub const BYTE_ABI: u32 = 1;
pub const ABI: u32 = 2;
pub const GATE_OFFSET: u32 = 0x400e0;
pub const TYPED_GATE_OFFSET: u32 = 0x400e4;
/// RV32 C ABI: a0=import, a1/a2=arg0/arg1, a3=output, a4=capacity,
/// a5/a6=arg2/arg3. Returns status in a0 and initialized result size in a1.
/// Pointer arguments remain checked by the Core gate; handles are opaque.
pub type TypedGateV2 = extern "C" fn(u32, u32, u32, u32, u32, u32, u32) -> u64;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ResolveResultV2 {
    pub handle: u32,
    pub object_type: u32,
    pub logical_length: u32,
    pub record: [u8; 40],
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RegistrationResultV2 {
    pub present: u32,
    pub treasury: [u8; 32],
    pub metadata: [u8; 32],
}
/// Synchronous read-only view of an existing Grant, valid only in the active
/// FUNCTION invocation. Writes use the existing checked WRITE service/handle.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BorrowedObjectV1 {
    pub handle: u32,
    pub object_id: u32,
    pub object_type: u32,
    pub address: u32,
    pub byte_len: u32,
    pub frame: u32,
    pub contract: u32,
}
const _: () = {
    assert!(core::mem::size_of::<ResolveResultV2>() == 52);
    assert!(core::mem::align_of::<ResolveResultV2>() == 4);
    assert!(core::mem::offset_of!(ResolveResultV2, record) == 12);
    assert!(core::mem::size_of::<RegistrationResultV2>() == 68);
    assert!(core::mem::align_of::<RegistrationResultV2>() == 4);
    assert!(core::mem::offset_of!(RegistrationResultV2, treasury) == 4);
    assert!(core::mem::offset_of!(RegistrationResultV2, metadata) == 36);
    assert!(core::mem::size_of::<BorrowedObjectV1>() == 28);
    assert!(core::mem::align_of::<BorrowedObjectV1>() == 4);
};
pub const CORE: u32 = 1;
pub const MAX_IMPORTS: u32 = 16;
pub const MAX_RESPONSE: u32 = 80;
pub const SENDER: u32 = 0x4f42_0101;
pub const REGISTRATION: u32 = 0x4f42_0102;
pub const RESOLVE: u32 = 0x4f42_0103;
pub const BIND: u32 = 0x4f42_0104;
pub const FRESH_UID: u32 = 0x4f42_0105;
pub const CREATE: u32 = 0x4f42_0106;
pub const WRITE: u32 = 0x4f42_0107;
pub const DELETE: u32 = 0x4f42_0108;
pub const TRANSFER: u32 = 0x4f42_0109;
pub const BORROW_GRANT: u32 = 0x4f42_010a;
pub const SERVICES: [u32; 10] = [
    SENDER,
    REGISTRATION,
    RESOLVE,
    BIND,
    FRESH_UID,
    CREATE,
    WRITE,
    DELETE,
    TRANSFER,
    BORROW_GRANT,
];
pub const fn known(id: u32) -> bool {
    id >= SENDER && id <= BORROW_GRANT
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceImportV1 {
    pub import_id: u32,
    pub service_id: u32,
    pub abi: u32,
    pub provider: u32,
}
impl ServiceImportV1 {
    pub const BYTE_LEN: usize = 16;
    pub const fn core(import_id: u32, service_id: u32) -> Self {
        Self {
            import_id,
            service_id,
            abi: ABI,
            provider: CORE,
        }
    }
    pub const fn valid(self) -> bool {
        self.import_id != 0
            && known(self.service_id)
            && (self.abi == ABI || self.abi == BYTE_ABI)
            && (self.service_id != BORROW_GRANT || self.abi == ABI)
            && self.provider == CORE
    }
    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0; 16];
        for (i, v) in [self.import_id, self.service_id, self.abi, self.provider]
            .iter()
            .enumerate()
        {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        Some(Self {
            import_id: word(b, 0)?,
            service_id: word(b, 4)?,
            abi: word(b, 8)?,
            provider: word(b, 12)?,
        })
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceBindingV1 {
    pub module_descriptor_ref: u32,
    pub import: ServiceImportV1,
}
impl ServiceBindingV1 {
    pub const BYTE_LEN: usize = 20;
    pub fn to_le_bytes(self) -> [u8; 20] {
        let mut out = [0; 20];
        out[..4].copy_from_slice(&self.module_descriptor_ref.to_le_bytes());
        out[4..].copy_from_slice(&self.import.to_le_bytes());
        out
    }
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        Some(Self {
            module_descriptor_ref: word(b, 0)?,
            import: ServiceImportV1::from_le_bytes(b.get(4..)?)?,
        })
    }
}
fn word(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn imports_only_resolve_known_core_services() {
        for (i, service) in SERVICES.into_iter().enumerate() {
            let row = ServiceImportV1::core(i as u32 + 1, service);
            assert!(row.valid());
            assert_eq!(
                ServiceImportV1::from_le_bytes(&row.to_le_bytes()),
                Some(row)
            );
            assert_eq!(
                ServiceImportV1 {
                    abi: BYTE_ABI,
                    ..row
                }
                .valid(),
                service != BORROW_GRANT
            );
            for bad in [
                ServiceImportV1 {
                    import_id: 0,
                    ..row
                },
                ServiceImportV1 {
                    service_id: 0,
                    ..row
                },
                ServiceImportV1 { abi: 3, ..row },
                ServiceImportV1 { provider: 2, ..row },
            ] {
                assert!(!bad.valid());
            }
            let binding = ServiceBindingV1 {
                module_descriptor_ref: 1,
                import: row,
            };
            assert_eq!(
                ServiceBindingV1::from_le_bytes(&binding.to_le_bytes()),
                Some(binding)
            );
            assert_eq!(
                ServiceBindingV1::from_le_bytes(&binding.to_le_bytes()[..19]),
                None
            );
        }
    }
}
