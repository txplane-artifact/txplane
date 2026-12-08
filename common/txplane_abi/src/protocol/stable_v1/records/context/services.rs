//! Candidate read-only transaction context and deterministic identity services.
//! Input is empty except FRAMEWORK_OBJECT, whose input is one LE ObjectTypeID.
pub const ENVIRONMENT: u32 = 0x5458_0101;
pub const TRANSACTION: u32 = 0x5458_0102;
pub const FRESH_UID: u32 = 0x5458_0103;
pub const FRAMEWORK_OBJECT: u32 = 0x5458_0104;
pub const IDS: [u32; 4] = [ENVIRONMENT, TRANSACTION, FRESH_UID, FRAMEWORK_OBJECT];
pub const fn is_service(id: u32) -> bool {
    matches!(id, ENVIRONMENT | TRANSACTION | FRESH_UID | FRAMEWORK_OBJECT)
}
