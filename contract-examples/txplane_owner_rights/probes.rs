// Shared observation helpers included inside each logical module. Keeping them
// in that module avoids publishing a separate BPA logical member for helpers.
use txplane_runtime::{
    call, object,
    object::{ObjectHandle, ObjectLookup},
    println,
};

pub(crate) const PAYLOAD: u32 = 0x2323_2323;

#[allow(dead_code)] // Compiled independently into both fixture members.
pub(crate) fn create(object_type: u32) -> ObjectHandle {
    println!("K23 role=owner op=before_create type={}", object_type);
    let view = object::create(object_type, 4);
    show("owner", "created", &view);
    view
}

pub(crate) fn show(role: &str, op: &str, view: &ObjectHandle) {
    println!(
        "K23 role={} op={} object={} grant={} rights={} length={}",
        role,
        op,
        view.object_id(),
        view.grant_id(),
        view.rights(),
        view.length()
    );
}

pub(crate) fn lookup(role: &str, object_id: u32) -> u32 {
    match object::find_by_object_id(object_id) {
        ObjectLookup::Found { view } => {
            show(role, "lookup", &view);
            view.rights()
        }
        ObjectLookup::Missing => {
            println!("K23 role={} op=lookup object={} kind=NONE", role, object_id);
            0
        }
        ObjectLookup::Failed { code: status } => {
            println!("K23 role={} op=lookup status={}", role, status as i32);
            txplane_runtime::fail(status, b"K23 lookup returned error")
        }
    }
}

macro_rules! status {
    ($role:expr, $op:expr, $result:expr) => {{
        let status = $result
            .err()
            .map_or(txplane_runtime::call::STATUS_OK, |error| error.status);
        txplane_runtime::println!("K23 role={} op={} status={}", $role, $op, status);
        status as u32
    }};
}

/// Deliberately bypass the SDK's cached rights check. This is a guest memory
/// protection probe: denied/revoked stores must be stopped by the VM/Kernel.
/// It is only called with an address obtained from CREATE/LOOKUP in this tx.
pub(crate) fn store(role: &str, op: &str, view: &ObjectHandle) -> u32 {
    println!("K23 role={} op=before_store attempt={}", role, op);
    // SAFETY: this fixture intentionally attempts a store through a potentially
    // revoked/read-only guest mapping. Successful stores use the four-byte VIEW.
    // A revoked mapping must fault; it is never substituted with a host pointer.
    let value = unsafe {
        core::ptr::write_volatile(view.address() as *mut u32, PAYLOAD);
        core::ptr::read_volatile(view.address() as *const u32)
    };
    println!("K23 role={} op={} value={}", role, op, value);
    value
}

pub(crate) fn invoke(import_id: u32, object_id: u32, operation: u32) -> u32 {
    let mut args = [0; 8];
    args[..4].copy_from_slice(&object_id.to_le_bytes());
    args[4..].copy_from_slice(&operation.to_le_bytes());
    let mut output = [0; 4];
    match call::invoke(import_id, &args, &mut output) {
        Ok(4) => u32::from_le_bytes(output),
        _ => txplane_runtime::fail(0x2303, b"K23 peer return shape"),
    }
}
