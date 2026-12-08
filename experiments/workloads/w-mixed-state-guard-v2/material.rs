// Shared borrowed rule inputs. No pointers are serialized by this model;
// wire.rs writes the selected values and byte ranges into the Host request.
#[derive(Clone, Copy)]
pub struct Object<'a> {
    pub id: u32,
    pub type_id: u32,
    pub bytes: &'a [u8],
}
#[derive(Clone, Copy)]
pub struct Material<'a> {
    // frame, source domain, destination domain, caller, callee, entry, visibility
    pub identity: [u32; 7],
    pub arguments: &'a [u8],
    pub ancestors: &'a [u8],
    pub grants: &'a [u8],
}
