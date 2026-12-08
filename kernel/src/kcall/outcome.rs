//! A completion borrows the sole local proof; it never transports its fields.

pub(crate) struct CompletedKcall<'a>(&'a mut crate::grant::CurrentKcall);

impl<'a> CompletedKcall<'a> {
    /// Only the audited incremental handler calls this after operation AND output.
    /// Failed results retain the ordinary conservative return path.
    pub(crate) fn new(status: i32, proof: &'a mut crate::grant::CurrentKcall) -> Option<Self> {
        (status == kernel_abi::gate::STATUS_OK).then_some(Self(proof))
    }

    pub(crate) fn consume(self) -> Result<(), ()> {
        self.0.consume_completed()
    }
}

#[inline]
pub(crate) fn check_status(status: i32, trap_pc: u32) {
    if crate::gate_error::is_terminal_user_error(status) {
        crate::gate_error::terminate_user_error(status, trap_pc, "minikernel: UnknownKCall; halt\n");
    }
}
