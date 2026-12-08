//! Formal guest → kernel calls.
//!
//! This is the contract-side surface for the register ABI frozen in
//! [`txplane_abi::suite::stable_v1::kcall`]. It deliberately does not use the legacy pool
//! `0xFxx` syscall namespace.

use alloc::vec::Vec;

use txplane_abi::suite::stable_v1::trust_group::MemberRuntimeV1;

pub use txplane_abi::suite::stable_v1::effect::{
    RECIPIENT_ADDRESS, RECIPIENT_ADDRESS_LEN, RECIPIENT_CONTRACT, RECIPIENT_CONTRACT_LEN,
    RECIPIENT_OBJECT,
};
pub use txplane_abi::suite::stable_v1::entry_abi::{
    GRANT_READ, GRANT_WRITE, OBJECT_VALUE_NONE, OBJECT_VALUE_REQUEST, OBJECT_VALUE_RETURN_REF,
    OBJECT_VALUE_VIEW, ObjectValueSlotV1,
};
pub use txplane_abi::suite::stable_v1::kcall::{
    KCALL_ALLOC, KCALL_CALL, KCALL_EVENT, KCALL_OBJECT_CREATE, KCALL_OBJECT_DELETE,
    KCALL_OBJECT_LOOKUP, KCALL_OBJECT_TRANSFER, KCALL_PANIC, KCALL_RETURN, KCALL_SERVICE,
    LOOKUP_BY_BOUND_STATE_KEY, LOOKUP_BY_OBJECT_ID, ObjectCreateRequestV1, ObjectDeleteRequestV1,
    ObjectLookupRequestV1, ObjectTransferRequestV1,
};
pub use txplane_abi::suite::stable_v1::status::{
    STATUS_EFAULT, STATUS_EINVAL, STATUS_ENOENT, STATUS_ENOSPC, STATUS_EPERM, STATUS_KERNEL_FAULT,
    STATUS_OK, STATUS_OUT_OF_GAS, STATUS_SCOPE_DEPTH, STATUS_UNKNOWN_KCALL, STATUS_USER_FAULT,
    STATUS_USER_PRIVILEGED_ECALL,
};

use txplane_abi::suite::stable_v1::kcall::{
    CallRequestV1, EventRequestV1, KCALL_REQ_MAGIC, KCALL_REQ_VERSION, KcallAllocReqV1,
    KcallServiceReqV1, PanicRequestV1,
};

const _: () = assert!(ObjectCreateRequestV1::OUTPUT_LEN == ObjectValueSlotV1::BYTE_LEN);
const _: () = assert!(ObjectLookupRequestV1::OUTPUT_LEN == ObjectValueSlotV1::BYTE_LEN);

// Typed CALL/RETURN slots belong to the guest wire ABI. Keep their Rust
// conversions here so the published object module only exposes ledger types.
impl crate::object::ObjectHandle {
    /// Encode this handle at a declared typed RETURN position. The callee's
    /// entry policy decides borrow versus ownership; this does not transfer by
    /// itself and does not assert that a retained copy remains live.
    #[inline]
    pub fn return_ref(self) -> ObjectValueSlotV1 {
        ObjectValueSlotV1::return_ref(self.grant_id())
    }

    /// Decode a VIEW from the result of a typed CALL, without another LOOKUP.
    /// This checks representation only, not authority or liveness. Do not use
    /// persisted/untrusted bytes as a replacement for a Kernel-returned VIEW.
    #[inline]
    pub fn from_returned_view(view: ObjectValueSlotV1) -> KcallResult<Self> {
        Self::from_view(view)
    }
}

/// Per-member mutable runtime anchor initialized by the trusted VM loader.
///
/// The symbol is deliberately present in each independently linked member ELF.
/// Group-call assembly locates it with a PC-relative sequence; it is never a
/// cross-member data import.
#[no_mangle]
#[used]
#[link_section = ".data.txplane_member_runtime"]
pub static mut __txplane_member_runtime_v1: MemberRuntimeV1 = MemberRuntimeV1 {
    group_link_base: 0,
    first_link: 0,
    saved_sp: 0,
};

#[cfg(target_arch = "riscv32")]
core::arch::global_asm!(
    r#"
    .section .text.__txplane_group_call_words_v1,"ax",@progbits
    .align 2
    .global __txplane_group_call_words_v1
    .type __txplane_group_call_words_v1,@function
__txplane_group_call_words_v1:
    addi sp, sp, -16
    sw ra, 12(sp)
    sw s0, 8(sp)

.Ltxplane_group_runtime_enter:
    .option push
    .option norelax
    auipc t0, %pcrel_hi(__txplane_member_runtime_v1)
    addi t0, t0, %pcrel_lo(.Ltxplane_group_runtime_enter)
    .option pop
    sw sp, 8(t0)

    lw t1, 0(t0)
    lw t2, 4(t0)
    add t2, t2, a0
    slli t2, t2, 3
    add t1, t1, t2
    lw t3, 0(t1)
    lw s0, 4(t1)
    beqz t3, .Ltxplane_group_invalid
    beqz s0, .Ltxplane_group_invalid
    lw t4, 0(s0)
    beqz t4, .Ltxplane_group_invalid

    mv a0, a1
    mv a1, a2
    mv a2, a3
    mv a3, a4
    mv sp, t4
    jalr ra, t3, 0

    sw sp, 0(s0)
.Ltxplane_group_runtime_return:
    .option push
    .option norelax
    auipc t0, %pcrel_hi(__txplane_member_runtime_v1)
    addi t0, t0, %pcrel_lo(.Ltxplane_group_runtime_return)
    .option pop
    lw sp, 8(t0)
    lw s0, 8(sp)
    lw ra, 12(sp)
    addi sp, sp, 16
    ret

.Ltxplane_group_invalid:
    .4byte 0xc0001073
    .size __txplane_group_call_words_v1, .-__txplane_group_call_words_v1
"#
);

#[cfg(target_arch = "riscv32")]
unsafe extern "C" {
    fn __txplane_group_call_words_v1(import_id: u32, a0: u32, a1: u32, a2: u32, a3: u32) -> u64;
}

/// Invoke one deployment-frozen group import without entering the kernel.
///
/// The four words become the callee's `a0..a3`; the returned `u64` preserves
/// the callee's `a0..a1`. Deployment and load-plan validation guarantee that
/// the import exists and that its target member is already mapped.
#[inline]
pub fn invoke_group_words(import_id: u32, arguments: [u32; 4]) -> u64 {
    #[cfg(target_arch = "riscv32")]
    unsafe {
        return __txplane_group_call_words_v1(
            import_id,
            arguments[0],
            arguments[1],
            arguments[2],
            arguments[3],
        );
    }
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = (import_id, arguments);
        0
    }
}

/// One-word group-call convenience wrapper.
#[inline]
pub fn invoke_group_u32(import_id: u32, argument: u32) -> u32 {
    invoke_group_words(import_id, [argument, 0, 0, 0]) as u32
}

/// Formal KCALL error returned to a guest when the kernel resumes it with errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KcallError {
    pub status: i32,
}

pub type KcallResult<T> = core::result::Result<T, KcallError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RawResult {
    status: i32,
    output_len: u32,
}

impl RawResult {
    #[inline]
    fn checked_len(self, output_capacity: usize) -> KcallResult<usize> {
        if self.status != STATUS_OK {
            return Err(KcallError {
                status: self.status,
            });
        }
        let output_len = self.output_len as usize;
        if output_len > output_capacity {
            return Err(KcallError {
                status: STATUS_EFAULT,
            });
        }
        Ok(output_len)
    }

    #[inline]
    fn checked_empty(self) -> KcallResult<()> {
        self.checked_len(0).map(|_| ())
    }
}

#[cfg(target_arch = "riscv32")]
#[inline(always)]
fn raw_kcall<const ID: u32>(input: &[u8], output: &mut [u8]) -> RawResult {
    let input_ptr = if input.is_empty() {
        0
    } else {
        input.as_ptr() as u32
    };
    let output_ptr = if output.is_empty() {
        0
    } else {
        output.as_mut_ptr() as u32
    };
    let status: u32;
    let output_len: u32;
    // SAFETY: the two slices remain live for the synchronous KCALL. The
    // kernel validates their guest ranges before reading or writing them.
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") input_ptr => status,
            inlateout("a1") input.len() as u32 => output_len,
            in("a2") output_ptr,
            in("a3") output.len() as u32,
            in("a7") ID,
            options(nostack),
        );
    }
    RawResult {
        status: status as i32,
        output_len,
    }
}

#[cfg(target_arch = "riscv32")]
#[inline(always)]
fn raw_dynamic_kcall(id: u32, input: &[u8], output: &mut [u8]) -> RawResult {
    let input_ptr = if input.is_empty() {
        0
    } else {
        input.as_ptr() as u32
    };
    let output_ptr = if output.is_empty() {
        0
    } else {
        output.as_mut_ptr() as u32
    };
    let status: u32;
    let output_len: u32;
    // SAFETY: slices remain live for the synchronous KCALL. Suite4 resolves
    // `id` exclusively through the transaction's frozen KCallTable.
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") input_ptr => status,
            inlateout("a1") input.len() as u32 => output_len,
            in("a2") output_ptr,
            in("a3") output.len() as u32,
            in("a7") id,
            options(nostack),
        );
    }
    RawResult {
        status: status as i32,
        output_len,
    }
}

#[cfg(not(target_arch = "riscv32"))]
#[inline(always)]
fn raw_kcall<const ID: u32>(_input: &[u8], _output: &mut [u8]) -> RawResult {
    // Host builds exercise encoding and metadata only. A KCALL has no host
    // implementation and must fail closed instead of emitting target-specific
    // register names that rustc cannot assemble on x86.
    RawResult {
        status: STATUS_UNKNOWN_KCALL,
        output_len: 0,
    }
}

#[cfg(not(target_arch = "riscv32"))]
#[inline(always)]
fn raw_dynamic_kcall(_id: u32, _input: &[u8], _output: &mut [u8]) -> RawResult {
    RawResult {
        status: STATUS_UNKNOWN_KCALL,
        output_len: 0,
    }
}

/// Invoke a Suite4 FUNCTION KCALL selected by the frozen runtime KCallTable.
///
/// IDs 1..=8 remain reserved for built-ins; the chain rejects undeclared,
/// duplicate, or high-bit function IDs while activating KernelDomainConfig.
#[inline]
pub fn invoke_function_dynamic(id: u32, request: &[u8], result: &mut [u8]) -> KcallResult<usize> {
    raw_dynamic_kcall(id, request, result).checked_len(result.len())
}

#[inline]
fn fixed_words<const N: usize>(words: [u32; N]) -> [[u8; 4]; N] {
    words.map(u32::to_le_bytes)
}

/// Check every length and the complete request before copying or allocating.
#[inline]
fn request_len(header_len: usize, payload_lengths: &[usize]) -> KcallResult<usize> {
    let invalid = KcallError {
        status: STATUS_EINVAL,
    };
    let mut total = u32::try_from(header_len).map_err(|_| invalid)?;
    for &length in payload_lengths {
        total = total
            .checked_add(u32::try_from(length).map_err(|_| invalid)?)
            .ok_or(invalid)?;
    }
    Ok(total as usize)
}

#[inline]
fn with_payload<const N: usize>(header: &[u8], payloads: [&[u8]; N]) -> KcallResult<Vec<u8>> {
    // A guest bump allocator cannot reclaim the old allocation after Vec
    // growth. Reserve the whole wire request before copying any bytes.
    let capacity = request_len(header.len(), &payloads.map(<[u8]>::len))?;
    if capacity > isize::MAX as usize {
        return Err(KcallError {
            status: STATUS_EINVAL,
        });
    }
    let mut buffer = Vec::with_capacity(capacity);
    buffer.extend_from_slice(header);
    for payload in payloads {
        buffer.extend_from_slice(payload);
    }
    Ok(buffer)
}

#[inline]
fn encode_payload<'a, const N: usize>(
    header: &[u8],
    payloads: [&[u8]; N],
    scratch: &'a mut [u8],
) -> KcallResult<&'a [u8]> {
    let length = request_len(header.len(), &payloads.map(<[u8]>::len))?;
    let input = scratch.get_mut(..length).ok_or(KcallError {
        status: STATUS_ENOSPC,
    })?;
    input[..header.len()].copy_from_slice(header);
    let mut offset = header.len();
    for payload in payloads {
        input[offset..offset + payload.len()].copy_from_slice(payload);
        offset += payload.len();
    }
    Ok(input)
}

/// Invoke one caller-local, deployment-frozen `CallImportID` synchronously.
#[inline]
pub fn invoke(call_import_id: u32, arguments: &[u8], output: &mut [u8]) -> KcallResult<usize> {
    let request = CallRequestV1::new(call_import_id);
    let header = request.to_le_bytes();
    let input = with_payload(&header, [arguments])?;
    debug_assert_eq!(
        Some(input.len() as u32),
        CallRequestV1::checked_input_len(arguments.len() as u32)
    );
    raw_kcall::<{ KCALL_CALL }>(&input, output).checked_len(output.len())
}

/// Scratch capacity needed to encode CALL arguments in the 32-bit wire ABI.
///
/// This opt-in check rejects an unrepresentable header-plus-arguments length
/// with [`STATUS_EINVAL`]. It does not enforce profile limits or validate the
/// import; those remain Kernel checks.
#[inline]
pub fn invoke_request_len(arguments_len: usize) -> KcallResult<usize> {
    u32::try_from(arguments_len)
        .ok()
        .and_then(CallRequestV1::checked_input_len)
        .map(|length| length as usize)
        .ok_or(KcallError {
            status: STATUS_EINVAL,
        })
}

/// Encode a CALL in reusable caller-owned scratch without allocating.
///
/// Returns only the initialized request, leaving unused scratch unchanged.
/// An unrepresentable wire length returns [`STATUS_EINVAL`]; insufficient
/// scratch returns [`STATUS_ENOSPC`]. Both errors leave scratch unchanged.
/// This helper does not perform the Kernel's import or profile validation.
#[inline]
pub fn encode_invoke<'a>(
    call_import_id: u32,
    arguments: &[u8],
    scratch: &'a mut [u8],
) -> KcallResult<&'a [u8]> {
    let header = CallRequestV1::new(call_import_id).to_le_bytes();
    encode_payload(&header, [arguments], scratch)
}

/// Invoke using reusable caller-owned request scratch, without allocating.
///
/// [`encode_invoke`] errors return before entering the Kernel. With sufficient
/// scratch and a representable wire length, Kernel checks match [`invoke`].
/// Scratch can be reused as soon as this synchronous call returns.
#[inline]
pub fn invoke_with_scratch(
    call_import_id: u32,
    arguments: &[u8],
    scratch: &mut [u8],
    output: &mut [u8],
) -> KcallResult<usize> {
    let input = encode_invoke(call_import_id, arguments, scratch)?;
    raw_kcall::<{ KCALL_CALL }>(input, output).checked_len(output.len())
}

/// Invoke one function KCALL selected by its deployment-frozen ID.
///
/// Generated SDK stubs should expose a typed wrapper with a fixed `ID`; the
/// kernel remains responsible for resolving that ID through the frozen
/// execution profile and validating the request/result views.
#[inline]
pub fn invoke_function<const ID: u32>(request: &[u8], result: &mut [u8]) -> KcallResult<usize> {
    raw_kcall::<ID>(request, result).checked_len(result.len())
}

/// Return a result from the current frame. Success never resumes this frame.
#[inline(always)]
pub fn return_value(result: &[u8]) -> ! {
    let mut no_output = [];
    let _ = raw_kcall::<{ KCALL_RETURN }>(result, &mut no_output);
    loop {
        core::hint::spin_loop();
    }
}

/// Maximum number of ordinary scalar positions in each direction.
pub const ENTRY_SCALAR_LIMIT: usize =
    txplane_abi::suite::stable_v1::resource_budget::ABI_POSITIONS_PER_DIRECTION as usize;

/// Fixed byte positions allowed by the shared CALL byte budget.
pub const ENTRY_FIXED_BYTE_LIMIT: usize =
    txplane_abi::suite::stable_v1::resource_ledger::MAX_CALL_DATA_BYTES as usize / 256;

mod entry_return;
pub use entry_return::EntryReturn;

#[inline(always)]
pub fn return_entry<T: EntryReturn>(value: T) -> ! {
    value.return_from_entry()
}

/// Terminate the whole transaction with a user panic. Success never resumes.
#[inline(always)]
pub fn panic(error_code: u32, message: &[u8]) -> ! {
    let request = PanicRequestV1::new(error_code);
    // The panic handler can run before the contract allocator is ready. Keep
    // this fundamental termination path stack-only and truncate diagnostics;
    // the error code remains authoritative.
    const MESSAGE_CAPACITY: usize = 124;
    let message_len = core::cmp::min(message.len(), MESSAGE_CAPACITY);
    let mut input = [0u8; PanicRequestV1::BYTE_LEN as usize + MESSAGE_CAPACITY];
    input[..4].copy_from_slice(&request.error_code.to_le_bytes());
    input[4..4 + message_len].copy_from_slice(&message[..message_len]);
    debug_assert_eq!(
        (4 + message_len) as u32,
        PanicRequestV1::input_len(message_len as u32)
    );
    let mut no_output = [];
    let _ = raw_kcall::<{ KCALL_PANIC }>(&input[..4 + message_len], &mut no_output);
    loop {
        core::hint::spin_loop();
    }
}

/// Append a trusted event. Topics and payload are copied synchronously.
#[inline]
pub fn emit_event(event_type: u32, topics: &[u8], payload: &[u8]) -> KcallResult<()> {
    event_request_len(topics.len(), payload.len())?;
    let request = EventRequestV1::new(event_type, topics.len() as u32, payload.len() as u32);
    let header = fixed_words([request.event_type, request.topics_len, request.payload_len]);
    let input = with_payload(header.as_flattened(), [topics, payload])?;
    debug_assert_eq!(
        input.len() as u32,
        EventRequestV1::input_len(topics.len() as u32, payload.len() as u32)
    );
    raw_kcall::<{ KCALL_EVENT }>(&input, &mut []).checked_empty()
}

/// Encode a BCS event directly into the final EVENT request. Topics retain the
/// caller's existing format; this does not introduce a new event wire version.
pub fn encode_bcs_event<T: crate::bcs::BcsSerializable + ?Sized>(
    event_type: u32,
    topics: &[u8],
    value: &T,
) -> KcallResult<Vec<u8>> {
    let invalid = KcallError {
        status: STATUS_EINVAL,
    };
    let payload_len = crate::bcs::encoded_len(value).map_err(|_| invalid)?;
    let length = event_request_len(topics.len(), payload_len)?;
    let mut input = Vec::with_capacity(length);
    let header = fixed_words([event_type, topics.len() as u32, payload_len as u32]);
    input.extend_from_slice(header.as_flattened());
    input.extend_from_slice(topics);
    // Enforce the measured size during writes, not after a custom encoder has
    // already grown the request allocation.
    struct PayloadWriter<'a> {
        input: &'a mut Vec<u8>,
        remaining: usize,
    }
    impl crate::bcs::BcsWriter for PayloadWriter<'_> {
        fn write(&mut self, bytes: &[u8]) -> crate::bcs::BcsResult<()> {
            self.remaining = self
                .remaining
                .checked_sub(bytes.len())
                .ok_or(crate::bcs::BcsError::InsufficientBytes)?;
            self.input.extend_from_slice(bytes);
            Ok(())
        }
    }
    crate::bcs::encode_into(
        value,
        &mut PayloadWriter {
            input: &mut input,
            remaining: payload_len,
        },
    )
    .map_err(|_| invalid)?;
    if input.len() != length {
        return Err(invalid);
    }
    Ok(input)
}

/// Emit a typed payload without allocating an intermediate BCS Vec.
pub fn emit_bcs_event<T: crate::bcs::BcsSerializable + ?Sized>(
    event_type: u32,
    topics: &[u8],
    value: &T,
) -> KcallResult<()> {
    let input = encode_bcs_event(event_type, topics, value)?;
    emit_encoded_event(&input)
}

/// Internal sink for checked event encoders; does not copy input.
#[inline]
pub(crate) fn emit_encoded_event(input: &[u8]) -> KcallResult<()> {
    raw_kcall::<{ KCALL_EVENT }>(input, &mut []).checked_empty()
}

/// Complete EVENT wire length, checked before allocation or scratch writes.
/// This is a wire-size check; event catalog and profile limits remain Kernel-owned.
#[inline]
pub fn event_request_len(topics_len: usize, payload_len: usize) -> KcallResult<usize> {
    request_len(
        EventRequestV1::BYTE_LEN as usize,
        &[topics_len, payload_len],
    )
}

/// Encode topics followed by payload without allocating. Length overflow returns
/// EINVAL, short scratch returns ENOSPC; either leaves scratch unchanged.
#[inline]
pub fn encode_event<'a>(
    event_type: u32,
    topics: &[u8],
    payload: &[u8],
    scratch: &'a mut [u8],
) -> KcallResult<&'a [u8]> {
    event_request_len(topics.len(), payload.len())?;
    let header = fixed_words([event_type, topics.len() as u32, payload.len() as u32]);
    encode_payload(header.as_flattened(), [topics, payload], scratch)
}

/// Emit an event using exclusively borrowed caller-owned scratch. Only the
/// initialized prefix is sent. Reuse it after the synchronous call returns.
#[inline]
pub fn emit_event_with_scratch(
    event_type: u32,
    topics: &[u8],
    payload: &[u8],
    scratch: &mut [u8],
) -> KcallResult<()> {
    let input = encode_event(event_type, topics, payload, scratch)?;
    raw_kcall::<{ KCALL_EVENT }>(input, &mut []).checked_empty()
}

/// Create a transaction-private object and return its Kernel-assigned ObjectID
/// and authoritative Grant VIEW. Named state bindings are not CREATE arguments.
#[inline]
pub fn object_create(
    object_type_id: u32,
    logical_length: u32,
) -> KcallResult<ObjectValueSlotV1> {
    let request = ObjectCreateRequestV1::new(object_type_id, logical_length);
    let input = fixed_words([
        request.object_type_id,
        request.logical_length,
    ]);
    let mut output = [0u8; ObjectValueSlotV1::BYTE_LEN as usize];
    let output_len = raw_kcall::<{ KCALL_OBJECT_CREATE }>(input.as_flattened(), &mut output)
        .checked_len(output.len())?;
    if output_len != output.len() {
        return Err(KcallError {
            status: STATUS_EFAULT,
        });
    }
    Ok(ObjectValueSlotV1::from_le_bytes(&output))
}

/// Delete an object through an active full-object Delete grant.
#[inline]
pub fn object_delete(grant_id: u32) -> KcallResult<()> {
    let request = ObjectDeleteRequestV1::new(grant_id);
    let input = fixed_words([request.grant_id]);
    raw_kcall::<{ KCALL_OBJECT_DELETE }>(input.as_flattened(), &mut []).checked_empty()
}

/// Raw transfer request. The request supports a 32-byte address or a contract handle.
/// The reserved `RECIPIENT_OBJECT` tag is not a supported business operation;
/// this unfiltered stub retains raw forms for protocol/negative-test probes.
#[inline]
pub fn object_transfer(grant_id: u32, recipient_form: u32, recipient: &[u8]) -> KcallResult<()> {
    object_transfer_request_len(recipient.len())?;
    let request = ObjectTransferRequestV1::new(grant_id, recipient_form, recipient.len() as u32);
    let header = fixed_words([
        request.grant_id,
        request.recipient_form,
        request.recipient_length,
    ]);
    let input = with_payload(header.as_flattened(), [recipient])?;
    debug_assert_eq!(
        input.len() as u32,
        ObjectTransferRequestV1::input_len(recipient.len() as u32)
    );
    raw_kcall::<{ KCALL_OBJECT_TRANSFER }>(&input, &mut []).checked_empty()
}

/// Checked wire size for a raw transfer, without validating recipient authority.
#[inline]
pub fn object_transfer_request_len(recipient_len: usize) -> KcallResult<usize> {
    request_len(ObjectTransferRequestV1::BYTE_LEN as usize, &[recipient_len])
}

/// Encode a raw transfer without allocating. As with `object_transfer`, invalid
/// recipient forms remain available for protocol probes. Errors leave scratch unchanged.
#[inline]
pub fn encode_object_transfer<'a>(
    grant_id: u32,
    recipient_form: u32,
    recipient: &[u8],
    scratch: &'a mut [u8],
) -> KcallResult<&'a [u8]> {
    object_transfer_request_len(recipient.len())?;
    let header = fixed_words([grant_id, recipient_form, recipient.len() as u32]);
    encode_payload(header.as_flattened(), [recipient], scratch)
}

/// Raw transfer with caller-owned scratch; no heap allocation or shared buffer.
#[inline]
pub fn object_transfer_with_scratch(
    grant_id: u32,
    recipient_form: u32,
    recipient: &[u8],
    scratch: &mut [u8],
) -> KcallResult<()> {
    let input = encode_object_transfer(grant_id, recipient_form, recipient, scratch)?;
    raw_kcall::<{ KCALL_OBJECT_TRANSFER }>(input, &mut []).checked_empty()
}

#[inline]
fn object_lookup(request: ObjectLookupRequestV1) -> KcallResult<ObjectValueSlotV1> {
    let input = fixed_words([request.selector, request.value]);
    let mut output = [0u8; ObjectValueSlotV1::BYTE_LEN as usize];
    let output_len = raw_kcall::<{ KCALL_OBJECT_LOOKUP }>(input.as_flattened(), &mut output)
        .checked_len(output.len())?;
    if output_len != output.len() {
        return Err(KcallError {
            status: STATUS_EFAULT,
        });
    }
    Ok(ObjectValueSlotV1::from_le_bytes(&output))
}

#[inline]
pub fn object_lookup_by_bound_state_key(key: u32) -> KcallResult<ObjectValueSlotV1> {
    object_lookup(ObjectLookupRequestV1::by_bound_state_key(key))
}

#[inline]
pub fn object_lookup_by_object_id(object_id: u32) -> KcallResult<ObjectValueSlotV1> {
    object_lookup(ObjectLookupRequestV1::by_object_id(object_id))
}

/// Request the reserved allocator service.
///
/// The current formal-min profile deliberately leaves this ID unregistered,
/// so callers must handle [`STATUS_UNKNOWN_KCALL`] until a profile enables it.
#[inline]
pub fn alloc(size: u32, output: &mut [u8]) -> KcallResult<usize> {
    let request = KcallAllocReqV1 {
        magic: KCALL_REQ_MAGIC,
        version: KCALL_REQ_VERSION,
        size,
    };
    let input = fixed_words([request.magic, request.version, request.size]);
    raw_kcall::<{ KCALL_ALLOC }>(input.as_flattened(), output).checked_len(output.len())
}

/// Invoke a typed service request with an optional service-specific payload.
#[inline]
pub fn service(service_id: u32, payload: &[u8], output: &mut [u8]) -> KcallResult<usize> {
    let request = KcallServiceReqV1::new(service_id);
    let header = fixed_words([request.magic, request.version, request.service_id]);
    let input = with_payload(header.as_flattened(), [payload])?;
    raw_kcall::<{ KCALL_SERVICE }>(&input, output).checked_len(output.len())
}

/// Complete service wire length, including magic, version and service ID.
#[inline]
pub fn service_request_len(payload_len: usize) -> KcallResult<usize> {
    request_len(KcallServiceReqV1::BYTE_LEN as usize, &[payload_len])
}

/// Encode a service request without allocating; errors leave scratch unchanged.
#[inline]
pub fn encode_service<'a>(
    service_id: u32,
    payload: &[u8],
    scratch: &'a mut [u8],
) -> KcallResult<&'a [u8]> {
    let request = KcallServiceReqV1::new(service_id);
    let header = fixed_words([request.magic, request.version, request.service_id]);
    encode_payload(header.as_flattened(), [payload], scratch)
}

/// Synchronous service call with reusable caller-owned request storage.
#[inline]
pub fn service_with_scratch(
    service_id: u32,
    payload: &[u8],
    scratch: &mut [u8],
    output: &mut [u8],
) -> KcallResult<usize> {
    let input = encode_service(service_id, payload, scratch)?;
    raw_kcall::<{ KCALL_SERVICE }>(input, output).checked_len(output.len())
}

#[inline]
pub fn service_echo(payload: &[u8], output: &mut [u8]) -> KcallResult<usize> {
    service(KcallServiceReqV1::SERVICE_ECHO, payload, output)
}

/// Hash `message` with SHA-256 through `KCALL_SERVICE -> HCALL_COMPUTE_SHA256`.
#[inline]
pub fn service_compute_sha256(message: &[u8], output: &mut [u8; 32]) -> KcallResult<()> {
    let output_len = service(KcallServiceReqV1::SERVICE_COMPUTE, message, output)?;
    if output_len != output.len() {
        return Err(KcallError {
            status: STATUS_EFAULT,
        });
    }
    Ok(())
}

/// Read one ledger object through the formal state-read service.
#[inline]
pub fn service_state_read(
    host_object_handle: u32,
    offset: u32,
    output: &mut [u8],
) -> KcallResult<usize> {
    let request = KcallServiceReqV1::new(KcallServiceReqV1::SERVICE_STATE_READ);
    let input = fixed_words([
        request.magic,
        request.version,
        request.service_id,
        host_object_handle,
        offset,
        output.len() as u32,
    ]);
    raw_kcall::<{ KCALL_SERVICE }>(input.as_flattened(), output).checked_len(output.len())
}

const _: () = assert!(KCALL_REQ_MAGIC == 0x3152_4B4B);
const _: () = assert!(KCALL_REQ_VERSION == 1);

/// Profile-admitted concrete coin service stubs.
#[path = "call/coin_service.rs"]
pub mod syscalls;

#[cfg(all(
    test,
    feature = "request-encoding-tests",
    not(feature = "custom_allocator")
))]
#[path = "../tests/host-requests/mod.rs"]
mod request_encoding_tests;
