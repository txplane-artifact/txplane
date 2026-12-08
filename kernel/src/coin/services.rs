//! Public, checked Core object-service gate for a running FUNCTION.
//! No caller-supplied identity, USER trap, Host callback, or private table ABI.
use kernel_abi::{
    kernel_module::{KERNEL_MODULE_STACK_SIZE, LoadedKernelModuleEntryL2, LoadedKernelModuleTableL2},
    selected_suite::context::object_services as abi,
};

use super::*;
#[derive(Clone, Copy)]
struct Invocation {
    #[cfg(feature = "coin-module")]
    bindings: crate::execution_profile::BoundFunctionImports,
    module: u32,
    creator: u32,
    pc: u32,
    frame: u32,
    input: (u32, u32),
    image: (u32, u32),
    generation: u32,
}
// These tables are never copied into a service's local call snapshot.
struct InvocationState {
    handles: [Option<(BoundCoinObject, u32)>; 8],
    fresh: [[u8; 32]; 3],
    allocated: usize,
    used: [bool; 3],
}
impl InvocationState {
    const fn empty() -> Self {
        Self {
            handles: [None; 8],
            fresh: [[0; 32]; 3],
            allocated: 0,
            used: [false; 3],
        }
    }
    fn register_handle(&mut self, object: BoundCoinObject, mode: u32) -> txplane_coin::Result<u32> {
        let index = self
            .handles
            .iter()
            .position(Option::is_none)
            .ok_or(txplane_coin::INVALID)?;
        self.handles[index] = Some((object, mode));
        Ok(index as u32)
    }
    fn handle(&self, id: u32, minimum: u32) -> Option<BoundCoinObject> {
        let (object, mode) = self.handles.get(id as usize).copied().flatten()?;
        (mode >= minimum).then_some(object)
    }
    fn fresh_index(&self, uid: [u8; 32]) -> txplane_coin::Result<usize> {
        let index = self.fresh[..self.allocated]
            .iter()
            .position(|value| *value == uid)
            .ok_or(txplane_coin::AUTHORITY)?;
        if self.used[index] {
            return Err(txplane_coin::AUTHORITY);
        }
        Ok(index)
    }
}
struct ActiveInvocation {
    info: Invocation,
    state: InvocationState,
}

static ACTIVE: gkostd::cell::SingleHartCell<Option<ActiveInvocation>> = gkostd::cell::SingleHartCell::new(None);
// Never reset on transaction boundaries: even a same-frame enter/leave/enter
// cannot make a stale snapshot refer to the new invocation. Exhaustion rejects.
static GENERATION: gkostd::cell::SingleHartCell<u32> = gkostd::cell::SingleHartCell::new(0);
fn next_generation(value: &mut u32) -> Option<u32> {
    *value = value.checked_add(1)?;
    Some(*value)
}
pub(crate) fn reset() {
    ACTIVE.with_mut(|slot| *slot = None);
}
impl Invocation {
    fn try_with_state<R>(&self, f: impl FnOnce(&mut InvocationState) -> R) -> Option<R> {
        ACTIVE.with_mut(|slot| {
            let active = slot
                .as_mut()
                .filter(|active| active.info.generation == self.generation)?;
            Some(f(&mut active.state))
        })
    }
    fn with_state<R>(&self, f: impl FnOnce(&mut InvocationState) -> R) -> R {
        self.try_with_state(f).unwrap_or_else(|| broken())
    }
    fn register_handle(&self, object: BoundCoinObject, mode: u32) -> txplane_coin::Result<u32> {
        self.with_state(|state| state.register_handle(object, mode))
    }
    fn handle(&self, id: u32, minimum: u32) -> BoundCoinObject {
        self.with_state(|state| state.handle(id, minimum))
            .unwrap_or_else(|| broken())
    }
    fn fresh_uid(&self, objects: &mut KernelObjects) -> txplane_coin::Result<[u8; 32]> {
        let index = self.with_state(|state| state.allocated);
        if index == 3 {
            return Err(txplane_coin::INVALID);
        }
        // No global borrow survives a service or possible POLICY callback.
        let uid = objects.fresh_uid()?;
        self.with_state(|state| {
            if state.allocated != index {
                broken();
            }
            state.fresh[index] = uid;
            state.allocated += 1;
        });
        Ok(uid)
    }
    fn fresh_index(&self, uid: [u8; 32]) -> txplane_coin::Result<usize> {
        self.with_state(|state| state.fresh_index(uid))
    }
    fn mark_created(&self, index: usize) {
        self.with_state(|state| state.used[index] = true);
    }
    fn finish(&self) {
        ACTIVE.with(|slot| {
            if !slot
                .as_ref()
                .is_some_and(|active| active.info.generation == self.generation)
            {
                broken();
            }
        });
    }
}
fn current_invocation() -> Invocation {
    ACTIVE
        .with(|slot| slot.as_ref().map(|active| active.info))
        .unwrap_or_else(|| broken())
}
// A live Coin FUNCTION retains its original stack while object authorization
// may enter an independently admitted POLICY. Keep the two stacks disjoint.
#[repr(align(16))]
struct NestedStack {
    _bytes: [u8; KERNEL_MODULE_STACK_SIZE as usize],
}
static NESTED: gkostd::cell::PinnedBuffer<NestedStack> = gkostd::cell::PinnedBuffer::new(NestedStack {
    _bytes: [0; KERNEL_MODULE_STACK_SIZE as usize],
});
pub(crate) fn nested_stack_top() -> Option<u32> {
    ACTIVE.with(|slot| {
        slot.as_ref()
            .map(|_| NESTED.address() as u32 + KERNEL_MODULE_STACK_SIZE)
    })
}
pub(crate) fn enter(view: &crate::softtrap::SoftTrapView, _kcall: u32, module: LoadedKernelModuleEntryL2) {
    if ACTIVE.with(Option::is_some) {
        broken();
    }
    let image = LoadedKernelModuleTableL2::empty_active()
        .image_range(module)
        .unwrap_or_else(|| broken());
    let generation = GENERATION.with_mut(next_generation).unwrap_or_else(|| broken());
    let info = Invocation {
        #[cfg(feature = "coin-module")]
        bindings: crate::execution_profile::bound_function_imports(module.module_id).unwrap_or_else(|| broken()),
        module: module.module_id,
        creator: crate::contract_table::caller_contract_handle_for_trap(crate::pmp::current_active_pid(), view.trap_pc),
        pc: view.trap_pc,
        frame: crate::object_table::current_source_frame(),
        input: (view.a0, view.a1),
        image,
        generation,
    };
    ACTIVE.with_mut(|slot| {
        *slot = Some(ActiveInvocation {
            info,
            state: InvocationState::empty(),
        })
    });
}
pub(crate) fn leave() {
    reset();
}
fn broken() -> ! {
    crate::gate_error::terminate_internal(
        crate::gate_error::exit::MODULE_BAD_REFERENCE,
        "txplane: invalid FUNCTION object service call\n",
    )
}
fn contains(base: u32, length: u32, p: u32, n: u32) -> bool {
    n == 0
        || p >= base
            && p.checked_add(n)
                .zip(base.checked_add(length))
                .is_some_and(|(end, limit)| end <= limit)
}
fn readable(ctx: &Invocation, p: u32, n: u32) -> bool {
    let top = LoadedKernelModuleTableL2::stack_top_address();
    n == 0
        || contains(top - KERNEL_MODULE_STACK_SIZE, KERNEL_MODULE_STACK_SIZE, p, n)
        || contains(ctx.input.0, ctx.input.1, p, n)
        || contains(ctx.image.0, ctx.image.1 - ctx.image.0, p, n)
}
fn writable(p: u32, n: u32) -> bool {
    let top = LoadedKernelModuleTableL2::stack_top_address();
    contains(top - KERNEL_MODULE_STACK_SIZE, KERNEL_MODULE_STACK_SIZE, p, n)
}
fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn perform(ctx: &Invocation, service: u32, request: &[u8], output: &mut [u8; 80]) -> txplane_coin::Result<usize> {
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);
    let exact = |length| {
        if request.len() != length {
            broken();
        }
    };
    match service {
        abi::SENDER => {
            exact(0);
            output[..32].copy_from_slice(&objects.sender()?);
            Ok(32)
        }
        abi::REGISTRATION => {
            exact(0);
            if let Some(r) = objects.registration()? {
                output[..4].copy_from_slice(&1u32.to_le_bytes());
                output[4..36].copy_from_slice(&r.treasury);
                output[36..68].copy_from_slice(&r.metadata);
            }
            Ok(68)
        }
        abi::RESOLVE => {
            exact(36);
            let mode = word(request, 32);
            let access = match mode {
                1 => Access::Read,
                2 => Access::Write,
                3 => Access::Consume,
                _ => broken(),
            };
            let object = objects.resolve(request[..32].try_into().unwrap(), access)?;
            let index = ctx.register_handle(object.handle, mode)?;
            output[..4].copy_from_slice(&(index as u32).to_le_bytes());
            output[4..8].copy_from_slice(&object.object_type.to_le_bytes());
            output[8..12].copy_from_slice(&object.logical_length.to_le_bytes());
            output[12..52].copy_from_slice(&object.record);
            Ok(52)
        }
        abi::BIND => {
            exact(36);
            output[..24].copy_from_slice(&objects.bind(request[..32].try_into().unwrap(), word(request, 32))?);
            Ok(24)
        }
        abi::FRESH_UID => {
            exact(0);
            let uid = ctx.fresh_uid(&mut objects)?;
            output[..32].copy_from_slice(&uid);
            Ok(32)
        }
        abi::CREATE => {
            exact(44);
            let kind = word(request, 0);
            let uid: [u8; 32] = request[4..36].try_into().unwrap();
            let ptr = word(request, 36);
            let n = word(request, 40);
            if n as usize > kernel_abi::selected_suite::coin::MAX_METADATA_BYTES || !readable(ctx, ptr, n) {
                broken();
            }
            let index = ctx.fresh_index(uid)?;
            // Avoid a metadata-sized helper frame on the fixed Kernel stack.
            static BODY: gkostd::cell::PinnedBuffer<[u8; kernel_abi::selected_suite::coin::MAX_METADATA_BYTES]> =
                gkostd::cell::PinnedBuffer::new([0; kernel_abi::selected_suite::coin::MAX_METADATA_BYTES]);
            BODY.with_mut(|bytes| {
                gkostd::mm::guest::copy_in(ptr, &mut bytes[..n as usize]).map_err(authority)?;
                objects.create(kind, uid, &bytes[..n as usize])
            })?;
            ctx.mark_created(index);
            Ok(0)
        }
        abi::WRITE => {
            exact(16);
            let object = ctx.handle(word(request, 0), 2);
            let ptr = word(request, 8);
            let n = word(request, 12);
            if n > kernel_abi::selected_suite::coin::MAX_METADATA_BYTES as u32 || !readable(ctx, ptr, n) {
                broken();
            }
            static BYTES: gkostd::cell::PinnedBuffer<[u8; kernel_abi::selected_suite::coin::MAX_METADATA_BYTES]> =
                gkostd::cell::PinnedBuffer::new([0; kernel_abi::selected_suite::coin::MAX_METADATA_BYTES]);
            BYTES.with_mut(|bytes| {
                gkostd::mm::guest::copy_in(ptr, &mut bytes[..n as usize]).map_err(authority)?;
                objects.write(object, word(request, 4), &bytes[..n as usize])
            })?;
            Ok(0)
        }
        abi::DELETE => {
            exact(4);
            let object = ctx.handle(word(request, 0), 3);
            objects.delete(object)?;
            Ok(0)
        }
        abi::TRANSFER => {
            exact(36);
            let object = ctx.handle(word(request, 0), 3);
            objects.transfer(object, request[4..36].try_into().unwrap())?;
            Ok(0)
        }
        _ => broken(),
    }
}
#[gkostd::exported_fn]
pub extern "C" fn function_service_call_rust(import: u32, input: u32, length: u32, output: u32, capacity: u32) -> u64 {
    let ctx = current_invocation();
    if ctx.frame != crate::object_table::current_source_frame()
        || length > 44
        || capacity > abi::MAX_RESPONSE
        || !readable(&ctx, input, length)
        || !writable(output, capacity)
    {
        broken();
    }
    #[cfg(feature = "coin-module")]
    let service = abi::SENDER
        + ctx
            .bindings
            .get(ctx.module, import, abi::BYTE_ABI)
            .unwrap_or_else(|| broken());
    #[cfg(not(feature = "coin-module"))]
    let service =
        crate::execution_profile::function_service(ctx.module, import, abi::BYTE_ABI).unwrap_or_else(|| broken());
    let required = match service {
        abi::SENDER | abi::FRESH_UID => 32,
        abi::REGISTRATION => 68,
        abi::RESOLVE => 52,
        abi::BIND => 24,
        _ => 0,
    };
    if capacity < required {
        broken();
    }
    let mut request = [0; 44];
    gkostd::mm::guest::copy_in(input, &mut request[..length as usize]).unwrap_or_else(|_| broken());
    let mut result = [0; 80];
    let size = match perform(&ctx, service, &request[..length as usize], &mut result) {
        Ok(n) => n,
        Err(error) => crate::gate_error::terminate_function_semantic_error(error.0, ctx.pc),
    };
    ctx.finish();
    gkostd::mm::guest::copy_out(output, &result[..size]).unwrap_or_else(|_| broken());
    (size as u64) << 32
}

// V2 changes only parameter/result transport. The v1 entry above remains for
// frozen artifacts; neither entry bypasses Profile import resolution.
#[cfg(any(not(feature = "coin-module"), test))]
fn typed_result_size(service: u32) -> Option<u32> {
    Some(match service {
        abi::SENDER | abi::FRESH_UID => 32,
        abi::REGISTRATION => 68,
        abi::RESOLVE => 52,
        abi::BIND => 24,
        abi::BORROW_GRANT => 28,
        abi::CREATE | abi::WRITE | abi::DELETE | abi::TRANSFER => 0,
        _ => return None,
    })
}
#[cfg(any(not(feature = "coin-module"), test))]
fn typed_arguments_valid(service: u32, a: u32, b: u32, c: u32, d: u32) -> bool {
    match service {
        abi::SENDER | abi::REGISTRATION | abi::FRESH_UID => a == 0 && b == 0 && c == 0 && d == 0,
        abi::RESOLVE | abi::BIND | abi::TRANSFER | abi::BORROW_GRANT => c == 0 && d == 0,
        abi::DELETE => b == 0 && c == 0 && d == 0,
        abi::CREATE | abi::WRITE => true,
        _ => false,
    }
}
fn typed_uid(ctx: &Invocation, address: u32) -> [u8; 32] {
    if !readable(ctx, address, 32) {
        broken();
    }
    let mut uid = [0; 32];
    gkostd::mm::guest::copy_in(address, &mut uid).unwrap_or_else(|_| broken());
    uid
}
trait ServiceResult: Copy {
    fn write_at(self, address: u32);
}
impl ServiceResult for abi::BorrowedObjectV1 {
    fn write_at(self, address: u32) {
        for (i, word) in [
            self.handle,
            self.object_id,
            self.object_type,
            self.address,
            self.byte_len,
            self.frame,
            self.contract,
        ]
        .into_iter()
        .enumerate()
        {
            gkostd::mm::guest::write_u32(address + 4 * i as u32, word);
        }
    }
}

fn borrow_grant_result(ctx: &Invocation, grant: u32, mode: u32, output: u32) -> txplane_coin::Result<()> {
    if !matches!(mode, 1 | 2) {
        return Err(txplane_coin::INVALID);
    }
    let (object, mut result) = super::borrow_grant(grant, mode == 2, ctx.creator)?;
    result.handle = ctx.register_handle(object, mode)?;
    typed_output(output, result);
    Ok(())
}
impl<const N: usize> ServiceResult for [u8; N] {
    fn write_at(self, address: u32) {
        gkostd::mm::guest::copy_out(address, &self).unwrap_or_else(|_| broken());
    }
}
impl ServiceResult for abi::ResolveResultV2 {
    fn write_at(self, address: u32) {
        gkostd::mm::guest::write_u32(address, self.handle);
        gkostd::mm::guest::write_u32(address + 4, self.object_type);
        gkostd::mm::guest::write_u32(address + 8, self.logical_length);
        self.record
            .write_at(address + core::mem::offset_of!(Self, record) as u32);
    }
}
impl ServiceResult for abi::RegistrationResultV2 {
    fn write_at(self, address: u32) {
        gkostd::mm::guest::write_u32(address, self.present);
        self.treasury
            .write_at(address + core::mem::offset_of!(Self, treasury) as u32);
        self.metadata
            .write_at(address + core::mem::offset_of!(Self, metadata) as u32);
    }
}
fn typed_output<T: ServiceResult>(address: u32, value: T) {
    // Write fields directly into the caller's C-layout result. The gate has
    // checked the entire range; machine writes stay in the gkostd boundary.
    value.write_at(address);
}
#[cfg(not(feature = "coin-module"))]
fn typed_perform(
    ctx: &Invocation,
    service: u32,
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    output: u32,
) -> txplane_coin::Result<()> {
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);
    match service {
        abi::SENDER => typed_output(output, objects.sender()?),
        abi::BORROW_GRANT => borrow_grant_result(ctx, a, b, output)?,
        abi::REGISTRATION => {
            let value = match objects.registration()? {
                Some(r) => abi::RegistrationResultV2 {
                    present: 1,
                    treasury: r.treasury,
                    metadata: r.metadata,
                },
                None => abi::RegistrationResultV2 {
                    present: 0,
                    treasury: [0; 32],
                    metadata: [0; 32],
                },
            };
            typed_output(output, value);
        }
        abi::RESOLVE => {
            let access = match b {
                1 => Access::Read,
                2 => Access::Write,
                3 => Access::Consume,
                _ => broken(),
            };
            let object = objects.resolve(typed_uid(ctx, a), access)?;
            let index = ctx.register_handle(object.handle, b)?;
            typed_output(
                output,
                abi::ResolveResultV2 {
                    handle: index as u32,
                    object_type: object.object_type,
                    logical_length: object.logical_length,
                    record: object.record,
                },
            );
        }
        abi::BIND => typed_output(output, objects.bind(typed_uid(ctx, a), b)?),
        abi::FRESH_UID => {
            let uid = ctx.fresh_uid(&mut objects)?;
            typed_output(output, uid);
        }
        abi::CREATE => {
            let uid = typed_uid(ctx, b);
            if d as usize > kernel_abi::selected_suite::coin::MAX_METADATA_BYTES || !readable(ctx, c, d) {
                broken();
            }
            let index = ctx.fresh_index(uid)?;
            // Preserve the data snapshot before object authorization/POLICY.
            static BODY: gkostd::cell::PinnedBuffer<[u8; kernel_abi::selected_suite::coin::MAX_METADATA_BYTES]> =
                gkostd::cell::PinnedBuffer::new([0; kernel_abi::selected_suite::coin::MAX_METADATA_BYTES]);
            BODY.with_mut(|bytes| {
                gkostd::mm::guest::copy_in(c, &mut bytes[..d as usize]).map_err(authority)?;
                objects.create(a, uid, &bytes[..d as usize])
            })?;
            ctx.mark_created(index);
        }
        abi::WRITE => {
            let object = ctx.handle(a, 2);
            if d > kernel_abi::selected_suite::coin::MAX_METADATA_BYTES as u32 || !readable(ctx, c, d) {
                broken();
            }
            static BYTES: gkostd::cell::PinnedBuffer<[u8; kernel_abi::selected_suite::coin::MAX_METADATA_BYTES]> =
                gkostd::cell::PinnedBuffer::new([0; kernel_abi::selected_suite::coin::MAX_METADATA_BYTES]);
            BYTES.with_mut(|bytes| {
                gkostd::mm::guest::copy_in(c, &mut bytes[..d as usize]).map_err(authority)?;
                objects.write(object, b, &bytes[..d as usize])
            })?;
        }
        abi::DELETE => {
            let object = ctx.handle(a, 3);
            objects.delete(object)?;
        }
        abi::TRANSFER => {
            let object = ctx.handle(a, 3);
            let recipient = typed_uid(ctx, b);
            objects.transfer(object, recipient)?;
        }
        _ => broken(),
    }
    Ok(())
}
#[gkostd::exported_fn]
pub extern "C" fn function_service_call_typed_rust(
    import: u32,
    a: u32,
    b: u32,
    output: u32,
    capacity: u32,
    c: u32,
    d: u32,
) -> u64 {
    let ctx = current_invocation();
    if ctx.frame != crate::object_table::current_source_frame()
        || capacity > abi::MAX_RESPONSE
        || !writable(output, capacity)
    {
        broken();
    }
    #[cfg(feature = "coin-module")]
    let required = {
        let slot = ctx
            .bindings
            .get(ctx.module, import, abi::ABI)
            .unwrap_or_else(|| broken());
        bound_entries::call(&ctx, slot, a, b, c, d, output, capacity)
    };
    #[cfg(not(feature = "coin-module"))]
    let required = {
        let service =
            crate::execution_profile::function_service(ctx.module, import, abi::ABI).unwrap_or_else(|| broken());
        let required = typed_result_size(service).unwrap_or_else(|| broken());
        if capacity < required || !typed_arguments_valid(service, a, b, c, d) {
            broken();
        }
        if let Err(error) = typed_perform(&ctx, service, a, b, c, d, output) {
            crate::gate_error::terminate_function_semantic_error(error.0, ctx.pc)
        }
        required
    };
    ctx.finish();
    (required as u64) << 32
}

#[cfg(test)]
mod typed_tests {
    use super::*;
    fn invocation() -> Invocation {
        Invocation {
            #[cfg(feature = "coin-module")]
            bindings: crate::execution_profile::BoundFunctionImports::test_invalid(),
            module: 1,
            creator: 1,
            pc: 0,
            frame: 1,
            input: (0x1000, 64),
            image: (0x2000, 0x2080),
            generation: 1,
        }
    }
    fn object() -> BoundCoinObject {
        BoundCoinObject {
            grant: 7,
            object: crate::object_table::LiveObject {
                object_id: 9,
                object_type_id: 1,
                origin: crate::object_table::ObjectOrigin::Imported,
                disposition: crate::object_table::ObjectDisposition::Unchanged,
                arena: kernel_abi::layout::ArenaRangeV1 { base: 0, len: 0 },
                materialization_span: 0,
                logical_length: 40,
                host_object_handle: 9,
            },
        }
    }
    #[test]
    fn handle_capacity_and_access_modes_remain_checked() {
        let mut state = InvocationState::empty();
        for i in 0..8 {
            assert_eq!(state.register_handle(object(), 2), Ok(i));
        }
        assert_eq!(state.register_handle(object(), 3), Err(txplane_coin::INVALID));
        assert_eq!(state.handle(7, 2).unwrap().grant, 7);
        assert!(state.handle(7, 3).is_none());
        assert!(state.handle(8, 1).is_none());
        assert!(InvocationState::empty().handle(0, 1).is_none());
    }
    #[test]
    fn fresh_identity_and_successful_create_usage_remain_checked() {
        let mut state = InvocationState::empty();
        state.fresh[0] = [1; 32];
        state.allocated = 1;
        assert_eq!(state.fresh_index([1; 32]), Ok(0));
        assert_eq!(state.fresh_index([2; 32]), Err(txplane_coin::AUTHORITY));
        state.used[0] = true;
        assert_eq!(state.fresh_index([1; 32]), Err(txplane_coin::AUTHORITY));
    }
    #[test]
    fn invocation_generations_never_wrap_or_reset_to_a_stale_token() {
        let mut value = 0;
        assert_eq!(next_generation(&mut value), Some(1));
        assert_eq!(next_generation(&mut value), Some(2));
        value = u32::MAX;
        assert_eq!(next_generation(&mut value), None);
        assert_eq!(value, u32::MAX);
    }
    #[test]
    fn callbacks_release_borrows_and_reset_or_reentry_revoke_snapshots() {
        // This is the only unit test mutating ACTIVE; other service tests are
        // pure. Real guest POLICY success/denial is tested separately.
        let info = invocation();
        ACTIVE.with_mut(|slot| {
            *slot = Some(ActiveInvocation {
                info,
                state: InvocationState::empty(),
            })
        });
        assert_eq!(info.register_handle(object(), 3), Ok(0));
        // A POLICY stack lookup must remain legal between service updates.
        assert!(nested_stack_top().is_some());
        assert_eq!(current_invocation().generation, info.generation);
        assert_eq!(info.handle(0, 3).grant, 7);
        let mut objects = KernelObjects::ResolvedCreator(1);
        info.with_state(|state| state.allocated = 3);
        assert_eq!(info.fresh_uid(&mut objects), Err(txplane_coin::INVALID));
        info.with_state(|state| {
            state.allocated = 1;
            state.fresh[0] = [8; 32];
        });
        let index = info.fresh_index([8; 32]).unwrap();
        assert!(nested_stack_top().is_some());
        info.mark_created(index);
        assert_eq!(info.fresh_index([8; 32]), Err(txplane_coin::AUTHORITY));
        info.finish();
        leave();
        assert!(info.try_with_state(|_| ()).is_none());
        let newer = Invocation {
            generation: info.generation + 1,
            ..info
        };
        ACTIVE.with_mut(|slot| {
            *slot = Some(ActiveInvocation {
                info: newer,
                state: InvocationState::empty(),
            })
        });
        assert!(info.try_with_state(|state| state.used[0] = true).is_none());
        assert_eq!(newer.try_with_state(|state| state.used[0]), Some(false));
        reset();
        assert!(newer.try_with_state(|_| ()).is_none());
        assert!(nested_stack_top().is_none());
    }
    #[test]
    fn typed_pointer_ranges_preserve_exact_bounds_and_overflow_rejection() {
        let ctx = invocation();
        assert!(readable(&ctx, 0x1000, 64));
        assert!(readable(&ctx, 0x1020, 32));
        assert!(!readable(&ctx, 0x1021, 32));
        assert!(readable(&ctx, 0x2040, 64));
        assert!(!readable(&ctx, 0x2041, 64));
        assert!(!readable(&ctx, u32::MAX - 15, 32));
        assert!(!contains(u32::MAX - 15, 32, u32::MAX - 15, 16));
        // Empty data buffers retain v1's null/unused pointer semantics.
        assert!(readable(&ctx, 0, 0));
    }
    #[test]
    fn typed_results_and_reserved_arguments_fail_closed() {
        assert_eq!(typed_result_size(abi::BORROW_GRANT), Some(28));
        assert!(typed_arguments_valid(abi::BORROW_GRANT, 7, 1, 0, 0));
        assert!(!typed_arguments_valid(abi::BORROW_GRANT, 7, 1, 1, 0));
        assert_eq!(
            typed_result_size(abi::RESOLVE),
            Some(core::mem::size_of::<abi::ResolveResultV2>() as u32)
        );
        assert_eq!(
            typed_result_size(abi::REGISTRATION),
            Some(core::mem::size_of::<abi::RegistrationResultV2>() as u32)
        );
        assert_eq!(typed_result_size(0), None);
        for service in [abi::SENDER, abi::REGISTRATION, abi::FRESH_UID] {
            assert!(typed_arguments_valid(service, 0, 0, 0, 0));
            for args in [(1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1)] {
                assert!(!typed_arguments_valid(service, args.0, args.1, args.2, args.3));
            }
        }
        assert!(typed_arguments_valid(abi::DELETE, 7, 0, 0, 0));
        assert!(!typed_arguments_valid(abi::DELETE, 7, 1, 0, 0));
        assert!(!typed_arguments_valid(abi::RESOLVE, 0x1000, 1, 1, 0));
        assert!(!typed_arguments_valid(0, 0, 0, 0, 0));
    }
}

#[cfg(feature = "coin-module")]
#[path = "bound_entries.rs"]
mod bound_entries;
