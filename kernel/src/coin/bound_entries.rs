//! Bound Core entry registry. Target numbers come from the private SIB1 ABI.
use super::*;
type Entry = fn(&Invocation, u32, u32, u32, u32, u32) -> txplane_coin::Result<()>;
struct ServiceEntry {
    entry: Entry,
    required: u32,
    arguments: u32,
}
const ENTRIES: [ServiceEntry; 10] = [
    ServiceEntry {
        entry: sender,
        required: 32,
        arguments: 0,
    },
    ServiceEntry {
        entry: registration,
        required: 68,
        arguments: 0,
    },
    ServiceEntry {
        entry: resolve,
        required: 52,
        arguments: 3,
    },
    ServiceEntry {
        entry: bind,
        required: 24,
        arguments: 3,
    },
    ServiceEntry {
        entry: fresh_uid,
        required: 32,
        arguments: 0,
    },
    ServiceEntry {
        entry: create,
        required: 0,
        arguments: 15,
    },
    ServiceEntry {
        entry: write,
        required: 0,
        arguments: 15,
    },
    ServiceEntry {
        entry: delete,
        required: 0,
        arguments: 1,
    },
    ServiceEntry {
        entry: transfer,
        required: 0,
        arguments: 3,
    },
    ServiceEntry {
        entry: borrow_grant,
        required: 28,
        arguments: 3,
    },
];
fn borrow_grant(ctx: &Invocation, a: u32, b: u32, _: u32, _: u32, output: u32) -> txplane_coin::Result<()> {
    borrow_grant_result(ctx, a, b, output)
}
pub(super) fn call(ctx: &Invocation, slot: u32, a: u32, b: u32, c: u32, d: u32, output: u32, capacity: u32) -> u32 {
    let entry = ENTRIES.get(slot as usize).unwrap_or_else(|| broken());
    let invalid = match entry.arguments {
        0 => a | b | c | d,
        1 => b | c | d,
        3 => c | d,
        15 => 0,
        _ => broken(),
    };
    if invalid != 0 || capacity < entry.required {
        broken();
    }
    if let Err(error) = (entry.entry)(ctx, a, b, c, d, output) {
        crate::gate_error::terminate_function_semantic_error(error.0, ctx.pc)
    }
    entry.required
}
fn sender(ctx: &Invocation, a: u32, b: u32, c: u32, d: u32, output: u32) -> txplane_coin::Result<()> {
    let _ = (&ctx, a, b, c, d, output);
    let objects = KernelObjects::ResolvedCreator(ctx.creator);
    typed_output(output, objects.sender()?);
    Ok(())
}
fn registration(ctx: &Invocation, a: u32, b: u32, c: u32, d: u32, output: u32) -> txplane_coin::Result<()> {
    let _ = (&ctx, a, b, c, d, output);
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);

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

    Ok(())
}
fn resolve(ctx: &Invocation, a: u32, b: u32, c: u32, d: u32, output: u32) -> txplane_coin::Result<()> {
    let _ = (&ctx, a, b, c, d, output);
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);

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

    Ok(())
}
fn bind(ctx: &Invocation, a: u32, b: u32, c: u32, d: u32, output: u32) -> txplane_coin::Result<()> {
    let _ = (&ctx, a, b, c, d, output);
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);
    typed_output(output, objects.bind(typed_uid(ctx, a), b)?);
    Ok(())
}
fn fresh_uid(ctx: &Invocation, a: u32, b: u32, c: u32, d: u32, output: u32) -> txplane_coin::Result<()> {
    let _ = (&ctx, a, b, c, d, output);
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);

    let uid = ctx.fresh_uid(&mut objects)?;
    typed_output(output, uid);

    Ok(())
}
fn create(ctx: &Invocation, a: u32, b: u32, c: u32, d: u32, output: u32) -> txplane_coin::Result<()> {
    let _ = (&ctx, a, b, c, d, output);
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);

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

    Ok(())
}
fn write(ctx: &Invocation, a: u32, b: u32, c: u32, d: u32, output: u32) -> txplane_coin::Result<()> {
    let _ = (&ctx, a, b, c, d, output);
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);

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

    Ok(())
}
fn delete(ctx: &Invocation, a: u32, b: u32, c: u32, d: u32, output: u32) -> txplane_coin::Result<()> {
    let _ = (&ctx, a, b, c, d, output);
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);
    let object = ctx.handle(a, 3);
    objects.delete(object)?;
    Ok(())
}
fn transfer(ctx: &Invocation, a: u32, b: u32, c: u32, d: u32, output: u32) -> txplane_coin::Result<()> {
    let _ = (&ctx, a, b, c, d, output);
    let mut objects = KernelObjects::ResolvedCreator(ctx.creator);
    let object = ctx.handle(a, 3);
    let recipient = typed_uid(ctx, b);
    objects.transfer(object, recipient)?;
    Ok(())
}
