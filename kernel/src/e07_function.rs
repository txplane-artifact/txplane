//! R05 compile-time provider adapters. Ordinary KCALL lookup and mandatory
//! authorization remain unchanged; S/R/N never select a placement.
pub(crate) mod model {
    #[cfg(feature = "e07-function-builtin")]
    include!("../../experiments/workloads/w-synthetic-function-v1/core.rs");
    #[cfg(feature = "e07-function-host")]
    include!("../../experiments/workloads/w-synthetic-function-v1/request.rs");
}
#[cfg(feature = "e07-function-host")]
mod wire {
    include!("../../experiments/workloads/w-synthetic-function-v1/wire.rs");
}
pub(crate) use model::KCALL_ID;
#[cfg(feature = "e07-function-host")]
static PACKET: gkostd::cell::PinnedBuffer<[u8; wire::MAX_PACKET]> =
    gkostd::cell::PinnedBuffer::new([0; wire::MAX_PACKET]);

pub(crate) fn dispatch(
    view: &crate::softtrap::SoftTrapView,
    _: &crate::execution_profile::AdmittedKCallRequest,
) -> i32 {
    if view.a1 as usize > model::REQUEST_BYTES
        || view.a2 != 0
        || view.a3 != 0
        || crate::kcall::wire::InputBuf::open(view.a0, view.a1).is_err()
    {
        return kernel_abi::gate::STATUS_EINVAL;
    }
    if view.a1 as usize != model::REQUEST_BYTES {
        crate::gate_error::terminate_function_semantic_error(model::INVALID, view.trap_pc);
    }
    let result = execute(view);
    match result {
        Ok(()) => {
            crate::softtrap::set_output_len(0);
            kernel_abi::gate::STATUS_OK
        }
        Err(code) => crate::gate_error::terminate_function_semantic_error(code, view.trap_pc),
    }
}

fn execute(view: &crate::softtrap::SoftTrapView) -> Result<(), u32> {
    let mut input = [0; model::REQUEST_BYTES];
    gkostd::mm::guest::copy_in(view.a0, &mut input).map_err(|_| model::INVALID)?;
    let request = model::Request::decode(&input).ok_or(model::INVALID)?;
    let creator =
        crate::contract_table::caller_contract_handle_for_trap(crate::pmp::current_active_pid(), view.trap_pc);
    let prepare = gkostd::measurement::StageGuard::<7>::enter();
    let mut descriptors = [None; 5];
    let mut destination = None;
    for (i, grant) in request.grants.into_iter().enumerate() {
        let (object, descriptor) = crate::coin::borrow_grant(grant, i == 4, creator).map_err(|e| e.0)?;
        descriptors[i] = Some(descriptor);
        if i == 4 {
            destination = Some(object);
        }
    }
    let identity = model::Identity {
        frame: crate::object_table::current_source_frame(),
        contract: creator,
    };
    let result = gkostd::mm::guest::with_synchronous_read_only_invocation(|memory| {
        let mut objects = [model::Object {
            id: 0,
            kind: 0,
            bytes: &[],
        }; 5];
        for (object, descriptor) in objects.iter_mut().zip(descriptors) {
            let descriptor = descriptor.ok_or(model::INVALID)?;
            *object = model::Object {
                id: descriptor.object_id,
                kind: descriptor.object_type,
                bytes: memory
                    .bytes(descriptor.address, descriptor.byte_len)
                    .ok_or(model::INVALID)?,
            };
        }
        #[cfg(feature = "e07-function-builtin")]
        {
            drop(prepare);
            gkostd::measurement::StageGuard::<5>::measure(|| {
                model::evaluate_with_scan(request, identity, &objects, |bytes| {
                    gkostd::mm::guest::aligned_words(bytes).map(model::sum_words)
                })
            })
        }
        #[cfg(feature = "e07-function-host")]
        {
            let length = PACKET
                .with_mut(|packet| wire::encode(packet, &input, identity, &objects, gkostd::mm::guest::copy_byte_slice))
                .ok_or(model::INVALID)?;
            drop(prepare);
            let _transport = gkostd::measurement::StageGuard::<8>::enter();
            let pair = PACKET.with(|packet| {
                gkostd::hcall::invoke_borrowed_input(gkostd::hcall::Operation::E07_FUNCTION, &packet[..length])
            });
            if pair.0 != 0 {
                return Err(model::INVALID);
            }
            let mut result = [0; model::RESULT_BYTES];
            for (chunk, value) in
                result
                    .chunks_exact_mut(4)
                    .zip([pair.1, request.index + 1, identity.frame, identity.contract])
            {
                chunk.copy_from_slice(&value.to_le_bytes());
            }
            Ok(result)
        }
    })?;
    let _writeback = gkostd::measurement::StageGuard::<9>::enter();
    crate::coin::function_write(destination.ok_or(model::INVALID)?, 0, &result).map_err(|e| e.0)?;
    if request.flags == 1 {
        return Err(model::DENIED_AFTER_WRITE);
    }
    Ok(())
}
