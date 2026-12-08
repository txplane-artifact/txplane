// Included by the recorded FUNCTION build. The core and model modules are
// supplied by that generated manifest; this is never a USER contract.
use txplane_abi::suite::stable_v1::context::object_services::BorrowedObjectV1;
use txplane_function_sdk as sdk;
#[allow(dead_code)] // The common marker library also defines counters not used here.
mod measurement {
    include!("../../support/g3_stage_marker.rs");
}

#[no_mangle]
pub extern "C" fn synthetic_function(input: u32, length: u32, output: u32, capacity: u32) -> u64 {
    if length as usize != model::REQUEST_BYTES || output != 0 || capacity != 0 {
        return sdk::error(model::INVALID);
    }
    // SAFETY: the ordinary FUNCTION dispatcher checked the live USER range.
    let Some(bytes) = (unsafe { sdk::request_slice(input, length) }) else {
        return sdk::error(model::INVALID);
    };
    let Some(request) = model::Request::decode(bytes) else {
        return sdk::error(model::INVALID);
    };
    match execute(request) {
        Ok(()) => sdk::ok(0),
        Err(code) => sdk::error(code),
    }
}

fn execute(request: model::Request) -> Result<(), u32> {
    let preparation = measurement::StageGuard::<7>::enter();
    let mut ranges: [Option<BorrowedObjectV1>; 5] = [None; 5];
    for (i, grant) in request.grants.into_iter().enumerate() {
        ranges[i] = Some(sdk::objects::borrow_grant(2, grant, i == 4).map_err(|e| e.0)?);
    }
    let result_range = ranges[4].ok_or(model::INVALID)?;
    let identity = model::Identity {
        frame: result_range.frame,
        contract: result_range.contract,
    };
    let mut objects = [model::Object {
        id: 0,
        kind: 0,
        bytes: &[],
    }; 5];
    for (object, range) in objects.iter_mut().zip(ranges) {
        let range = range.ok_or(model::INVALID)?;
        if range.frame != identity.frame || range.contract != identity.contract {
            return Err(model::INVALID);
        }
        *object = model::Object {
            id: range.object_id,
            kind: range.object_type,
            // SAFETY: BORROW_GRANT returned a current-invocation Kernel range.
            // No ownership-changing service or nested call occurs while read.
            bytes: unsafe { sdk::request_slice(range.address, range.byte_len) }
                .ok_or(model::INVALID)?,
        };
    }
    drop(preparation);
    let result = measurement::StageGuard::<5>::measure(|| {
        model::evaluate_with_scan(request, identity, &objects, |bytes| {
            // SAFETY: u32 accepts every bit pattern; only aligned full words
            // from the live Kernel-provided borrowed slice are exposed.
            let (prefix, words, suffix) = unsafe { bytes.align_to::<u32>() };
            (prefix.is_empty() && suffix.is_empty()).then(|| model::sum_words(words))
        })
    })?;
    let _writeback = measurement::StageGuard::<9>::enter();
    sdk::objects::write_handle(1, result_range.handle, 0, &result).map_err(|e| e.0)?;
    if request.flags == 1 {
        return Err(model::DENIED_AFTER_WRITE);
    }
    Ok(())
}
