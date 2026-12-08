#![no_std]
mod rule;
use txplane_security_sdk::{
    borrowed::{ArgumentSegment, Context, Facts},
    typed,
};
fn check(context: &Context<'_>) -> typed::SecurityHookOutputV1 {
    let Facts::Call(call) = &context.facts else {
        return typed::deny(77);
    };
    let Some(args) = &call.arguments else {
        return typed::deny(77);
    };
    let mut segments = args.segments();
    for _ in 0..5 {
        if !matches!(segments.next(), Some(ArgumentSegment::Zeros(24))) {
            return typed::deny(77);
        }
    }
    let Some(ArgumentSegment::Bytes(arguments)) = segments.next() else {
        return typed::deny(77);
    };
    if segments.next().is_some() {
        return typed::deny(77);
    }
    let Some(objects) = &call.object_bodies else {
        return typed::deny(77);
    };
    // These small public rows are derived once by Kernel. Access raw row slices
    // instead of decode/re-encode projections; bodies remain object-plane borrows.
    let Some(ancestors) = call.ancestor_bytes() else {
        return typed::deny(77);
    };
    let Some(grants) = call.candidate_bytes() else {
        return typed::deny(77);
    };
    let m = rule::Material {
        identity: [
            context.current_frame,
            call.source_domain,
            call.destination_domain,
            call.caller,
            call.callee,
            call.entry_id,
            call.visibility,
        ],
        arguments,
        ancestors,
        grants,
    };
    let allow = txplane_security_sdk::measurement::StageGuard::<5>::measure(|| {
        rule::check_with_scan(
            m,
            (0..objects.len()).filter_map(|i| {
                objects.get(i).map(|o| rule::Object {
                    id: o.object_id,
                    type_id: o.object_type_id,
                    bytes: o.bytes,
                })
            }),
            |bytes| txplane_security_sdk::borrowed::aligned_words(bytes).map(rule::sum_words),
        )
    });
    if allow {
        typed::allow()
    } else {
        typed::deny(77)
    }
}
txplane_security_sdk::borrowed_security_module!(check, 1, 1 | 2 | 4 | 1024);
