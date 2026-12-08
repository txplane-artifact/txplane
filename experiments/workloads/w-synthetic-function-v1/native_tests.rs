// rustc --test target: pure semantics/codec only, no VM or transaction runner.
mod model {
    include!("core.rs");
}
mod wire {
    include!("wire.rs");
}
fn request() -> [u8; 48] {
    let mut result = [0; 48];
    for (chunk, word) in result
        .chunks_exact_mut(4)
        .zip([1u32, 64, 1, 0, 17, 9, 0, 1, 2, 3, 4, 5])
    {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    result
}
fn objects<'a>(data: &'a [u8], result: &'a [u8]) -> [model::Object<'a>; 5] {
    core::array::from_fn(|i| model::Object {
        id: i as u32,
        kind: if i == 4 {
            model::RESULT_TYPE
        } else {
            model::DATA_TYPE
        },
        bytes: if i == 4 { result } else { data },
    })
}
#[test]
fn all_bytes_current_result_identity_and_rollback_signal() {
    let data = [1u32, 2, 3, 4]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let prior = [9u32, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let req = model::Request::decode(&request()).unwrap();
    let identity = model::Identity {
        frame: 1,
        contract: 1,
    };
    let inputs = objects(&data, &prior);
    let result = model::evaluate(req, identity, &inputs).unwrap();
    // Independently expand the one-round public scalar formula: scan=40.
    let seed = 40u32 ^ 17 ^ 9 ^ 1;
    let expected = seed.wrapping_add(0x7f4a7c15).rotate_left(7) ^ 0x85ebca6b;
    assert_eq!(model::word(&result, 0), expected);
    assert_eq!(&result[4..], &[1u8, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
    let mut changed = data.clone();
    changed[15] ^= 0x80;
    let mut changed_inputs = inputs;
    changed_inputs[3].bytes = &changed;
    assert_ne!(
        model::evaluate(req, identity, &changed_inputs).unwrap(),
        result
    );
    let mut old = prior.clone();
    old[0] ^= 1;
    assert_eq!(
        model::evaluate(req, identity, &objects(&data, &old)),
        Err(model::INVALID)
    );
    assert_eq!(
        model::evaluate(model::Request { index: 1, ..req }, identity, &inputs),
        Err(model::INVALID)
    );
    let mut alias = inputs;
    alias[1].id = alias[0].id;
    assert_eq!(model::evaluate(req, identity, &alias), Err(model::INVALID));
    let mut wrong_type = inputs;
    wrong_type[4].kind = model::DATA_TYPE;
    assert_eq!(
        model::evaluate(req, identity, &wrong_type),
        Err(model::INVALID)
    );
}
#[test]
fn schema_bounds_and_complete_input_extent() {
    for (at, value) in [
        (0, 2),
        (4, 63),
        (4, 1048592),
        (8, 0),
        (8, 4097),
        (12, 64),
        (24, 2),
    ] {
        let mut raw = request();
        raw[at..at + 4].copy_from_slice(&u32::to_le_bytes(value));
        assert!(model::Request::decode(&raw).is_none());
    }
    for n in 0..48 {
        assert!(model::Request::decode(&request()[..n]).is_none());
    }
    let mut oversized = request().to_vec();
    oversized.push(0);
    assert!(model::Request::decode(&oversized).is_none());
}
#[test]
fn host_wire_bulk_copies_exact_prefix_and_rejects_stale_or_ambiguous_input() {
    let data = [0u8; 16];
    let mut prior = [0; 16];
    prior[0] = 9;
    let objects = objects(&data, &prior);
    let mut buffer = [0xa5; 256];
    let n = wire::encode(
        &mut buffer,
        &request(),
        model::Identity {
            frame: 1,
            contract: 1,
        },
        &objects,
        |to, from| to.copy_from_slice(from),
    )
    .unwrap();
    assert_eq!(n, 220);
    assert!(buffer[n..].iter().all(|v| *v == 0xa5));
    let (req, identity, decoded) = wire::decode(&buffer[..n]).unwrap();
    assert_eq!(
        model::evaluate(req, identity, &decoded),
        model::evaluate(req, identity, &objects)
    );
    for length in [0, 139, 219, 221, 256] {
        assert!(wire::decode(&buffer[..length]).is_none());
    }
    buffer[64] = 1;
    assert!(wire::decode(&buffer[..n]).is_none());
    buffer[64] = 0;
    buffer[88] ^= 1;
    assert!(wire::decode(&buffer[..n]).is_none());
}
