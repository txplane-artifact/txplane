mod rule;
mod wire;
use rule::{Material, Object};
fn fixture(s: usize) -> ([u32; 7], Vec<u8>, Vec<u8>, Vec<u8>, Vec<Vec<u8>>) {
    let identity = [2, 300, 301, 7, 8, 0, 1];
    let mut bodies = vec![vec![1; s / 4]; 4];
    bodies.push(10u32.to_le_bytes().to_vec());
    let sum = bodies[..4]
        .iter()
        .flat_map(|b| b.chunks_exact(4))
        .fold(0u32, |s, b| s.wrapping_add(rule::word(b, 0)));
    let args = [3, s as u32, 1, 99, rule::compute(sum ^ 99, 1), 0, 10]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let ancestors = [0u32, 300, 7, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let grants = (0..5)
        .flat_map(|i| {
            [
                3u32,
                10 + i,
                i,
                100 + i,
                if i == 4 { 3 } else { 1 },
                1,
                if i == 4 { 2 } else { 1 },
                if i == 4 { 2 } else { 1 },
                if i == 4 { rule::COUNTER_TYPE } else { rule::DATA_TYPE },
            ]
        })
        .flat_map(u32::to_le_bytes)
        .collect();
    (identity, args, ancestors, grants, bodies)
}
fn objects(b: &[Vec<u8>]) -> impl Iterator<Item = Object<'_>> {
    b.iter().enumerate().map(|(i, b)| Object {
        id: 100 + i as u32,
        type_id: if i == 4 { rule::COUNTER_TYPE } else { rule::DATA_TYPE },
        bytes: b,
    })
}
fn aligned_scan(bytes: &[u8]) -> Option<u32> {
    // SAFETY: u32 accepts every bit pattern and the byte borrow remains live.
    let (prefix, words, suffix) = unsafe { bytes.align_to::<u32>() };
    (prefix.is_empty() && suffix.is_empty()).then(|| rule::sum_words(words))
}
#[test]
fn identical_decision_for_borrowed_and_canonical_host() {
    for s in (6..=20).map(|i| 1 << i) {
        let (identity, a, anc, g, b) = fixture(s);
        let m = Material {
            identity,
            arguments: &a,
            ancestors: &anc,
            grants: &g,
        };
        assert!(rule::check(m, objects(&b)));
        assert!(rule::check_with_scan(m, objects(&b), aligned_scan));
        let mut encoded = vec![0; s + 512];
        let n = wire::encode(&mut encoded, 95, m, 5, objects(&b)).unwrap();
        let decoded = wire::decode(&encoded[..n]).unwrap();
        assert_eq!(decoded.rule_id, 95);
        assert!(rule::check(decoded.material, decoded.objects));
        assert!(wire::decode(&encoded[..n - 1]).is_none());
        encoded[n] = 1;
        assert!(wire::decode(&encoded[..n + 1]).is_none());
    }
}
#[test]
fn every_object_word_fact_round_and_call_is_observable() {
    let (identity, mut a, anc, mut g, mut b) = fixture(1024);
    for object in 0..4 {
        for offset in [0, 128, 252] {
            b[object][offset] ^= 1;
            assert!(!rule::check(
                Material {
                    identity,
                    arguments: &a,
                    ancestors: &anc,
                    grants: &g
                },
                objects(&b)
            ));
            assert!(!rule::check_with_scan(
                Material {
                    identity,
                    arguments: &a,
                    ancestors: &anc,
                    grants: &g
                },
                objects(&b),
                aligned_scan,
            ));
            b[object][offset] ^= 1;
        }
    }
    let m = Material {
        identity,
        arguments: &a,
        ancestors: &anc,
        grants: &g,
    };
    assert!(!rule::check(m, objects(&b).take(4)));
    b[4][0] ^= 1;
    assert!(!rule::check(m, objects(&b)));
    b[4][0] ^= 1;
    for offset in [8, 16, 20, 24] {
        a[offset] ^= 1;
        assert!(!rule::check(
            Material {
                identity,
                arguments: &a,
                ancestors: &anc,
                grants: &g
            },
            objects(&b)
        ));
        a[offset] ^= 1;
    }
    for offset in [0, 12, 16, 20, 24, 28, 32, 4 * 36 + 16] {
        g[offset] ^= 1;
        assert!(!rule::check(
            Material {
                identity,
                arguments: &a,
                ancestors: &anc,
                grants: &g
            },
            objects(&b)
        ));
        g[offset] ^= 1;
    }
}
#[test]
fn encoder_touches_only_effective_prefix_and_transmits_values_not_addresses() {
    let (identity, a, anc, g, b) = fixture(64);
    let m = Material {
        identity,
        arguments: &a,
        ancestors: &anc,
        grants: &g,
    };
    let mut packet = vec![0xa5; wire::MAX_PACKET];
    let n = wire::encode(&mut packet, 95, m, b.len(), objects(&b)).unwrap();
    assert_eq!(n, 377);
    assert!(packet[n..].iter().all(|&byte| byte == 0xa5));
    let parsed = wire::decode(&packet[..n]).unwrap();
    for (got, source) in parsed.objects.zip(objects(&b)) {
        assert_eq!(
            (got.id, got.type_id, got.bytes),
            (source.id, source.type_id, source.bytes)
        );
        assert_ne!(got.bytes.as_ptr(), source.bytes.as_ptr());
    }
    assert!(wire::encode(&mut packet[..n - 1], 95, m, b.len(), objects(&b)).is_none());
    // A shortened scan or omission of the final word cannot pass even when
    // transport and all five object descriptors remain otherwise valid.
    assert!(!rule::check_with_scan(
        m,
        objects(&b),
        |bytes| aligned_scan(&bytes[..bytes.len() - 4])
    ));
}

#[test]
fn skipping_a_valid_round_changes_the_decision_not_only_input_validation() {
    let (identity, mut a, anc, g, b) = fixture(1024);
    let sum = b[..4]
        .iter()
        .fold(0u32, |s, body| s.wrapping_add(aligned_scan(body).unwrap()));
    for rounds in [2u32, 64, 4096] {
        a[8..12].copy_from_slice(&rounds.to_le_bytes());
        a[16..20].copy_from_slice(&rule::compute(sum ^ 99, rounds).to_le_bytes());
        assert!(rule::check_with_scan(
            Material {
                identity,
                arguments: &a,
                ancestors: &anc,
                grants: &g
            },
            objects(&b),
            aligned_scan
        ));
        // Keep the declared round count valid and unchanged; only the token
        // corresponds to a rule implementation that skipped the final round.
        a[16..20].copy_from_slice(&rule::compute(sum ^ 99, rounds - 1).to_le_bytes());
        assert!(!rule::check_with_scan(
            Material {
                identity,
                arguments: &a,
                ancestors: &anc,
                grants: &g
            },
            objects(&b),
            aligned_scan
        ));
    }
}
#[test]
fn domain_identity_uses_runtime_relationships_not_artifact_labels() {
    let (mut identity, a, mut anc, g, b) = fixture(64);
    for (source, destination) in [(0u32, 1u32), (7, 2), (300, 301)] {
        identity[1] = source;
        identity[2] = destination;
        anc[4..8].copy_from_slice(&source.to_le_bytes());
        let m = Material {
            identity,
            arguments: &a,
            ancestors: &anc,
            grants: &g,
        };
        assert!(rule::check(m, objects(&b)));
        let mut same = m;
        same.identity[2] = source;
        assert!(!rule::check(same, objects(&b)));
        let mut wrong_parent = m;
        wrong_parent.identity[1] = source + 1;
        assert!(!rule::check(wrong_parent, objects(&b)));
    }
}
#[test]
fn codec_lengths_are_canonical_and_bounded() {
    for n in [0, 127, 128, 16383, 16384, 1048576] {
        let mut b = [0u8; 8];
        let mut w = wire::Writer::new(&mut b);
        w.length(n).unwrap();
        let len = w.len();
        let mut r = wire::Reader::new(&b[..len]);
        assert_eq!(r.length(), Some(n));
        assert!(r.finished());
    }
    for bytes in [
        &[128, 0][..],
        &[255, 255, 255, 255, 16],
        &[128],
        &[128, 128, 128, 128, 128, 1],
    ] {
        assert!(wire::Reader::new(bytes).length().is_none());
    }
}
