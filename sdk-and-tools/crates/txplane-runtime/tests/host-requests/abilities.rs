use crate::abilities;
use crate::codec::{BcsDeserializable, BcsSerializable};
use core::marker::PhantomData;

// Exercise the public abilities example and its generated methods.
#[abilities(copy, drop)]
pub struct Counter {
    value: u64,
}

// Deliberately implements no Default, Clone, BCS or ability traits.
struct Marker;

#[abilities(copy, store, drop)]
struct TaggedValue {
    value: u16,
    marker: PhantomData<Marker>,
}

#[abilities(copy, drop)]
enum TaggedChoice {
    Named {
        value: u16,
        marker: PhantomData<Marker>,
    },
    Tuple(PhantomData<Marker>, u8, PhantomData<Marker>, u16),
    Empty,
}

#[test]
fn documented_counter_supports_default_clone_destruct_and_bcs() {
    assert_eq!(Counter::default().destruct(), 0);
    let counter = Counter { value: 0x1234 };
    assert_eq!(counter.clone().destruct(), 0x1234);
    let bytes = counter.to_bcs_bytes();
    assert_eq!(bytes, [0x34, 0x12, 0, 0, 0, 0, 0, 0]);
    assert_eq!(Counter::from_bcs_bytes(&bytes).unwrap().destruct(), 0x1234);
}

#[test]
fn concrete_phantom_fields_need_no_marker_traits_and_preserve_wire() {
    fn has_abilities<T: crate::CopyAbility + crate::StoreAbility + crate::DropAbility>() {}
    has_abilities::<TaggedValue>();
    let value = TaggedValue {
        value: 0x1234,
        marker: PhantomData,
    };
    assert_eq!(value.clone().to_bcs_bytes(), [0x34, 0x12]);
    assert_eq!(TaggedValue::default().to_bcs_bytes(), [0, 0]);
    let restored = TaggedValue::from_bcs_bytes(&[0x34, 0x12]).unwrap();
    assert_eq!(restored.destruct().0, 0x1234);
    assert!(TaggedValue::from_bcs_bytes(&[0x34, 0x12, 0]).is_err());

    assert_eq!(TaggedChoice::default().to_bcs_bytes(), [0, 0, 0, 0, 0, 0]);
    for (choice, expected) in [
        (
            TaggedChoice::Named {
                value: 0x1234,
                marker: PhantomData,
            },
            &[0, 0, 0, 0, 0x34, 0x12][..],
        ),
        (
            TaggedChoice::Tuple(PhantomData, 7, PhantomData, 0x1234),
            &[1, 0, 0, 0, 7, 0x34, 0x12][..],
        ),
        (TaggedChoice::Empty, &[2, 0, 0, 0][..]),
    ] {
        assert_eq!(choice.clone().to_bcs_bytes(), expected);
        assert_eq!(
            TaggedChoice::from_bcs_bytes(expected)
                .unwrap()
                .to_bcs_bytes(),
            expected
        );
    }
}
