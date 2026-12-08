#[path = "../modules/loop_mix/src/algorithm.rs"]
mod algorithm;

#[test]
fn fixed_independent_integer_vectors() {
    // Expected values come from an independent arbitrary-precision model reduced modulo 2^32.
    for (rounds, expected) in [(0, 305_419_896), (1, 3_837_937_851),
        (2, 1_569_335_005), (3, 3_548_641_942), (10, 1_305_528_195),
        (100, 1_965_566_066), (1_000, 2_997_449_200), (100_000, 2_019_345_769)] {
        assert_eq!(algorithm::mix(rounds), expected, "rounds={rounds}");
    }
}
