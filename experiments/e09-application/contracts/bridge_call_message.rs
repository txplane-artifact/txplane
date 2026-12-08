// Version, governance domain, destination domain, target app, sequence,
// argument, set-limit selector, source epoch. The receipt signs all eight words.
fn limit_message(sequence: u64, limit: u64, epoch: u64) -> [u64; 8] {
    [1, 1, 2, 77, sequence, limit, 1, epoch]
}
