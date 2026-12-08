// Shared decision core only; the independent Python oracle does not call this.
fn allows(target: u32, ancestors: impl Iterator<Item = u32>) -> bool {
    !ancestors.into_iter().any(|ancestor| ancestor == target)
}
