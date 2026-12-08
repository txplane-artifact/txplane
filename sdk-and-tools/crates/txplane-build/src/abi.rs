//! Built-in Move package ABI generation rules.

/// The consolidated Txplane runtime at publish slot `0x1` emits every Move
/// logical module in one `package.abi`. All other crates emit one logical module
/// unless `--module` targets one explicitly.
pub fn is_expanded_move_abi_crate(crate_name: &str) -> bool {
    matches!(crate_name, "txplane_runtime" | "txplane-runtime")
}

#[cfg(test)]
mod tests {
    use super::is_expanded_move_abi_crate;

    #[test]
    fn expanded_move_abi_root_crates() {
        assert!(is_expanded_move_abi_crate("txplane_runtime"));
        assert!(is_expanded_move_abi_crate("txplane-runtime"));
    }

    #[test]
    fn non_expanded_crates() {
        assert!(!is_expanded_move_abi_crate("genesis"));
        assert!(!is_expanded_move_abi_crate("staking"));
        assert!(!is_expanded_move_abi_crate("hello_world"));
    }
}
