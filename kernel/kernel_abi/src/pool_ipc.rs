//! Trusted nested-call IPC limits retained by the formal kernel path.

/// Maximum bytes copied on child `SYS_EXIT` when `a1`/`a2` carry a result blob.
pub const POOL_IPC_MAX_RESULT_LEN: u32 = 4096;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_result_len_is_four_kib() {
        assert_eq!(POOL_IPC_MAX_RESULT_LEN, 4096);
    }
}
