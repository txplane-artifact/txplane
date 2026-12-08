//! `HCALL_STATE_IMPORT_TX` — claim the frozen ABI window once (T4 §4.1).
//!
//! [`import_and_validate_or_halt`] runs before USER. Failure does not enter a second boot.

use kernel_abi::{
    gate::{
        HCALL_CONFLICT, HCALL_INVALID_ARGUMENT, HCALL_NOT_FOUND, HCALL_OK, HCALL_OUT_OF_BOUNDS, HCALL_STATE_IMPORT_TX,
        IMPORT_TX_A0, IMPORT_TX_A1, PAGE_SIZE, TX_EXECUTION_INPUT_CAPACITY, TX_EXECUTION_INPUT_VA,
    },
    wire::ledger::{TxExecutionInputV1, validate_tx_execution_input},
};

use crate::gate_error::{self, exit};

/// Host-visible exit when import / layout validation fails (never enter USER).
pub const IMPORT_TX_EXIT: i32 = exit::IMPORT_TX;

/// Issue `HCALL_STATE_IMPORT_TX` against the frozen window, then structurally
/// validate. Any failure halt-stops the VM.
pub fn import_and_validate_or_halt() -> TxExecutionInputV1<'static> {
    let written = claim_with_bounded_window(|capacity| {
        let output = gkostd::mm::guest::WritableMappedRegion::tx_input(capacity)
            .unwrap_or_else(|| halt("import_tx: invalid fixed output window\n"));
        gkostd::hcall::invoke_output_window(
            gkostd::hcall::Operation::from_abi(HCALL_STATE_IMPORT_TX).expect("frozen STATE_IMPORT_TX HCALL"),
            IMPORT_TX_A0,
            IMPORT_TX_A1,
            output,
        )
    })
    .unwrap_or_else(|message| halt(message));
    let bytes = gkostd::mm::guest::ReadOnlyMappedRegion::tx_input(written)
        .unwrap_or_else(|| halt("import_tx: invalid claimed payload range\n"))
        .as_slice();
    match validate_tx_execution_input(bytes) {
        Ok(view) => view,
        Err(_) => halt("import_tx: malformed TxExecutionInputV1\n"),
    }
}

// Bootstrap maps at least the first carrier page, then only the actual payload
// pages. Keep the common HCALL full-output-range validation unchanged: a small
// payload claims once; a larger one uses the existing non-consuming size reply
// and retries once with precisely that validated requirement.
const FIRST_IMPORT_CAPACITY: u32 = if PAGE_SIZE < TX_EXECUTION_INPUT_CAPACITY {
    PAGE_SIZE
} else {
    TX_EXECUTION_INPUT_CAPACITY
};

fn claim_with_bounded_window(mut invoke: impl FnMut(u32) -> (u32, u32)) -> Result<u32, &'static str> {
    let (mut status, mut written) = invoke(FIRST_IMPORT_CAPACITY);
    let capacity = if status == HCALL_OUT_OF_BOUNDS {
        if written <= FIRST_IMPORT_CAPACITY || written > TX_EXECUTION_INPUT_CAPACITY {
            return Err("import_tx: invalid required size\n");
        }
        let required = written;
        (status, written) = invoke(required);
        if status == HCALL_OK && written != required {
            return Err("import_tx: payload size changed during claim\n");
        }
        required
    } else {
        FIRST_IMPORT_CAPACITY
    };
    match status {
        HCALL_OK => {}
        HCALL_NOT_FOUND => return Err("import_tx: no host payload\n"),
        HCALL_CONFLICT => return Err("import_tx: already claimed\n"),
        HCALL_OUT_OF_BOUNDS => return Err("import_tx: payload exceeds window\n"),
        HCALL_INVALID_ARGUMENT => return Err("import_tx: invalid window args\n"),
        _ => return Err("import_tx: unexpected status\n"),
    }
    if written == 0 || written > capacity {
        return Err("import_tx: bad written size\n");
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_window_negotiation_uses_one_page_or_one_bounded_retry() {
        for length in [
            1,
            FIRST_IMPORT_CAPACITY,
            FIRST_IMPORT_CAPACITY + 1,
            TX_EXECUTION_INPUT_CAPACITY,
        ] {
            let mut capacities = std::vec::Vec::new();
            let mut consumed = false;
            let claimed = claim_with_bounded_window(|capacity| {
                capacities.push(capacity);
                assert!(!consumed, "an unsuccessful size query must not consume import");
                if capacity < length {
                    (HCALL_OUT_OF_BOUNDS, length)
                } else {
                    consumed = true;
                    (HCALL_OK, length)
                }
            });
            assert_eq!(claimed, Ok(length));
            assert!(consumed);
            if length <= FIRST_IMPORT_CAPACITY {
                assert_eq!(capacities, [FIRST_IMPORT_CAPACITY]);
            } else {
                assert_eq!(capacities, [FIRST_IMPORT_CAPACITY, length]);
            }
        }
        for response in [
            (HCALL_OK, 0),
            (HCALL_OK, FIRST_IMPORT_CAPACITY + 1),
            (HCALL_OUT_OF_BOUNDS, 0),
            (HCALL_OUT_OF_BOUNDS, FIRST_IMPORT_CAPACITY),
            (HCALL_OUT_OF_BOUNDS, TX_EXECUTION_INPUT_CAPACITY + 1),
            (HCALL_NOT_FOUND, 0),
            (HCALL_CONFLICT, 0),
            (HCALL_INVALID_ARGUMENT, 0),
            (u32::MAX, 0),
        ] {
            let mut calls = 0;
            assert!(
                claim_with_bounded_window(|_| {
                    calls += 1;
                    response
                })
                .is_err()
            );
            assert_eq!(calls, 1, "invalid requirement/status must not retry");
        }
        let required = FIRST_IMPORT_CAPACITY + 1;
        for response in [
            (HCALL_OK, 0),
            (HCALL_OK, required - 1),
            (HCALL_OK, required + 1),
            (HCALL_OUT_OF_BOUNDS, required + 1),
            (HCALL_CONFLICT, 0),
            (HCALL_NOT_FOUND, 0),
            (HCALL_INVALID_ARGUMENT, 0),
            (u32::MAX, 0),
        ] {
            let mut calls = 0;
            assert!(
                claim_with_bounded_window(|capacity| {
                    calls += 1;
                    if calls == 1 {
                        assert_eq!(capacity, FIRST_IMPORT_CAPACITY);
                        (HCALL_OUT_OF_BOUNDS, required)
                    } else {
                        assert_eq!(calls, 2);
                        assert_eq!(capacity, required);
                        response
                    }
                })
                .is_err()
            );
            assert_eq!(calls, 2, "an unstable or failed retry must stop");
        }
    }
}

const _: () = assert!(TX_EXECUTION_INPUT_VA == gkostd::mm::guest::TX_INPUT_ADDRESS);
const _: () = assert!(TX_EXECUTION_INPUT_CAPACITY == gkostd::mm::guest::TX_INPUT_CAPACITY);

fn halt(msg: &'static str) -> ! {
    gate_error::terminate_internal(IMPORT_TX_EXIT, msg)
}
