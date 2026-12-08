//! What one operation costs, according to a table that cannot change mid-transaction.
//!
//! The numbers themselves are placeholders: nothing in the design documents fixes
//! them, and a real schedule has to come from measurement. What is *not* a
//! placeholder is the shape — a price per decoded instruction, a separate service
//! price per HCALL operation, and arithmetic that refuses to wrap.

use txplane_abi::suite::stable_v1::hcall::{HCALL_CONTEXT, HcallFamily, hcall_family};

/// The price of one operation, as the frozen schedule computed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GasCost {
    Exact(u64),
    /// The fee formula overflowed.
    ///
    /// Deliberately not a very large number: a price that cannot be represented
    /// cannot be paid at *any* balance, while `u64::MAX` would be payable by a
    /// transaction that happened to hold exactly that. §10.5 asks for fee-computation
    /// overflow to be covered, and this is what stops it from becoming a wrapped
    /// small price.
    Unaffordable,
}

impl GasCost {
    /// Add two prices, keeping overflow unaffordable rather than wrapping.
    #[must_use]
    pub fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Exact(left), Self::Exact(right)) => match left.checked_add(right) {
                Some(total) => Self::Exact(total),
                None => Self::Unaffordable,
            },
            _ => Self::Unaffordable,
        }
    }

    /// Price `units` of something that costs `each`.
    #[must_use]
    pub fn per_unit(each: u32, units: u64) -> Self {
        match u64::from(each).checked_mul(units) {
            Some(total) => Self::Exact(total),
            None => Self::Unaffordable,
        }
    }
}

/// A charge the transaction could not pay: what was asked, and what it had.
///
/// Carries the balance *before* zeroing, because that is the only interesting number
/// — after §7.2's forfeiture the balance is always zero, which says nothing about how
/// close the transaction came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GasExhausted {
    pub price: GasCost,
    pub balance: u64,
}

impl GasExhausted {
    /// The diagnostic a host reports, tagged with the class §7.2 requires.
    #[must_use]
    pub fn into_error(self, what: &str) -> String {
        match self.price {
            GasCost::Exact(price) => super::exit_status::out_of_gas_error(format!(
                "{what} costs {price}, {} left",
                self.balance
            )),
            GasCost::Unaffordable => super::exit_status::out_of_gas_error(format!(
                "the fee formula for {what} overflowed, so no balance can pay it ({} left)",
                self.balance
            )),
        }
    }
}

/// A frozen fee table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GasScheduleV1 {
    /// Distinguishes one frozen table from the next, so a report can say which
    /// prices produced a `gas_left`.
    pub version: u32,
    /// Every executed instruction, whatever it is.
    pub instruction: u32,
    /// Added for RV32M multiply and divide, which are the interpreter's most
    /// expensive arithmetic.
    pub multiply_divide: u32,
    /// Added for a load or a store, which walk the view table.
    pub memory_access: u32,
    /// Service price of installing a user context.
    pub hcall_context: u32,
    /// Service price of a memory operation.
    pub hcall_memory: u32,
    /// Service price of a ledger operation (state and effect families).
    pub hcall_ledger: u32,
    /// Service price of a native compute operation, before the per-byte term.
    pub hcall_compute: u32,
    /// Added per 4-byte word of an HCALL's top-level buffers, which is what the gate
    /// actually copies and validates.
    ///
    /// This is also what keeps `HCALL_MEMORY_BATCH` from being a flat-rate way to buy
    /// an unbounded amount of view-table work: a batch's operation array lives inside
    /// that same input buffer, so a longer batch is a longer buffer and costs more,
    /// without the gate having to read an operation count it has not validated yet.
    pub buffer_word: u32,
}

/// Compact instruction class carried by a decoded Host basic-block entry.
/// It is a pricing fact only: charging remains eager and authoritative in the
/// CallGate for every attempted instruction.
#[cfg(any(
    test,
    all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstructionGasClass {
    Base,
    Memory,
    MultiplyDivide,
}

/// The schedule this build prices transactions with.
pub const TXPLANE_GAS_SCHEDULE_V1: GasScheduleV1 = GasScheduleV1 {
    version: 1,
    instruction: 1,
    multiply_divide: 3,
    memory_access: 2,
    hcall_context: 64,
    hcall_memory: 128,
    hcall_ledger: 256,
    hcall_compute: 512,
    buffer_word: 1,
};

impl GasScheduleV1 {
    /// Price a decoded instruction.
    ///
    /// A price per instruction *class* rather than a flat one, because that is what
    /// §4.2's `instruction_cost(decoded_instruction)` is: a function of the
    /// instruction. An unsupported encoding still costs the base price — the guest
    /// spent an instruction attempting it, and the trap that follows is how that
    /// attempt ended.
    #[must_use]
    pub fn instruction_cost(&self, instruction: u32, is_compressed: bool) -> GasCost {
        let base = GasCost::Exact(u64::from(self.instruction));
        if is_compressed {
            return base;
        }
        let opcode = instruction & 0x7F;
        let extra = match opcode {
            // RV32M shares OP with the base integer ops; funct7 = 1 selects it.
            0x33 if (instruction >> 25) & 0x7F == 1 => self.multiply_divide,
            0x03 | 0x23 => self.memory_access,
            _ => 0,
        };
        base.add(GasCost::Exact(u64::from(extra)))
    }

    #[must_use]
    pub fn instruction_cost_u64(&self, instruction: u32, is_compressed: bool) -> u64 {
        let mut cost = u64::from(self.instruction);
        if !is_compressed {
            let opcode = instruction & 0x7F;
            cost += u64::from(match opcode {
                0x33 if (instruction >> 25) & 0x7F == 1 => self.multiply_divide,
                0x03 | 0x23 => self.memory_access,
                _ => 0,
            });
        }
        cost
    }

    /// Price a class decoded together with the instruction cache entry. This
    /// must remain exactly equivalent to `instruction_cost_u64`; it only avoids
    /// decoding opcode/funct7 again on a cache hit.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn instruction_class_cost_u64(&self, class: InstructionGasClass) -> u64 {
        u64::from(self.instruction)
            + u64::from(match class {
                InstructionGasClass::Base => 0,
                InstructionGasClass::Memory => self.memory_access,
                InstructionGasClass::MultiplyDivide => self.multiply_divide,
            })
    }

    /// Select an instruction price directly from the build's frozen V1 table.
    /// Host cached execution uses this form after decoding the class so LLVM
    /// can fold the table fields and addition into one compact class mapping.
    /// The ordinary Software path keeps decoding the original instruction and
    /// both paths still charge the returned price eagerly per instruction.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[must_use]
    #[inline(always)]
    pub(crate) const fn frozen_v1_instruction_class_cost_u64(class: InstructionGasClass) -> u64 {
        match class {
            InstructionGasClass::Base => TXPLANE_GAS_SCHEDULE_V1.instruction as u64,
            InstructionGasClass::Memory => {
                TXPLANE_GAS_SCHEDULE_V1.instruction as u64
                    + TXPLANE_GAS_SCHEDULE_V1.memory_access as u64
            }
            InstructionGasClass::MultiplyDivide => {
                TXPLANE_GAS_SCHEDULE_V1.instruction as u64
                    + TXPLANE_GAS_SCHEDULE_V1.multiply_divide as u64
            }
        }
    }

    /// Price an HCALL's service, given the top-level buffers the gate validated.
    ///
    /// Every registered operation has a price here (§11), and each family's base
    /// price reflects roughly what the host does: installing a context touches
    /// interpreter state, a memory operation rewrites the view table, a ledger
    /// operation crosses into the chain.
    #[must_use]
    pub fn hcall_cost(&self, call_id: u32, input_len: u32, output_capacity: u32) -> GasCost {
        let base = match call_id {
            HCALL_CONTEXT => self.hcall_context,
            _ => match hcall_family(call_id) {
                HcallFamily::Memory => self.hcall_memory,
                HcallFamily::State | HcallFamily::Effect => self.hcall_ledger,
                HcallFamily::Compute | HcallFamily::Semantic => self.hcall_compute,
                // The context family beyond HCALL_CONTEXT itself, and anything the
                // gate admitted that this table does not name: priced as a context
                // operation rather than free, so an unpriced operation cannot be
                // cheaper than a priced one.
                HcallFamily::Context | HcallFamily::Unknown => self.hcall_context,
            },
        };

        // The buffers are what the gate copies and checks, so they are what the
        // service price scales with. Rounded up: a partial word still costs a word.
        let words = u64::from(input_len.div_ceil(4)) + u64::from(output_capacity.div_ceil(4));
        GasCost::Exact(u64::from(base)).add(GasCost::per_unit(self.buffer_word, words))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use txplane_abi::suite::stable_v1::hcall::{
        HCALL_COMPUTE_SHA256, HCALL_EFFECT_STAGE, HCALL_MEMORY_ALLOC_ZERO, HCALL_MEMORY_BATCH,
        HCALL_STATE_IMPORT_TX,
    };

    const SCHEDULE: GasScheduleV1 = TXPLANE_GAS_SCHEDULE_V1;

    /// `instruction_cost` is a function of the instruction, not a constant: that is
    /// what §4.2 asks for, and a flat price would make the distinction untestable.
    #[test]
    fn the_price_depends_on_what_the_instruction_is() {
        // addi x1, x0, 1 — plain arithmetic pays the base price.
        let addi = 0x0010_0093;
        assert_eq!(
            SCHEDULE.instruction_cost(addi, false),
            GasCost::Exact(u64::from(SCHEDULE.instruction))
        );

        // mul x1, x1, x1 — OP with funct7 = 1 is RV32M.
        let mul = 0x0210_80B3;
        assert_eq!(
            SCHEDULE.instruction_cost(mul, false),
            GasCost::Exact(u64::from(SCHEDULE.instruction + SCHEDULE.multiply_divide))
        );

        // add x1, x1, x1 — same opcode, funct7 = 0, so it is *not* the M price.
        let add = 0x0010_80B3;
        assert_eq!(
            SCHEDULE.instruction_cost(add, false),
            GasCost::Exact(u64::from(SCHEDULE.instruction))
        );

        // lw x1, 0(x2) and sw x1, 0(x2) walk the view table.
        for encoding in [0x0001_2083u32, 0x0011_2023] {
            assert_eq!(
                SCHEDULE.instruction_cost(encoding, false),
                GasCost::Exact(u64::from(SCHEDULE.instruction + SCHEDULE.memory_access)),
                "0x{encoding:08X} is a memory access"
            );
        }
    }

    #[test]
    fn decoded_instruction_classes_preserve_eager_instruction_prices() {
        for (instruction, class) in [
            (0x0010_0093u32, InstructionGasClass::Base),
            (0x0010_80b3, InstructionGasClass::Base),
            (0x0210_80b3, InstructionGasClass::MultiplyDivide),
            (0x0001_2083, InstructionGasClass::Memory),
            (0x0011_2023, InstructionGasClass::Memory),
        ] {
            assert_eq!(
                SCHEDULE.instruction_class_cost_u64(class),
                SCHEDULE.instruction_cost_u64(instruction, false),
                "prepared class changed the price of {instruction:#010x}",
            );
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            assert_eq!(
                GasScheduleV1::frozen_v1_instruction_class_cost_u64(class),
                SCHEDULE.instruction_cost_u64(instruction, false),
                "frozen Host mapping changed the price of {instruction:#010x}",
            );
        }
        assert_eq!(
            SCHEDULE.instruction_class_cost_u64(InstructionGasClass::Base),
            SCHEDULE.instruction_cost_u64(0, true),
        );
    }

    /// Every family a registered operation can belong to has a price, and none of
    /// them is zero: an operation the host performs is never free.
    #[test]
    fn every_hcall_family_is_priced() {
        for call_id in [
            HCALL_CONTEXT,
            HCALL_MEMORY_ALLOC_ZERO,
            HCALL_MEMORY_BATCH,
            HCALL_STATE_IMPORT_TX,
            HCALL_EFFECT_STAGE,
            HCALL_COMPUTE_SHA256,
        ] {
            let GasCost::Exact(cost) = SCHEDULE.hcall_cost(call_id, 0, 0) else {
                panic!("0x{call_id:08X} priced as unaffordable with empty buffers");
            };
            assert!(cost > 0, "0x{call_id:08X} is free");
        }
    }

    /// The service price scales with the buffers the gate copies, rounding a partial
    /// word up: half a word of work is not free.
    #[test]
    fn the_service_price_covers_the_buffers() {
        let empty = SCHEDULE.hcall_cost(HCALL_COMPUTE_SHA256, 0, 0);
        let one_byte = SCHEDULE.hcall_cost(HCALL_COMPUTE_SHA256, 1, 0);
        let one_word = SCHEDULE.hcall_cost(HCALL_COMPUTE_SHA256, 4, 0);
        assert_eq!(one_byte, one_word, "a partial word costs a word");
        assert_eq!(
            one_word,
            empty.add(GasCost::Exact(u64::from(SCHEDULE.buffer_word)))
        );

        // Output capacity counts too: the gate validated it, and a handler may fill it.
        assert_eq!(
            SCHEDULE.hcall_cost(HCALL_COMPUTE_SHA256, 4, 4),
            empty.add(GasCost::Exact(u64::from(2 * SCHEDULE.buffer_word)))
        );
    }

    /// A longer batch costs more, because its operation array is part of the input
    /// buffer the price already scales with.
    #[test]
    fn a_longer_batch_costs_more_than_a_shorter_one() {
        let (GasCost::Exact(one), GasCost::Exact(many)) = (
            SCHEDULE.hcall_cost(HCALL_MEMORY_BATCH, 64, 64),
            SCHEDULE.hcall_cost(HCALL_MEMORY_BATCH, 64 + 16 * 32, 64),
        ) else {
            panic!("a batch with plausible buffers must have a price");
        };
        assert!(
            many > one,
            "a sixteen-operation batch must not cost what a one-operation batch costs"
        );
    }

    /// §10.5 asks for fee-computation overflow to be covered. The answer for the
    /// current formula is stronger than "handled": it cannot overflow at all.
    ///
    /// Both factors are `u32`-bounded — buffer lengths are guest registers, prices are
    /// table entries — so the largest product a `u64` has to hold is about `9.2e18`
    /// against a ceiling of `1.8e19`. The most extreme schedule and the most extreme
    /// buffers still produce an exact price. That is worth pinning: it is the reason
    /// the interpreter never has to decide what an unrepresentable instruction price
    /// means.
    #[test]
    fn the_fee_formula_cannot_overflow_for_any_guest_input() {
        let greedy = GasScheduleV1 {
            buffer_word: u32::MAX,
            hcall_compute: u32::MAX,
            ..SCHEDULE
        };
        assert!(
            matches!(
                greedy.hcall_cost(HCALL_COMPUTE_SHA256, u32::MAX, u32::MAX),
                GasCost::Exact(_)
            ),
            "the worst case a guest can ask for must still have an exact price"
        );
    }

    /// The sentinel exists for the combinators, which future per-object or per-page
    /// terms will compose. Overflow there must not wrap into a small price, and must
    /// not become `u64::MAX` either — that would be payable by a transaction holding
    /// exactly `u64::MAX`.
    #[test]
    fn a_composed_price_that_overflows_becomes_unaffordable() {
        assert_eq!(
            GasCost::Exact(u64::MAX).add(GasCost::Exact(1)),
            GasCost::Unaffordable
        );
        assert_eq!(GasCost::per_unit(u32::MAX, u64::MAX), GasCost::Unaffordable);
        assert_eq!(
            GasCost::Unaffordable.add(GasCost::Exact(0)),
            GasCost::Unaffordable,
            "an unaffordable price stays unaffordable however it is combined"
        );
    }
}
