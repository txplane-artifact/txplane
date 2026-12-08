// SPDX-License-Identifier: MPL-2.0

//! Trusted in-kernel module transfer primitives.

#[cfg(target_arch = "riscv32")]
#[unsafe(no_mangle)]
static mut MODULE_SAVED_SP: u32 = 0;

/// Geometry-checked capability for one Profile-sealed TCB module image.
///
/// The Kernel creates this value only after matching the loaded image against
/// the transaction's frozen Profile digest. gkOSTD additionally checks that
/// the entry lies in the admitted image and that the dedicated downward-growing
/// stack is aligned, non-empty, and disjoint from the image. Keeping the fields
/// private prevents business code from accidentally jumping to a naked address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedTcbModule {
    entry: u32,
    stack_top: u32,
}

impl SealedTcbModule {
    /// Builds a module capability after the caller has revalidated the sealed
    /// image identity against the active Profile.
    pub fn admit(entry: u32, image_start: u32, image_length: u32, stack_top: u32, stack_length: u32) -> Option<Self> {
        let image_end = image_start.checked_add(image_length)?;
        let stack_start = stack_top.checked_sub(stack_length)?;
        if image_length == 0
            || stack_length == 0
            || entry & 3 != 0
            || image_start & 3 != 0
            || image_end & 3 != 0
            || stack_top & 15 != 0
            || stack_start & 15 != 0
            || entry < image_start
            || entry >= image_end
            || stack_start < image_end && image_start < stack_top
        {
            return None;
        }
        Some(Self { entry, stack_top })
    }
}

/// Enters a policy/security module admitted as part of the Kernel TCB.
#[inline(never)]
pub fn enter(module: SealedTcbModule, ctx_ptr: u32, decision_ptr: u32, helper_table_ptr: u32) -> i32 {
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = (module, ctx_ptr, decision_ptr, helper_table_ptr);
        panic!("module entry is available only on the RV32 guest")
    }
    #[cfg(target_arch = "riscv32")]
    {
        let mut status: i32 = 0;
        let save_slot = core::ptr::addr_of_mut!(MODULE_SAVED_SP) as u32;
        // SAFETY: The gkOSTD caller has selected an admitted TCB module image and
        // its dedicated stack; this block owns the register-transfer ABI.
        unsafe {
            core::arch::asm!(
                ".option push",
                ".option norvc",
                "mv t0, {save}",
                "sw sp, 0(t0)",
                "mv sp, {stack}",
                "la ra, 1f",
                "jalr zero, t6, 0",
                "1:",
                "mv t0, {save}",
                "lw sp, 0(t0)",
                ".option pop",
                in("t6") module.entry,
                inlateout("a0") ctx_ptr => status,
                inlateout("a1") decision_ptr => _,
                inlateout("a2") helper_table_ptr => _,
                stack = in(reg) module.stack_top,
                save = in(reg) save_slot,
                out("ra") _, out("t0") _, out("t1") _, out("t2") _, out("t3") _,
                out("t4") _, out("t5") _, out("a3") _, out("a4") _, out("a5") _,
                out("a6") _, out("a7") _,
            );
        }
        status
    }
}

/// Enters a FUNCTION module and preserves both return registers.
#[inline(never)]
pub fn enter_function(
    module: SealedTcbModule,
    request_ptr: u32,
    request_len: u32,
    result_ptr: u32,
    result_capacity: u32,
) -> (u32, u32) {
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = (module, request_ptr, request_len, result_ptr, result_capacity);
        panic!("module entry is available only on the RV32 guest")
    }
    #[cfg(target_arch = "riscv32")]
    {
        let mut status = request_ptr;
        let mut detail = request_len;
        let mut output_ptr = result_ptr;
        let mut output_capacity = result_capacity;
        let save_slot = core::ptr::addr_of_mut!(MODULE_SAVED_SP) as u32;
        // SAFETY: Same admitted-TCB invariant as `enter`; this owns the FUNCTION
        // register ABI and restores the Kernel stack before returning.
        unsafe {
            core::arch::asm!(
                ".option push", ".option norvc",
                "mv t0, {save}", "sw sp, 0(t0)", "mv sp, {stack}",
                "la ra, 1f", "jalr zero, t6, 0", "1:",
                "mv t0, {save}", "lw sp, 0(t0)", ".option pop",
                in("t6") module.entry,
                inlateout("a0") status,
                inlateout("a1") detail,
                inlateout("a2") output_ptr,
                inlateout("a3") output_capacity,
                stack = in(reg) module.stack_top,
                save = in(reg) save_slot,
                out("ra") _, out("t0") _, out("t1") _, out("t2") _, out("t3") _,
                out("t4") _, out("t5") _, out("a4") _, out("a5") _, out("a6") _,
                out("a7") _,
            );
        }
        let _ = (output_ptr, output_capacity);
        (status, detail)
    }
}

/// Enters the legacy named policy-check module.
#[inline(never)]
pub fn enter_policy(module: SealedTcbModule, ctx_ptr: u32) -> i32 {
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = (module, ctx_ptr);
        panic!("module entry is available only on the RV32 guest")
    }
    #[cfg(target_arch = "riscv32")]
    {
        let mut status: i32 = 0;
        let save_slot = core::ptr::addr_of_mut!(MODULE_SAVED_SP) as u32;
        // SAFETY: The registry admitted the TCB policy image and stack.
        unsafe {
            core::arch::asm!(
                "mv t0, {save}", "sw sp, 0(t0)", "mv sp, {stack}",
                "mv a0, {ctx}", "mv t6, {entry}", "la ra, 1f",
                "jalr zero, t6, 0", "1:", "mv t0, {save}", "lw sp, 0(t0)",
                entry = in(reg) module.entry,
                ctx = in(reg) ctx_ptr,
                stack = in(reg) module.stack_top,
                save = in(reg) save_slot,
                lateout("a0") status,
                out("t0") _, out("t6") _,
            );
        }
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_tcb_module_rejects_entry_outside_image() {
        assert!(SealedTcbModule::admit(0x2000, 0x2100, 0x100, 0x4000, 0x400).is_none());
        assert!(SealedTcbModule::admit(0x2200, 0x2100, 0x100, 0x4000, 0x400).is_none());
    }

    #[test]
    fn sealed_tcb_module_rejects_overlapping_or_unaligned_stack() {
        assert!(SealedTcbModule::admit(0x2100, 0x2100, 0x100, 0x2280, 0x100).is_none());
        assert!(SealedTcbModule::admit(0x2100, 0x2100, 0x100, 0x4004, 0x400).is_none());
    }

    #[test]
    fn sealed_tcb_module_accepts_disjoint_geometry() {
        assert_eq!(
            SealedTcbModule::admit(0x2100, 0x2100, 0x100, 0x4000, 0x400),
            Some(SealedTcbModule {
                entry: 0x2100,
                stack_top: 0x4000,
            })
        );
    }
}
