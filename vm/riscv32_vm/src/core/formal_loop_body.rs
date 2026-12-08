//! One formal instruction pipeline, expanded into continuous and resumable entries.
//!
//! Keep the production entry's original signature and register-local counter.
//! Only the resumable entry owns an exit-report guard; both execute this exact
//! fetch, authorization, Gas, instruction, observer and retirement sequence.
macro_rules! formal_loop_body {
    ($vm:ident, $max_steps:ident, $quiet:ident, $on_step:ident,
     $perf:expr, $quiet_entry:expr, $security_binding:expr,
     $counter:expr, [$($counter_init:tt)*], $yielding:expr) => {{
        #[cfg(feature = "workload-measurement")]
        let mut execution_phase = super::workload_stage::ExecutionPhase::start();
        #[cfg(feature = "workload-measurement")]
        let track_callers = $vm.begin_caller_context(&execution_phase)?;
        if !$quiet_entry {
            $vm.instruction_executor.ensure_execution_ready()?;
            if $vm.state.execution_stopped() {
                return Ok(());
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut flow_profile =
            super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::SoftwareLoop);
        $($counter_init)*
        let initial_mem_len = $vm.state.memory.logical_len();
        // Compare against the next existing progress boundary instead of doing
        // modulo operations per instruction. u64 covers the final u32 step.
        let progress_interval: u64 = if $max_steps <= 20_000_000 {
            10_000
        } else {
            1_000_000
        };
        let mut next_progress_step = progress_interval;
        let mut bound_kernel_page: Option<(u32, u64, bool, bool)> = None;
        #[cfg(feature = "test-support")]
        let observe_security_binding = std::env::var_os("TXPLANE_SECURITY_BINDING_DIAGNOSTIC").is_some();

        if !$quiet_entry && !$vm.state.preserve_guest_sp {
            // Pre-bootstrap fallback for callers preparing a formal kernel image.
            let stack_pointer = 0x8000000;
            $vm.state.set_register(2, stack_pointer);
            if !$quiet {
                println!("Initialized stack pointer to 0x{:08X}", stack_pointer);
            }
        } else if !$quiet {
            // println!("TxPlane boot owns the initial stack pointer");
        }
        if !$quiet {
            // println!("Starting execution at PC=0x{:08X}", $vm.state.pc);
        }

        while $counter < $max_steps {
            // Only the resumable instantiation observes validated handoffs.
            #[cfg(feature = "e07-execution-boundaries")]
            if $yielding && $vm.instruction_executor.has_execution_boundary() {
                break;
            }
            if $vm.state.execution_stopped() {
                break;
            }

            #[cfg(feature = "transaction-breakdown")]
            $vm.observe_breakdown_pc();
            #[cfg(feature = "workload-measurement")]
            if let Some(phase) = execution_phase.as_mut() {
                if phase.observes_context() || track_callers {
                    phase.switch_to_identity($vm.observed_execution_identity(track_callers));
                } else {
                    phase.switch_to($vm.execution_phase());
                }
            }

            if !$quiet_entry {
                $on_step($vm.state.pc)?;
            }

            let prepared_fetch = if $vm.state.requires_host_memory_routing() {
                if $vm
                    .instruction_executor
                    .prepare_instruction_fetch_active(&mut $vm.state)?
                {
                    #[cfg(feature = "workload-measurement")]
                    $vm.invalidate_caller_context();
                    bound_kernel_page = None;
                    continue;
                }
                None
            } else {
                match $vm
                    .instruction_executor
                    .prepare_software_instruction_fetch_active(&mut $vm.state)?
                {
                    Some(prepared) => Some(prepared),
                    None => {
                        #[cfg(feature = "workload-measurement")]
                        $vm.invalidate_caller_context();
                        bound_kernel_page = None;
                        continue;
                    }
                }
            };
            // This scope is intentionally shorter than a transaction and is
            // released before every SYSTEM/ECALL instruction below.
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            let mut instruction_scope = $vm.state.begin_host_instruction_scope()?;

            // Check if PC is out of bounds (or halt sentinel on a full 4 GiB map).
            let pc = $vm.state.pc;
            let mem_len = if $quiet_entry {
                initial_mem_len
            } else {
                $vm.state.memory.logical_len()
            };
            if pc as usize >= mem_len || pc == u32::MAX && mem_len > u32::MAX as usize {
                break;
            }

            // Fetch instruction from memory
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            let fetched = if let Some(prepared) = prepared_fetch {
                $vm.fetch_prepared_software_instruction_after_gate(prepared)
                    .map_err(AccessFault::from_legacy)
            } else if let Some(scope) = instruction_scope.as_ref() {
                $vm.fetch_instruction_after_gate_bound(scope)
            } else {
                $vm.fetch_instruction_after_gate()
            };
            #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
            let fetched = $vm.fetch_prepared_software_instruction_after_gate(
                prepared_fetch.expect("Software-MMU fetch preparation returns a token"),
            );
            let (instruction, is_compressed) = match fetched {
                Ok(result) => result,
                Err(e) => {
                    #[cfg(feature = "workload-measurement")]
                    $vm.invalidate_caller_context();
                    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
                    drop(instruction_scope);
                    if $vm
                        .instruction_executor
                        .handle_instruction_fetch_error(&mut $vm.state, e)?
                    {
                        bound_kernel_page = None;
                        continue;
                    }
                    unreachable!("formal fetch errors are handled above");
                }
            };
            if instruction == 0 && !$vm.instruction_executor.call_gate_enabled() {
                break;
            }

            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            if instruction & 0x7F == 0x73 {
                drop(instruction_scope.take());
            }

            // The run entry already owns and revalidated the Host thread lease.
            // Use the active form just as the $quiet generic loop does: the
            // public single-step entry would try to revalidate while this
            // instruction scope legitimately holds the mapping read lease.
            // SYSTEM dropped that scope above before its CallGate/HCALL path.
            #[cfg(feature = "test-support")]
            if !$quiet_entry {
                { $vm.state.apply_kernel_state_fault()?; $vm.state.observe_kernel_watchpoint(); }
            }

            let opcode = instruction & 0x7f;
            // Invalidate conservatively on every SYSTEM instruction, even if the return PC is on the same page.
            if opcode == 0x73 {
                bound_kernel_page = None;
            }
            let ordinary = matches!(opcode, 0x37 | 0x17 | 0x03 | 0x23 | 0x13 | 0x33 | 0x0f);
            let (bound_kernel_sequential, bound_module_local) = if $security_binding
                && !is_compressed
                && (ordinary || matches!(opcode, 0x63 | 0x6f))
                && $vm.state.private_state().is_some_and(|private| {
                    private.mode() == super::call_gate::ExecutionMode::Kernel
                }) {
                let page = pc & !4095;
                let revision = $vm.state.memory_views.access_revision();
                if !bound_kernel_page.is_some_and(|(old, rev, _, _)| old == page && rev == revision)
                {
                    bound_kernel_page = Some((
                        page,
                        revision,
                        $vm.state.kernel_cfi_page_is_bound(page),
                        $vm.state.module_cfi_page_is_bound(page),
                    ));
                    #[cfg(feature = "test-support")]
                    if observe_security_binding {
                        $vm.state.observe(super::test_support::TxPlaneObservationKind::KernelCfiPageBindingChecked,
                            None, Some(u32::from(bound_kernel_page.unwrap().2)));
                        $vm.state.observe(super::test_support::TxPlaneObservationKind::ModuleCfiPageBindingChecked,
                            None, Some(u32::from(bound_kernel_page.unwrap().3)));
                    }
                }
                bound_kernel_page.map_or((false, false), |(_, _, kernel, module)| {
                    (kernel && ordinary && (pc & 4095) < 4092, module)
                })
            } else {
                (false, false)
            };

            #[cfg(feature = "workload-measurement")]
            let caller_step =
                track_callers.then(|| $vm.caller_before_instruction(instruction, is_compressed));
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            let execution = if let Some(scope) = instruction_scope.as_ref() {
                $vm.instruction_executor
                    .execute_instruction_bound_host::<$perf>(
                        instruction,
                        &mut $vm.state,
                        &mut $vm.metrics,
                        is_compressed,
                        scope,
                    )
            } else {
                $vm.instruction_executor
                    .execute_fetched_instruction_active::<$perf>(
                        instruction,
                        &mut $vm.state,
                        &mut $vm.metrics,
                        is_compressed,
                        bound_kernel_sequential,
                        bound_module_local,
                    )
            };
            #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
            let execution = $vm
                .instruction_executor
                .execute_fetched_instruction_active::<$perf>(
                    instruction,
                    &mut $vm.state,
                    &mut $vm.metrics,
                    is_compressed,
                    bound_kernel_sequential,
                    bound_module_local,
                );
            #[cfg(feature = "workload-measurement")]
            if let Some(step) = caller_step {
                $vm.caller_after_instruction(step, execution.is_ok(), instruction);
            }
            if let Err(error) = execution {
                #[cfg(feature = "workload-measurement")]
                drop(execution_phase);
                return Err(with_pc_context(
                    error,
                    if $quiet_entry { pc } else { $vm.state.pc },
                ));
            }

            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::SoftwareRetiredSteps,
            );
            $counter += 1;

            if !$quiet_entry && !$quiet && u64::from($counter) == next_progress_step {
                if $max_steps <= 20_000_000 {
                    println!(
                        "Step {}: PC=0x{:08X}, Instructions={}, Cycles={}",
                        $counter,
                        $vm.state.pc,
                        $vm.metrics.performance.base.instructions_executed,
                        $vm.metrics.performance.base.cycles_used
                    );
                } else {
                    println!(
                        "Step {}: PC=0x{:08X}, Instructions={}",
                        $counter,
                        $vm.state.pc,
                        $vm.metrics.performance.base.instructions_executed
                    );
                }
                next_progress_step += progress_interval;
            }
        }

        #[cfg(feature = "workload-measurement")]
        drop(execution_phase);
        // Warn if execution stopped due to step limit
        if $counter >= $max_steps && (!$quiet_entry || $vm.state.exit_code.is_none()) {
            eprintln!(
                "Warning: Execution stopped at step limit ({} steps). Program may not have completed.",
                $max_steps
            );
        }

        // Calculate final metrics (skip for performance VM)
        if !$quiet_entry {
            $vm.metrics.calculate_instruction_throughput();
        }

        #[cfg(feature = "mmu-flow-profile")]
        flow_profile.finish(true);
        Ok(())
    }};
}
