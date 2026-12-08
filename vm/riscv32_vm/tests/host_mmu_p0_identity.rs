//! P0 admission evidence only; activation and transaction routing belong to P1.
use riscv32_vm::core::base_vm::BaseVMImpl;
use riscv32_vm::core::instruction_executor::ExecutionStrategy;
use riscv32_vm::core::memory_backend::MemoryBackendKind;

#[test]
fn p0_constructed_backend_matches_explicit_selection() {
    // Ordinary cargo test runs still exercise the compiled default. The P0
    // runner supplies an explicit selection in a separate process per group.
    let requested = MemoryBackendKind::from_environment().expect("admit selected backend");
    let mut vm = BaseVMImpl::try_new_with_memory_backend(
        "p0-identity".into(),
        "1".into(),
        "P0 backend admission probe".into(),
        ExecutionStrategy::ComplianceFocused,
        65536,
        requested,
    )
    .expect("construct selected backend without fallback");
    assert_eq!(vm.memory_backend_kind(), requested);
    println!(
        "P0_BACKEND_IDENTITY policy={} requested={} constructed={}",
        MemoryBackendKind::compiled_policy(),
        requested,
        vm.memory_backend_kind(),
    );
    // This probe intentionally does not claim a HostActive publication or a
    // retired instruction. Do not substitute it for real transaction evidence.
    vm.reclaim().expect("release probe resources");
}
