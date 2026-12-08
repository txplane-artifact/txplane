#![no_std]
#![no_main]

mod kernel_governance {
    use txplane_runtime::governance::{self, Update};

    /// Schedule the FUNCTION update described by the readonly proposal object.
    #[txplane_runtime::entry(module = kernel_governance)]
    pub fn extend_function_module() {
        governance::schedule(Update::FunctionModule);
    }

    /// Schedule the SECURITY update described by the readonly proposal object.
    #[txplane_runtime::entry(module = kernel_governance)]
    pub fn extend_security_module() {
        governance::schedule(Update::SecurityModule);
    }

    /// Schedule the kernel release described by the readonly proposal object.
    #[txplane_runtime::entry(module = kernel_governance)]
    pub fn update_kernel() {
        governance::schedule(Update::KernelRelease);
    }

    // Object slots are not ordinary ABI parameters. This SDK adapter binds
    // artifact/config/capability/proposal VIEWs for the duration of each entry.
    txplane_runtime::txplane_domain_entry!(
        module = "kernel_governance",
        entries {
            0 => extend_function_module { with: governance::with_object_inputs },
            1 => extend_security_module { with: governance::with_object_inputs },
            2 => update_kernel { with: governance::with_object_inputs },
        }
    );
}
