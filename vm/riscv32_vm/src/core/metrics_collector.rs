//! Metrics Collector Module
//!
//! Unified metrics collection for all VM implementations

/// Base metrics that all VMs should collect
#[derive(Debug, Clone, Default)]
pub struct BaseMetrics {
    /// Instructions executed
    pub instructions_executed: u64,
    /// Cycles used
    pub cycles_used: u64,
    /// Memory accesses
    pub memory_accesses: u64,
    /// Execution time in milliseconds
    pub execution_time_ms: u64,
}

/// Performance-specific metrics
#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // Fields are part of the public API
pub struct PerformanceMetrics {
    /// Base metrics
    pub base: BaseMetrics,
    /// Cache hits
    pub cache_hits: u64,
    /// Cache misses
    pub cache_misses: u64,
    /// Branch prediction accuracy
    pub branch_prediction_accuracy: f64,
    /// Instruction throughput (instructions per cycle)
    pub instruction_throughput: f64,
}

/// Compliance-specific metrics
#[derive(Debug, Clone, Default)]
pub struct ComplianceMetrics {
    /// Base metrics
    pub base: BaseMetrics,
    /// Compliance violations
    pub compliance_violations: u64,
    /// Specification coverage
    pub spec_coverage: f64,
    /// Error detection rate
    #[allow(dead_code)] // Field is part of the public API, used by compliance VM
    pub error_detection_rate: f64,
}

/// Development-specific metrics
#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // Fields are part of the public API
pub struct DevelopmentMetrics {
    /// Base metrics
    pub base: BaseMetrics,
    /// Debug events
    pub debug_events: u64,
    /// Breakpoint hits
    pub breakpoint_hits: u64,
    /// Log entries
    pub log_entries: u64,
    /// Trace entries
    pub trace_entries: u64,
}

/// Extensible-specific metrics
#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // Fields are part of the public API
pub struct ExtensibleMetrics {
    /// Base metrics
    pub base: BaseMetrics,
    /// Extension calls
    pub extension_calls: u64,
    /// Custom instructions executed
    pub custom_instructions: u64,
    /// Plugin load time
    pub plugin_load_time_ms: u64,
}

/// Unified metrics collector
#[allow(dead_code)] // Fields and methods are part of the public API
pub struct MetricsCollector {
    /// Performance metrics
    pub performance: PerformanceMetrics,
    /// Compliance metrics
    pub compliance: ComplianceMetrics,
    /// Development metrics
    pub development: DevelopmentMetrics,
    /// Extensible metrics
    pub extensible: ExtensibleMetrics,
}

#[allow(dead_code)] // Methods are part of the public API and may be used by different VM types
impl MetricsCollector {
    /// Create a new metrics collector
    pub fn new() -> Self {
        Self {
            performance: PerformanceMetrics::default(),
            compliance: ComplianceMetrics::default(),
            development: DevelopmentMetrics::default(),
            extensible: ExtensibleMetrics::default(),
        }
    }

    /// Record instruction + cycle for the performance counter only (hot path).
    #[inline(always)]
    pub fn record_perf_step(&mut self) {
        self.performance.base.instructions_executed += 1;
        self.performance.base.cycles_used += 1;
    }

    /// Commit a bounded batch of already executed performance-path steps.
    /// HostLoop uses this only between observation boundaries; individual
    /// instruction semantics and gas charging remain eager.
    #[inline(always)]
    pub fn record_perf_steps(&mut self, steps: u64) {
        self.performance.base.instructions_executed += steps;
        self.performance.base.cycles_used += steps;
    }

    /// Record one retired instruction and one cycle across every metrics view.
    #[inline(always)]
    pub fn record_step(&mut self) {
        self.performance.base.instructions_executed += 1;
        self.performance.base.cycles_used += 1;
        self.compliance.base.instructions_executed += 1;
        self.compliance.base.cycles_used += 1;
        self.development.base.instructions_executed += 1;
        self.development.base.cycles_used += 1;
        self.extensible.base.instructions_executed += 1;
        self.extensible.base.cycles_used += 1;
    }

    /// Commit a bounded batch of compliance-path steps after an ordinary Host
    /// instruction segment. No Guest instruction can observe these host-side
    /// aggregates before the segment reaches an explicit flush boundary.
    #[inline(always)]
    pub fn record_steps(&mut self, steps: u64) {
        self.performance.base.instructions_executed += steps;
        self.performance.base.cycles_used += steps;
        self.compliance.base.instructions_executed += steps;
        self.compliance.base.cycles_used += steps;
        self.development.base.instructions_executed += steps;
        self.development.base.cycles_used += steps;
        self.extensible.base.instructions_executed += steps;
        self.extensible.base.cycles_used += steps;
    }

    /// Record instruction execution
    #[inline(always)]
    pub fn record_instruction(&mut self) {
        self.performance.base.instructions_executed += 1;
        self.compliance.base.instructions_executed += 1;
        self.development.base.instructions_executed += 1;
        self.extensible.base.instructions_executed += 1;
    }

    /// Record cycle usage
    #[inline(always)]
    pub fn record_cycle(&mut self) {
        self.performance.base.cycles_used += 1;
        self.compliance.base.cycles_used += 1;
        self.development.base.cycles_used += 1;
        self.extensible.base.cycles_used += 1;
    }

    /// Record memory access
    #[inline(always)]
    pub fn record_memory_access(&mut self) {
        self.performance.base.memory_accesses += 1;
        self.compliance.base.memory_accesses += 1;
        self.development.base.memory_accesses += 1;
        self.extensible.base.memory_accesses += 1;
    }

    /// Record cache hit
    pub fn record_cache_hit(&mut self) {
        self.performance.cache_hits += 1;
    }

    /// Record cache miss
    pub fn record_cache_miss(&mut self) {
        self.performance.cache_misses += 1;
    }

    /// Record compliance violation
    pub fn record_compliance_violation(&mut self) {
        self.compliance.compliance_violations += 1;
    }

    /// Record debug event
    pub fn record_debug_event(&mut self) {
        self.development.debug_events += 1;
    }

    /// Record breakpoint hit
    pub fn record_breakpoint_hit(&mut self) {
        self.development.breakpoint_hits += 1;
    }

    /// Record log entry
    pub fn record_log_entry(&mut self) {
        self.development.log_entries += 1;
    }

    /// Record trace entry
    pub fn record_trace_entry(&mut self) {
        self.development.trace_entries += 1;
    }

    /// Record extension call
    pub fn record_extension_call(&mut self) {
        self.extensible.extension_calls += 1;
    }

    /// Record custom instruction
    pub fn record_custom_instruction(&mut self) {
        self.extensible.custom_instructions += 1;
    }

    /// Set execution time
    pub fn set_execution_time(&mut self, time_ms: u64) {
        self.performance.base.execution_time_ms = time_ms;
        self.compliance.base.execution_time_ms = time_ms;
        self.development.base.execution_time_ms = time_ms;
        self.extensible.base.execution_time_ms = time_ms;
    }

    /// Calculate instruction throughput
    pub fn calculate_instruction_throughput(&mut self) {
        if self.performance.base.cycles_used > 0 {
            self.performance.instruction_throughput = self.performance.base.instructions_executed
                as f64
                / self.performance.base.cycles_used as f64;
        }
    }

    /// Calculate branch prediction accuracy
    pub fn calculate_branch_prediction_accuracy(
        &mut self,
        correct_predictions: u64,
        total_predictions: u64,
    ) {
        if total_predictions > 0 {
            self.performance.branch_prediction_accuracy =
                correct_predictions as f64 / total_predictions as f64;
        }
    }

    /// Get performance summary
    pub fn get_performance_summary(&self) -> String {
        format!(
            "VM execution completed:\n  Total steps: {}\n  Instructions executed: {}\n  Cycles used: {}\n  Memory accesses: {}\n  Final PC: 0x{:08X}",
            self.performance.base.instructions_executed,
            self.performance.base.instructions_executed,
            self.performance.base.cycles_used,
            self.performance.base.memory_accesses,
            0 // This should be passed from the VM state
        )
    }

    /// Get compliance summary
    pub fn get_compliance_summary(&self) -> String {
        format!(
            "Compliance metrics:\n  Instructions executed: {}\n  Compliance violations: {}\n  Spec coverage: {:.2}%",
            self.compliance.base.instructions_executed,
            self.compliance.compliance_violations,
            self.compliance.spec_coverage
        )
    }

    /// Get development summary
    pub fn get_development_summary(&self) -> String {
        format!(
            "Development metrics:\n  Instructions executed: {}\n  Debug events: {}\n  Breakpoint hits: {}\n  Log entries: {}\n  Trace entries: {}",
            self.development.base.instructions_executed,
            self.development.debug_events,
            self.development.breakpoint_hits,
            self.development.log_entries,
            self.development.trace_entries
        )
    }

    /// Get extensible summary
    pub fn get_extensible_summary(&self) -> String {
        format!(
            "Extensible metrics:\n  Instructions executed: {}\n  Extension calls: {}\n  Custom instructions: {}\n  Plugin load time: {}ms",
            self.extensible.base.instructions_executed,
            self.extensible.extension_calls,
            self.extensible.custom_instructions,
            self.extensible.plugin_load_time_ms
        )
    }
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self::new()
    }
}
