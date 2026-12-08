"""ENG-003 field ownership and implementation capabilities (not defaults)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Field:
    kind: str = "integer"
    minimum: int = 1
    maximum: int = 0xFFFFFFFF
    choices: tuple = ()
    symbol: str = ""
    component: str = "abi"
    local: bool = False
    optional: bool = False


FIELDS = {}


def fields(prefix, rows, **options):
    for name, symbol, maximum in rows:
        FIELDS[f"{prefix}.{name}"] = Field(symbol=symbol, maximum=maximum, **options)


fields("protocol.execution", [
    ("max_active_slots", "ACTIVE_SLOTS", 31),
    ("max_frame_history_rows", "FRAME_HISTORY_ROWS", 65),
    ("max_loaded_members", "LOADED_MEMBERS", 64),
    ("max_loaded_domains", "LOADED_DOMAINS", 64),
    ("max_external_entries", "EXTERNAL_ENTRIES", 64),
    ("max_call_bindings", "CALL_BINDINGS", 256),
    ("max_entry_security_bindings", "ENTRY_SECURITY_BINDINGS", 256),
])
fields("protocol.abi", [
    ("max_call_bytes", "CALL_BYTES", 16384),
    ("max_return_bytes", "RETURN_BYTES", 16384),
    ("max_positions_per_direction", "ABI_POSITIONS_PER_DIRECTION", 128),
    ("max_objects_per_direction", "OBJECT_POSITIONS_PER_DIRECTION", 64),
    ("max_copied_bytes_per_tx", "COPIED_BYTES_PER_TX", 1048576),
])
fields("protocol.materials", [
    ("max_profile_bytes", "PROFILE_BYTES", 32768),
    ("max_module_config_bytes", "MODULE_CONFIG_BYTES", 16384),
    ("max_execution_input_bytes", "EXECUTION_INPUT_BYTES", 524288),
    ("max_entry_metadata_bytes", "ENTRY_METADATA_BYTES", 262144),
    ("max_call_facts_bytes", "CALL_FACTS_BYTES", 32768),
    ("max_kcall_facts_bytes", "KCALL_FACTS_BYTES", 32768),
    ("max_effect_facts_bytes", "EFFECT_FACTS_BYTES", 65536),
    ("max_effect_metadata_bytes", "EFFECT_METADATA_BYTES", 65536),
])
fields("protocol.objects", [
    ("max_distinct_objects_per_tx", "DISTINCT_OBJECTS_PER_TX", 64),
    ("grant_history_rows", "GRANT_HISTORY_ROWS", 256),
    ("max_active_projections", "ACTIVE_PROJECTIONS", 128),
    ("max_active_borrows", "ACTIVE_BORROWS", 128),
    ("max_pending_grants", "PENDING_GRANTS", 64),
    ("max_typed_candidate_grants", "TYPED_CANDIDATE_GRANTS", 64),
    ("max_effect_candidates", "EFFECT_CANDIDATES", 64),
    ("max_write_epochs", "WRITE_EPOCHS", 256),
])
fields("protocol.types", [
    ("max_active_types", "ACTIVE_TYPES", 64),
    ("max_creatable_types_per_domain", "CREATABLE_TYPES_PER_DOMAIN", 64),
])
fields("protocol.modules", [
    ("max_total_modules", "TOTAL_MODULES", 8),
    ("max_policy_modules", "POLICY_MODULES", 8),
    ("max_security_modules", "SECURITY_MODULES", 8),
    ("max_function_modules", "FUNCTION_MODULES", 8),
    ("max_function_kcalls", "FUNCTION_KCALLS", 16),
    ("max_kcall_hooks", "KCALL_HOOKS", 8),
    ("max_system_hooks", "SYSTEM_HOOKS", 8),
    ("max_error_codes", "ERROR_CODES", 8),
    ("max_module_configs", "MODULE_CONFIGS", 8),
    ("max_active_tx_policies", "ACTIVE_TX_POLICIES", 64),
])
fields("protocol.events", [
    ("max_member_declarations", "MEMBER_EVENT_DECLARATIONS", 64),
    ("max_events_per_tx", "EVENTS_PER_TX", 64),
    ("max_total_bytes_per_tx", "EVENT_BYTES_PER_TX", 65536),
    ("max_topics_bytes", "EVENT_TOPICS_BYTES", 128),
    ("max_payload_bytes", "EVENT_PAYLOAD_BYTES", 16384),
])
fields("protocol.governance", [("max_scheduled_kernel_updates", "SCHEDULED_KERNEL_UPDATES", 8)])
fields("protocol.address_space", [
    ("kernel_reserve_mib", "KERNEL_RESERVE_MIB", 4095),
    ("object_arena_mib", "OBJECT_ARENA_MIB", 4095),
    ("slot_span_mib", "SLOT_SPAN_MIB", 4095),
])
FIELDS["protocol.address_space.user_arena_base"] = Field(minimum=0, symbol="USER_ARENA_BASE")
FIELDS["kernel.stack_bytes"] = Field(symbol="KERNEL_STACK_BYTES")
fields("vm.backing", [("arena_capacity_pages", "ARENA_CAPACITY_PAGES", 0xFFFFFFFF)], component="vm")
fields("vm.host_mmu.material_cache", [
    ("max_pages_per_engine", "ENGINE_PAGE_LIMIT", 0xFFFFFFFF),
    ("max_pages_per_process", "PROCESS_PAGE_LIMIT", 0xFFFFFFFF),
    ("max_stores_per_engine", "ENGINE_STORE_LIMIT", 0xFFFFFFFF),
    ("max_stores_per_process", "PROCESS_STORE_LIMIT", 0xFFFFFFFF),
], component="vm", minimum=0)
fields("chain.scheduler", [(name, "", 0xFFFFFFFF) for name in ("workers", "window_size", "ledger_shards")],
       component="runtime", local=True)
FIELDS["chain.scheduler.workers"] = Field(maximum=256, component="runtime", local=True)
FIELDS["chain.scheduler.cpu_set"] = Field(kind="cpus", component="runtime", local=True)
FIELDS["chain.scheduler.control_cpu"] = Field(minimum=0, component="runtime", local=True, optional=True)
FIELDS["chain.cache.object_backing_mib"] = Field(minimum=0, component="runtime", local=True)
FIELDS["chain.cache.domain_template_entries"] = Field(minimum=0, maximum=128, component="runtime", local=True)
FIELDS["chain.cache.coin_config_memo_bytes"] = Field(minimum=0, component="runtime", local=True)
fields("toolchain.contract_defaults", [
    ("heap_bytes", "DEFAULT_HEAP_BYTES", 16 * 1048576),
    ("stack_bytes", "DEFAULT_STACK_BYTES", 16 * 1048576),
], component="sdk")
FIELDS["schema_version"] = Field(choices=(1,), component="schema")
for key, choices, component in [
    ("kernel.function_location", ("host-reference", "kernel-builtin", "kernel-module"), "kernel"),
    ("vm.backend_build", ("software-only", "host-only", "dual"), "vm"),
    ("toolchain.target_profile", ("stable-v1",), "sdk"),
    ("build.host_profile", ("release",), "build"),
    ("build.kernel_profile", ("release-lto",), "kernel"),
    ("experiments.default_profile", ("quick", "full", "paper", "debug", "stress", "perf"), "runtime"),
]:
    FIELDS[key] = Field(kind="enum", choices=choices, component=component)
FIELDS["toolchain.manifest"] = Field(kind="path", component="tools")
FIELDS["build.diagnostics"] = Field(kind="bool", component="build")
for name in ("build_jobs", "component_jobs", "test_jobs"):
    FIELDS[f"build.parallelism.{name}"] = Field(kind="jobs", maximum=4, component="runtime", local=True)

# These records have fixed-size wire storage and frozen layout versions. Changing
# their dimensions needs an explicit format migration, not a new configuration hash.
FROZEN = {
    "protocol.address_space.kernel_reserve_mib": 64,
    "protocol.address_space.object_arena_mib": 64,
    "protocol.address_space.slot_span_mib": 16,
    "protocol.address_space.user_arena_base": 0,
    "kernel.stack_bytes": 262144,
    "protocol.execution.max_active_slots": 31,
    "protocol.execution.max_frame_history_rows": 65,
    "protocol.types.max_creatable_types_per_domain": 64,
    "protocol.events.max_member_declarations": 64,
    "protocol.objects.max_write_epochs": 256,
}

# Closed recipes are the only exception to the ordinary build selections.
RECIPES = {
    "software": {"vm.backend_build": "software-only"},
    "host": {"vm.backend_build": "host-only"},
    "dual": {"vm.backend_build": "dual"},
    "coin-host": {"kernel.function_location": "host-reference"},
    "coin-builtin": {"kernel.function_location": "kernel-builtin"},
    "coin-module": {"kernel.function_location": "kernel-module"},
    "diagnostic": {"build.diagnostics": True},
    "format-only": {"toolchain.target_profile": "format-only"},
}

KERNEL_DIAGNOSTIC_FEATURES = {
    "opt011-borrowed-audit", "capacity-observation", "security-evidence", "e07-stage-trace",
    "e07-context-missing", "e07-context-corrupt", "e07-context-stale",
    "e07-static-context-missing", "e07-static-context-corrupt",
}

DIAGNOSTIC_FEATURES = KERNEL_DIAGNOSTIC_FEATURES | {
    "workload-measurement", "transaction-breakdown",
    "host-mmu-diagnostics", "host-mmu-lifecycle-counts", "host-mmu-lifecycle-profile",
    "mmu-flow-profile", "e07-probe-count", "e07-probe-trace", "e07-security-attribution",
    "jump-target-counts", "jump-target-timing", "restore-lookup-diagnostics",
    "g5-metadata-diagnostics", "page-restore-copy-diagnostics",
}


def registry():
    """Explain ownership without embedding another set of numeric defaults."""
    from dataclasses import asdict
    consumers = {
        "abi": "common/txplane_abi (generated constants and existing public aliases)",
        "vm": "vm/riscv32_vm (backing_store and host_mmu/material_cache)",
        "sdk": "gen_contract_meta and SDK target_profile.mk",
        "kernel": "kernel/Makefile, Cargo features and component build identity",
        "runtime": "FrozenRuntimeConfig, parallel_runner, build jobs and experiment runner",
        "tools": "scripts/build_tools/check-build-toolchains.py",
        "build": "registered Cargo recipes and clean/diagnostic build identity",
        "schema": "scripts/txplane_config.resolve",
    }
    return {name: dict(asdict(field), consumer=consumers[field.component],
                       identity="execution" if field.component == "abi" else field.component,
                       overrides="explicit local and CLI" if field.local else "project or registered recipe")
            for name, field in sorted(FIELDS.items())}
