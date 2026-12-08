"""Check T6-T8 acceptance wiring, backend inventories and rejection of invalid evidence.

Usage: PATH="$PWD/target/quick-perf-venv/bin:$PATH" PYTHONPATH=vm/scripts \\
    python3 -B -m unittest vm/scripts/test_t6_t8_gate_integrity.py
"""

import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import tempfile
import unittest

from acceptance_test_env import job_environment
from t7_security_evidence import FIELDS

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = (ROOT / "vm/scripts/e2e-txplane-t6-t8.sh").read_text()


def function(name, source=None):
    source = SCRIPT if source is None else source
    start = source.index(f"\n{name}() {{") + 1
    # Heredoc Python contains top-level braces: use the next shell function.
    end = re.search(r"\n[a-z][a-z0-9_]*\(\) \{\n", source[start + 1:])
    return source[start:start + 1 + end.start()]


def run(functions, command, env):
    return subprocess.run(
        ["bash", "-uc", "\n".join(map(function, functions)) + "\n" + command],
        env=job_environment(REPO_ROOT=str(ROOT)) | env,
        capture_output=True, text=True, timeout=15,
    )


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inventory_declarations():
    start = SCRIPT.index("\nEXPECTED_SUITE4_ABI=(")
    end = SCRIPT.index("\ndeclare -A SUITE_RUN_STATUS=", start)
    return SCRIPT[start:end]


def observer_functions():
    source = (ROOT / "vm/scripts/e2e-txplane-t6-t8-host-observer.sh").read_text()
    python = source.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    tree = ast.parse(python)
    tree.body = [node for node in tree.body
                 if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef))]
    namespace = {}
    exec(compile(tree, "actual host observer helpers", "exec"), namespace)
    return namespace


def seed_configuration_bridge(repo):
    for name in ('scripts/configure.py', 'scripts/txplane-build.py', 'scripts/txplane_config/build.rs'):
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())


def source_repository(directory):
    """A real checkout with the production status and content helpers."""
    repo = Path(directory) / "source with spaces"
    repo.mkdir()
    for name in ("experiments/support/runner/workspace_paths.py", "vm/scripts/source-content-snapshot.py"):
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    (repo / "source.rs").write_text("original\n")
    source_git(repo, "init", "-q")
    source_commit(repo)
    return repo


def source_git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.STDOUT)


def source_commit(repo):
    source_git(repo, "add", "--all")
    source_git(repo, "-c", "user.name=Source test", "-c", "user.email=test@invalid",
               "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")


class GateIntegrityTests(unittest.TestCase):
    def test_observer_decodes_archived_and_current_log_headers(self):
        observer = observer_functions()
        event = "artifact_id=100 txplane-suite4-observer-v1;transaction_id=2;sequence=3"
        config = ("config_digest=" + "a" * 64 + " function_kcall_count=1 system_hook_count=2"
                  " function_module_count=3 security_module_count=4")
        current = "TXPLANE_KERNEL_CONFIG " + config
        archived = "TXPLANE_SUITE4_CONFIG " + config
        self.assertEqual(observer["runtime_fields"](current)[1], observer["runtime_fields"](archived)[1])
        with self.assertRaisesRegex(SystemExit, "found 2"):
            observer["runtime_fields"](current + "\n" + archived)
        for prefix in ("TXPLANE_ACCEPTANCE_EVENT ", "TXPLANE_SUITE4_ACCEPTANCE_EVENT "):
            self.assertEqual(observer["parse_runtime_events"](prefix + event),
                             [dict(artifact_id="100", transaction_id="2", sequence="3")])
            with self.assertRaisesRegex(SystemExit, "absent"):
                observer["parse_runtime_events"]("trace: " + prefix + event)

    def test_old_packer_name_stops_before_large_targets_unless_diagnosing(self):
        calls = re.findall(r'^discover_suite (\w+) ', SCRIPT, re.M)
        self.assertEqual(calls[:3], ['packer', 'suite4_abi', 'chain_suite4'])
        for diagnose in ('0', '1'):
            with self.subTest(diagnose=diagnose), tempfile.TemporaryDirectory() as tmp:
                result = run(['discover_suite'], inventory_declarations() + '''
declare -A DISCOVERED_COUNT=()
PACKER_CMD=(fixture_list)
actual=("${EXPECTED_PACKER[@]}")
for i in "${!EXPECTED_PACKER[@]}"; do
  name="${EXPECTED_PACKER[$i]}"
  [[ "$name" != tests::compiled_depend_compile_id_is_a_digest ]] || EXPECTED_PACKER[$i]="provenance::$name"
done
EXPECTED_INVENTORY_SHA[packer]=e147b70fe6214f9f6b18682d0ffa0217e264d1b48b0fe70a3ebefb8d94160091
INFRA_FAIL=0 LIST_MISMATCH=0 LIST_TARGET_TOTAL=0 LIST_TARGET_PASS=0 LIST_TARGET_FAIL=0
METHOD_DISCOVERED_TOTAL=0 LIST_ONLY=1
log() { :; }
record_infra() { INFRA_FAIL=$((INFRA_FAIL+1)); echo "$*"; }
fixture_list() {
  [[ "$*" == *--ignored* ]] || printf '%s: test\\n' "${actual_names[@]}"
}
actual_names=("${actual[@]}")
discover_suite packer "BPA packer" EXPECTED_PACKER 1 "${#EXPECTED_PACKER[@]}" PACKER_CMD ""
echo NEXT_SUITE
exit "$INFRA_FAIL"
''', {'TARGET_DIR': tmp, 'CONTINUE_DIAGNOSTICS': diagnose})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('digest changed: 5c99c6df', result.stdout)
                self.assertIn("required method 'provenance::tests::compiled_depend_compile_id_is_a_digest' appears 0 times", result.stdout)
                self.assertIn("unexpected method 'tests::compiled_depend_compile_id_is_a_digest'", result.stdout)
                self.assertEqual('NEXT_SUITE' in result.stdout, diagnose == '1')

    def test_named_success_survives_backend_logs_but_not_forged_or_partial_results(self):
        passed = observer_functions()['passed_method']
        plain = 'test boundary ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n'
        split = ('test boundary ... TXPLANE_MEMORY_BACKEND requested=software-mmu actual=software-mmu\n'
                 'ok\n\nsuccesses:\n    boundary\n\n'
                 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n')
        self.assertTrue(passed(plain, 'boundary'))
        self.assertTrue(passed(split, 'boundary'))
        for bad in (split.replace('    boundary\n', '    unrelated\n'),
                    split.replace('1 passed', '2 passed'),
                    split.replace('0 failed', '1 failed'),
                    split.replace('0 ignored', '1 ignored'),
                    split.replace('ok\n\nsuccesses:', 'FAILED\n\nsuccesses:'),
                    split.replace('    boundary\n', '    boundary\n    boundary\n'),
                    split.split('test result:')[0], plain + plain):
            with self.subTest(bad=bad):
                self.assertFalse(passed(bad, 'boundary'))

    def test_complete_backend_diagnostics_can_split_any_part_of_a_test_row(self):
        passed = observer_functions()['passed_method']
        diagnostic = ('TXPLANE_MEMORY_BACKEND transaction_id=3 requested=software-mmu actual=software-mmu '
                      'ready=1 compiled_policy=software-mmu-only pid=123\n')
        summary = '\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n'
        for status in ('ok', 'FAILED', 'ignored'):
            row = 'test fixture::boundary ... ' + status + '\n'
            for position in range(len(row)):
                with self.subTest(status=status, position=position):
                    text = row[:position] + diagnostic + row[position:] + summary
                    self.assertEqual(passed(text, 'fixture::boundary'), status == 'ok')
        plain = 'test fixture::boundary ... ok\n' + summary
        for bad in (plain + plain, plain.replace('fixture::boundary', 'fixture::retired_boundary'),
                    'test fixture::boun' + diagnostic.rstrip() + 'dary ... ok\n' + summary):
            self.assertFalse(passed(bad, 'fixture::boundary'))

    def test_sev1_is_explicit_acceptance_feature_without_g3_stages(self):
        expected = {
            'KERNEL_FEATURES': 'security-evidence',
            'KERNEL_V2_FEATURES': 'kernel-release-v2,security-evidence',
            'KERNEL_EFFECTIVE_FEATURES': 'stable-v1,security-evidence',
            'KERNEL_V2_EFFECTIVE_FEATURES': 'stable-v1,kernel-release-v2,security-evidence',
        }
        for name, value in expected.items():
            self.assertEqual(re.findall(r'^' + name + r'="([^"]*)"$', SCRIPT, re.M), [value])
            self.assertNotIn('e07-stage-trace', value)

    def test_sdk_capacity_followups_are_in_required_inventory(self):
        selected = run([], inventory_declarations() + '''
printf '%s\\n' "$EXPECTED_SUITE4_ABI_COUNT" "${EXPECTED_SUITE4_ABI[@]}" "${EXPECTED_PACKER[@]}"
''', {'TXPLANE_MEMORY_BACKEND': 'software-mmu'})
        self.assertEqual(selected.returncode, 0, selected.stderr)
        abi_count, *names = selected.stdout.splitlines()
        self.assertEqual(int(abi_count), 493)
        for name in (
            "protocol::stable_v1::tests::legacy_create_module_requirement_is_rejected",
            "protocol::stable_v1::records::domain_table::tests::user_create_sets_cannot_claim_any_kernel_namespace_type",
            "configuration::tests::note_rejects_missing_truncated_mixed_and_duplicate_identities",
            "configuration::tests::kernel_identity_rejects_invalid_readonly_elf_carriers",
            "protocol::stable_v1::records::ledger::member_event_catalog_checks_count_not_numeric_id_and_rejects_malformed_rows",
            'protocol::stable_v1::records::entry_abi::string_value::tests::eap3_is_explicit_and_keeps_vector_validation_separate',
            'protocol::stable_v1::records::entry_abi::string_value::tests::utf8_byte_length_and_malformed_inputs',
            'protocol::stable_v1::records::entry_abi::struct_value::tests::schema_identity_bounds_and_canonical_names',
            'protocol::stable_v1::records::entry_abi::vector_u32::tests::bcs_tails_and_master_bytes_types_keep_distinct_tags_and_padding_checks',
            'protocol::stable_v1::records::entry_abi::vector_u32::tests::golden_and_boundary_vectors',
            'protocol::stable_v1::records::entry_abi::vector_u32::tests::native_and_wire_plans_agree_and_validate_dynamic_payloads',
            'protocol::stable_v1::records::entry_abi::vector_u32::tests::rejects_malformed_and_excessive_lengths',
            'protocol::stable_v1::records::entry_abi::compact_tests::compact_entry_count_and_actual_metadata_bytes_are_independent_budgets',
            'protocol::stable_v1::records::entry_abi::value_layout_tests::counted_value_plans_keep_small_records_small_and_reject_forged_rules',
            'protocol::stable_v1::records::entry_abi::value_layout_tests::dynamic_bytes_descriptor_counts_toward_both_directional_limits',
            'protocol::stable_v1::records::entry_abi::value_layout_tests::dynamic_tail_rejects_aliases_gaps_overflow_trailing_and_noncanonical_empty',
            'protocol::stable_v1::records::entry_abi::value_layout_tests::dynamic_values_and_sixty_four_objects_have_independent_directional_positions',
            'protocol::stable_v1::records::entry_abi::value_layout_tests::mixed_byte_object_layout_preserves_u32_offsets_paths_and_zero_padding',
            'protocol::stable_v1::records::entry_abi::value_layout_tests::parameterized_byte_types_are_bounded_and_do_not_alias_legacy_types',
            'protocol::stable_v1::records::layout::shared::capacity_layout_tests::admission_layout_is_disjoint_without_changing_slot_geometry',
            'protocol::stable_v1::records::effect::tests::root_projection_paths_preserve_interleaved_results_and_reject_noncanonical_order',
            'protocol::stable_v1::records::buffer::tests::buffer_cannot_cross_the_new_slot_boundary',
            'protocol::stable_v1::records::pool::pool_deploy::tests::seals_reject_retired_128_mib_geometry_even_with_current_version',
            'protocol::stable_v1::records::trust_group::tests::complete_domain_must_fit_the_16_mib_slot_including_links_and_guards',
            'protocol::stable_v1::records::entry_abi::compact_tests::compact_bundle_validates_config_ranges_and_rejects_mixed_record_encodings',
            'protocol::stable_v1::records::entry_abi::compact_tests::compact_maximum_objects_have_no_reserved_slots_and_reject_malformed_extents',
            'protocol::stable_v1::records::entry_abi::compact_tests::compact_size_tracks_real_signature_and_plan_preserves_value_paths',
            'protocol::stable_v1::records::entry_abi::compact_tests::compact_zero_objects_variable_chain_and_return_only_keep_validation',
            'protocol::stable_v1::records::capacity_observation::tests::validates_both_boundaries_and_rejects_absent_partial_or_over_limit_records',
            'protocol::stable_v1::records::execution_profile::tests::profile_frame_capacity_matches_cumulative_history_and_call_admission',
            'tests::format_only_pack_preserves_incompatible_negative_fixture',
            'tests::cache_reuses_unchanged_output_and_revalidates_changed_inputs_and_output',
            'tests::dedup_packs_are_reproducible_across_independent_outputs',
            'tests::packing_compacts_json_preserving_unknown_fields_strings_and_values',
            'tests::provenance_publish_failure_preserves_existing_bundle',
            'tests::validation_uses_the_fingerprinted_input_snapshot',
            'tests::stable_target_pack_allows_nine_published_members_without_claiming_transaction_capacity',
        ):
            self.assertIn(name, names)

    def test_call_enter_watchpoint_covers_unbound_and_bound_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            kernel = Path(directory) / "kernel"
            kernel.write_text("fixture")
            # The real symbol resolver must uniquely select the lifecycle
            # entry, not the optional system-module invocation.
            symbols = """fc001000 T dispatch_root_call_enter
fc002000 T call_enter_begin
fc003000 T minikernel::syscall::trap::prepare_copy_spawn
fc004000 T minikernel::security_evidence::kcall_request_begin
fc005000 T minikernel::kcall::table::event
fc006000 T minikernel::kcall::table::create
fc007000 T dispatch_tx_effect_seal
fc008000 T run_typed_system_call_enter
fc009000 T dispatch_kcall_request
fc00a000 T minikernel::security_evidence::kcall_request_begin_diagnostic
"""
            nm = Path(directory) / "nm"
            nm.write_text("#!/bin/sh\ncat <<'SYMBOLS'\n" + symbols + "SYMBOLS\n")
            nm.chmod(0o755)
            result = run(
                ["kernel_symbol_address", "configure_kernel_watchpoints"],
                'configure_kernel_watchpoints && printf "%s" "$TXPLANE_ACCEPTANCE_KERNEL_WATCHPOINTS"',
                {"KERNEL_V1_ELF": str(kernel), "PATH": directory + os.pathsep + os.environ["PATH"]},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("0xfc002000@2,", result.stdout)
            self.assertIn("0xfc003000@3,", result.stdout)
            self.assertNotIn("fc008000", result.stdout)
            self.assertIn("0xfc004000@4,", result.stdout)
            self.assertNotIn("fc009000", result.stdout)
            self.assertNotIn("fc00a000", result.stdout)
            self.assertIn("0xfc005000@5,0xfc006000@6,", result.stdout)
            # A compatibility-only symbol cannot replace the common nonempty
            # hook boundary, and an ambiguous boundary must fail closed.
            marker = "fc004000 T minikernel::security_evidence::kcall_request_begin\n"
            for changed in (
                symbols.replace(marker, ""),
                symbols + marker.replace("fc004000", "fc00b000"),
                symbols.replace("fc003000 T minikernel::syscall::trap::prepare_copy_spawn\n", ""),
                symbols + "fc00c000 T minikernel::syscall::trap::prepare_copy_spawn\n",
            ):
                with self.subTest(symbols=changed):
                    nm.write_text("#!/bin/sh\ncat <<'SYMBOLS'\n" + changed + "SYMBOLS\n")
                    result = run(
                        ["kernel_symbol_address", "configure_kernel_watchpoints"],
                        "configure_kernel_watchpoints",
                        {"KERNEL_V1_ELF": str(kernel), "PATH": directory + os.pathsep + os.environ["PATH"]},
                    )
                    self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_handler_watchpoint_requires_one_exact_executable_symbol(self):
        symbol = "minikernel::kcall::table::event"
        for symbols, accepted in (
            (f"fc001000 T {symbol}\nfc002000 T {symbol}_diagnostic\n", True),
            (f"fc002000 T {symbol}_diagnostic\n", False),
            (f"fc001000 D {symbol}\n", False),
            (f"fc001000 T {symbol}\nfc002000 t {symbol}\n", False),
        ):
            with self.subTest(symbols=symbols), tempfile.TemporaryDirectory() as directory:
                nm = Path(directory) / "nm"
                nm.write_text("#!/bin/sh\ncat <<'SYMBOLS'\n" + symbols + "SYMBOLS\n")
                nm.chmod(0o755)
                result = run(
                    ["kernel_symbol_address"], f"kernel_symbol_address {symbol}",
                    {"KERNEL_V1_ELF": "fixture", "PATH": directory + os.pathsep + os.environ["PATH"]},
                )
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                if accepted:
                    self.assertEqual(result.stdout.strip(), "fc001000")

    def test_kcall_empty_control_and_bound_deny_keep_distinct_evidence(self):
        check = observer_functions()["kcall_activation_events"]
        def event(kind, call, sequence):
            return dict(layer="vm", kind=kind, call_id=str(call), mode="Kernel", sequence=str(sequence))
        allow = [event("UserToKernel", 4, 21), event("KernelCheckpoint", 5, 22)]
        deny = [event("UserToKernel", 4, 22), event("KernelCheckpoint", 4, 23)]
        self.assertEqual(check(allow, deny), (allow[0], allow[1], deny[1]))
        for changed_allow, changed_deny in (
            (allow + [event("KernelCheckpoint", 4, 20)], deny),
            ([allow[0], event("KernelCheckpoint", 5, 20)], deny),
            (allow[1:], deny),
            (allow, deny + [event("KernelCheckpoint", 5, 24)]),
            (allow, deny[:1]),
            (allow, [deny[0], event("KernelCheckpoint", 4, 21)]),
        ):
            with self.subTest(allow=changed_allow, deny=changed_deny), self.assertRaises(SystemExit):
                check(changed_allow, changed_deny)

    def test_cross_call_enter_still_requires_one_ordered_native_boundary(self):
        check = observer_functions()["system_hook_after_cross"]
        def event(call, sequence):
            return dict(layer="vm", kind="KernelCheckpoint", call_id=str(call),
                        mode="Kernel", sequence=str(sequence))
        root, cross, enter = event(2, 10), event(3, 20), event(2, 21)
        self.assertEqual(check([root, cross, enter]), enter)
        for events in ([root, cross], [root, cross, enter, event(2, 22)],
                       [root, cross, event(2, 19)], [root, enter]):
            with self.subTest(events=events), self.assertRaises(SystemExit):
                check(events)

    def test_bound_kcall_allow_uses_first_v1_execution_and_actual_artifacts(self):
        check = observer_functions()["kcall_bound_allow_evidence"]
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ("v1", "v2", "fib", "security")]
            for path in paths:
                path.write_bytes(path.name.encode())
            v1, v2, fib, module = paths
            words = dict.fromkeys(FIELDS, 0) | dict(
                magic=0x31564553, version=1, byte_len=80, clock=5, flags=4,
                kcall_request_ordinal=2, handler_enter_ordinal=3,
                kcall_request_count=1, last_kcall_id=4)
            encoded = struct.pack("<20I", *(words[key] for key in FIELDS)).hex()
            evidence = f"TXPLANE_KERNEL_SECURITY_EVIDENCE transaction_id=2 bytes={encoded}\n"
            def event(kind, call, sequence):
                return ("TXPLANE_ACCEPTANCE_EVENT artifact_id=100 txplane-suite4-observer-v1;"
                        f"transaction_id=2;sequence={sequence};layer=vm;kind={kind};"
                        f"call_id={call};mode=Kernel\n")
            request = event("UserToKernel", 4, 21)
            hook = event("KernelCheckpoint", 4, 22)
            handler = event("KernelCheckpoint", 5, 23)
            first = (f"contract={fib} module=fib function=fib_boot_v1 kernel={v1}\n"
                     f"security_module={module} security_event=KCALL_REQUEST\n"
                     + evidence + request + hook + handler)
            receipt = "invoke_before_kernel_upgrade: status=Committed tx=2\n"
            result = dict(status="PASS", compatibility_checked=1, incompatible_rejected=1,
                          historical_replay=1, security_module_ref_stable=1,
                          security_config_digest_stable=1, security_bindings_stable=1,
                          before_workload="Committed", after_workload="Committed",
                          kernel_before_sha256=sha(b"v1"), kernel_after_sha256=sha(b"v2"),
                          security_txar_sha256=sha(b"security"), security_artifact_version=1,
                          security_event=2,
                          security_binding_sha256=sha(struct.pack("<3I", 2, 4, 0)))
            tail = ("TXPLANE_SECURITY_KERNEL_UPGRADE_RESULT " + " ".join(
                f"{key}={value}" for key, value in result.items()) + "\n"
                "TXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 "
                "configured_backend_count=1 fallback_count=0 security_kernel_upgrade_probe=1\n")
            # Historical replay intentionally repeats tx=2 and all checkpoints.
            replay = evidence + request + hook + handler + "invoke_historical_replay: status=Committed tx=2\n"
            text = first + receipt + replay + tail
            proof = check(text, v1, v2, fib)
            self.assertEqual((proof["request_ordinal"], proof["hook_ordinal"], proof["handler_ordinal"]), (21, 22, 23))
            self.assertEqual(proof["first_execution_sha256"], sha((first + receipt.rstrip("\n")).encode()))
            for bad in (
                first.replace(hook, "") + receipt + replay + tail,
                first.replace(hook, hook + hook) + receipt + replay + tail,
                first.replace(handler, event("KernelCheckpoint", 5, 20)) + receipt + replay + tail,
                first.replace(evidence, "") + receipt + replay + tail,
                text.replace("kernel_before_sha256=" + sha(b"v1"), "kernel_before_sha256=" + sha(b"v2")),
                text.replace("security_artifact_version=1", "security_artifact_version=2"),
                text.replace("security_txar_sha256=" + sha(b"security"), "security_txar_sha256=" + sha(b"other")),
                text.replace("security_binding_sha256=" + result["security_binding_sha256"],
                             "security_binding_sha256=" + sha(struct.pack("<3I", 2, 5, 0))),
            ):
                with self.subTest(log_sha=sha(bad.encode())), self.assertRaises((SystemExit, ValueError)):
                    check(bad, v1, v2, fib)
            # Replaying retained materials must retain the original module SHA.
            copy = Path(directory) / "retained-security"
            copy.write_bytes(module.read_bytes())
            module.unlink()
            self.assertEqual(check(text, v1, v2, fib, copy)["security_module_sha256"], sha(b"security"))
            copy.write_bytes(b"different module")
            with self.assertRaises(SystemExit):
                check(text, v1, v2, fib, copy)

    def test_only_named_performance_cases_can_be_skipped_in_functional_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            command = '''
log() { :; }
record_infra() { INFRA_FAIL=$((INFRA_FAIL+1)); }
declare -A ACCEPTANCE_SEEN=()
FINAL_ACCEPTANCE_CASES=(T6D1D2D3Performance T7CacheEquivalenceAndPerformance T8CandidateBackgroundBarrier T7TrustedContextAndMemberEntryBindings)
ACCEPTANCE_SKIPPED=0
ACCEPTANCE_PASS=0
ACCEPTANCE_FAIL=0
INFRA_FAIL=0
RUNTIME_FALLBACK_COUNT=0
RUN_ID=unit
for name in "${FINAL_ACCEPTANCE_CASES[@]}"; do
  acceptance_case test "$name" SKIPPED_PERFORMANCE test none 'functional only'
done
printf '%s %s' "$ACCEPTANCE_SKIPPED" "$INFRA_FAIL"
'''
            for mode, expected in (("1", "3 1"), ("0", "0 4")):
                result = run(["reason_hex", "acceptance_case"], command,
                             {"FUNCTIONAL_ONLY": mode, "CASE_LOG": str(Path(directory)/"cases")})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

    def test_shared_runner_and_t6_inventory_wiring(self):
        command = re.search(r'^CHAIN_RUNNER_CMD=.*$', SCRIPT, re.M).group()
        self.assertIn('--features "$(acceptance_memory_features foundation-e2e)" --lib --locked', command)
        self.assertNotIn('--bin', command)
        precompile = re.search(r'^precompile_inventory\(\) \{\n(.*?)\n\}', SCRIPT, re.M | re.S).group(1)
        self.assertIn('--lib --bin txplane-contract-runner --no-run', precompile)
        for label, variable, count, prefix in (
            ('module_runtime', 'EXPECTED_SUITE4_RUNTIME', 26, 'vm::backends::txplane_rv32::execution_'),
            ('chain_runner', 'EXPECTED_CHAIN_RUNNER', 8, 'workloads::tests::'),
            ('t6_chain', 'EXPECTED_T6_CHAIN', 15, 'chain::runner::tests::'),
        ):
            names = re.search(r'^' + variable + r'=\((.*?)\n\)', SCRIPT, re.M | re.S).group(1).split()
            self.assertEqual(len(names), count)
            self.assertEqual(len(set(names)), count)
            self.assertTrue(all(name.startswith(prefix) for name in names))
            digest = re.search(r'\[' + label + r'\]=([0-9a-f]{64})', SCRIPT).group(1)
            self.assertEqual(sha(('\n'.join(sorted(names)) + '\n').encode()), digest)
            discover = re.search(r'^discover_suite ' + label + r' .*$', SCRIPT, re.M).group()
            execute = re.search(r'^run_cargo_suite ' + label + r' .*$', SCRIPT, re.M).group()
            self.assertIn(f'{variable} 1 "${{#{variable}[@]}}" ', discover)
            self.assertTrue(discover.endswith(f'"{prefix}"'))
            self.assertTrue(execute.endswith(f'"{prefix}"'))
        self.assertIn('chain::runner::tests::security_registration_rejects_unproved_code_without_partial_insert', SCRIPT)
        self.assertIn('chain::runner::tests::root_only_metadata_projection_preserves_admission_and_call_closures', SCRIPT)

    def test_config_regressions_are_required_named_methods(self):
        abi_names = set(re.search(r'^EXPECTED_SUITE4_ABI=\((.*?)\n\)',
                                  SCRIPT, re.M | re.S).group(1).split())
        config = (ROOT / 'common/txplane_abi/src/protocol/stable_v1/records/kernel_config/mod.rs').read_text()
        padding_tests = re.findall(r'#\[test\]\s+fn (padding_scan_\w+)\(', config)
        self.assertTrue(padding_tests, 'No configuration scan regression tests found')
        for name in padding_tests:
            self.assertIn('protocol::stable_v1::records::kernel_config::tests::' + name, abi_names)
        self.assertIn('protocol::stable_v1::records::entry_abi::tests::'
                      'bytes256_is_exact_ordinary_input_with_no_object_authority', abi_names)

    def test_abi_discovers_and_executes_unfiltered_library(self):
        for label, variable, command_name, package in (
            ('suite4_abi', 'EXPECTED_SUITE4_ABI', 'ABI_CMD', 'txplane_abi'),
        ):
            with self.subTest(suite=label):
                command = re.search(r'^' + command_name + r'=.*$', SCRIPT, re.M).group()
                self.assertIn(f'-p {package} ', command)
                self.assertTrue(command.endswith('--lib --locked)'), command)
                discover = shlex.split(re.search(r'^discover_suite ' + label + r' .*$', SCRIPT, re.M).group())
                execute = shlex.split(re.search(r'^run_cargo_suite ' + label + r' .*$', SCRIPT, re.M).group())
                self.assertEqual(discover[3:], [variable, '0', '$' + variable + '_COUNT', command_name, ''])
                self.assertEqual(execute[3:], [command_name, ''])

    def test_inventory_summary_includes_backend_specific_suites(self):
        calls = re.findall(r'^discover_suite .+$', SCRIPT, re.M)
        exact_variables = [shlex.split(call)[3] for call in calls
                           if shlex.split(call)[4] == '1']
        for backend in ('software-mmu', 'host-mmu'):
            # A frozen count change must reach both discovery and the final summary.
            for extended_array in (None, *exact_variables):
                with self.subTest(backend=backend, extended_array=extended_array):
                    append_name = (f'{extended_array}+=(summary_regression)'
                                   if extended_array else '')
                    checked = run(['list_summary'], inventory_declarations() + f'''
EXPECTED_SUITE4_ABI_COUNT=$((EXPECTED_SUITE4_ABI_COUNT + 1))
{append_name}
''' + '''
INFRA_FAIL=0 LIST_MISMATCH=0 LIST_TARGET_TOTAL=0 LIST_TARGET_PASS=0 LIST_TARGET_FAIL=0
METHOD_DISCOVERED_TOTAL=0
log() { printf '%s\n' "$*"; }
discover_suite() {
  METHOD_DISCOVERED_TOTAL=$((METHOD_DISCOVERED_TOTAL + $5))
  LIST_TARGET_TOTAL=$((LIST_TARGET_TOTAL + 1))
  LIST_TARGET_PASS=$((LIST_TARGET_PASS + 1))
}
''' + '\n'.join(calls) + '\nlist_summary', {'TXPLANE_MEMORY_BACKEND': backend})
                    self.assertEqual(checked.returncode, 0, checked.stderr)
                    totals = dict(re.findall(r'^(\w+)=(\d+)$', checked.stdout, re.M))
                    self.assertEqual(totals['frozen_method_count_total'], totals['discovered_methods'])
                    self.assertEqual(int(totals['list_targets_total']), len(calls))

    def test_exact_inventories_share_frozen_names_but_keep_independent_digest(self):
        calls = [shlex.split(call) for call in re.findall(r'^discover_suite .+$', SCRIPT, re.M)]
        for backend in ('software-mmu', 'host-mmu'):
            for _, label, _, variable, exact, count, _, _ in calls:
                if exact != '1':
                    continue
                with self.subTest(backend=backend, suite=label):
                    self.assertEqual(count, '${#' + variable + '[@]}')
                    selected = run([], inventory_declarations() + f'''
printf '%s\\n' "${{EXPECTED_INVENTORY_SHA[{label}]}}" "${{{variable}[@]}}"
''', {'TXPLANE_MEMORY_BACKEND': backend})
                    self.assertEqual(selected.returncode, 0, selected.stderr)
                    digest, *names = selected.stdout.splitlines()
                    self.assertTrue(names)
                    self.assertEqual(len(names), len(set(names)))
                    self.assertEqual(sha(('\n'.join(sorted(names)) + '\n').encode()), digest)

    def test_matching_discovery_cannot_hide_a_changed_frozen_name_array(self):
        # The independent digest must reject an incorrect name array even when the test binary changes to match its
        # count.
        for mutation in ('missing', 'extra', 'renamed'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                change = {
                    'missing': 'unset "EXPECTED_CHAIN_RUNNER[0]"',
                    'extra': 'EXPECTED_CHAIN_RUNNER+=(workloads::tests::unexpected)',
                    'renamed': 'EXPECTED_CHAIN_RUNNER[0]=workloads::tests::renamed',
                }[mutation]
                checked = run(['discover_suite'], inventory_declarations() + '''
declare -A DISCOVERED_COUNT=()
CMD=(fake_cargo)
INFRA_FAIL=0 LIST_MISMATCH=0 LIST_TARGET_TOTAL=0 LIST_TARGET_PASS=0 LIST_TARGET_FAIL=0
METHOD_DISCOVERED_TOTAL=0 LIST_ONLY=0
log() { :; }
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); printf '%s\\n' "$*"; }
fake_cargo() {
  if [[ "$*" != *--ignored* ]]; then printf '%s: test\\n' "${EXPECTED_CHAIN_RUNNER[@]}"; fi
}
''' + change + '''
discover_suite chain_runner probe EXPECTED_CHAIN_RUNNER 1 "${#EXPECTED_CHAIN_RUNNER[@]}" CMD ""
exit "$INFRA_FAIL"
''', {'TARGET_DIR': tmp})
                self.assertNotEqual(checked.returncode, 0)
                self.assertIn('method-name inventory digest changed', checked.stdout)
                self.assertNotIn('appears 0 times', checked.stdout)

    def test_k20_real_inventory_requires_publication_header_regressions(self):
        selected = run([], inventory_declarations() + '''
printf '%s\n' "${EXPECTED_INVENTORY_SHA[k20_real]}" "${EXPECTED_K20_REAL[@]}"
''', {'TXPLANE_MEMORY_BACKEND': 'software-mmu'})
        self.assertEqual(selected.returncode, 0, selected.stderr)
        digest, *names = selected.stdout.splitlines()
        self.assertEqual(len(names), 7)
        self.assertEqual(len(set(names)), 7)
        self.assertIn('k20_image_seal::tests::self_consistent_but_invalid_header_is_not_admitted', names)
        self.assertIn('k20_image_seal::tests::verified_publication_header_rejects_stale_identity_and_every_seal_header_change', names)
        self.assertEqual(sha(('\n'.join(sorted(names)) + '\n').encode()), digest)
        discover = shlex.split(re.search(r'^discover_suite k20_real .*$', SCRIPT, re.M).group())
        execute = shlex.split(re.search(r'^ *run_cargo_suite k20_real .*$', SCRIPT, re.M).group())
        self.assertEqual(discover[3:], ['EXPECTED_K20_REAL', '1', '${#EXPECTED_K20_REAL[@]}',
                                        'K20_REAL_CMD', 'k20_'])
        self.assertEqual(execute[3:], ['K20_REAL_CMD', 'k20_'])

    def test_k20_inventory_requires_exact_selected_backend_methods(self):
        inventories = {}
        for backend, count in (('software-mmu', 40), ('host-mmu', 42)):
            selected = run([], inventory_declarations() + '''
printf '%s\n' "${EXPECTED_INVENTORY_SHA[k20_vm]}" "${EXPECTED_K20_VM[@]}"
''', {'TXPLANE_MEMORY_BACKEND': backend})
            self.assertEqual(selected.returncode, 0, selected.stderr)
            digest, *names = selected.stdout.splitlines()
            self.assertEqual(len(names), count)
            self.assertEqual(len(set(names)), count)
            self.assertIn('core::module_runtime::tests::e04_coin_native_function_declaration_cannot_bypass_static_admission', names)
            self.assertIn('core::module_runtime::service_bindings::tests::matcher_rejects_truncation_and_checks_unaligned_carriers', names)
            self.assertIn('core::module_runtime::image_seal::tests::verified_publication_accepts_a_nonzero_byte_at_every_seal_position', names)
            self.assertIn('core::module_runtime::tests::prepared_host_content_reuses_only_content_not_runtime_admission', names)
            self.assertIn('core::module_runtime::tests::profile_publication_maps_and_seals_actual_pages_across_reclaim', names)
            self.assertIn('core::module_runtime::tests::invalid_or_failed_profile_publication_never_exposes_ready_and_reclaims_old_tail', names)
            self.assertEqual(sha(('\n'.join(sorted(names)) + '\n').encode()), digest)
            inventories[backend] = names
        self.assertEqual(set(inventories['software-mmu']),
                         set(inventories['host-mmu'][:40]))
        call = re.search(r'^discover_suite k20_vm .*$', SCRIPT, re.M).group()
        self.assertTrue(call.endswith('"core::module_runtime"'))
        for backend, names in inventories.items():
            other = 'host-mmu' if backend == 'software-mmu' else 'software-mmu'
            for mutation in ('none', 'missing', 'extra', 'duplicate', 'renamed', 'ignored', 'wrong_backend'):
                with self.subTest(backend=backend, mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                    discovered = list(names)
                    if mutation == 'missing': discovered.pop()
                    if mutation == 'extra': discovered.append('core::module_runtime::unexpected')
                    if mutation == 'duplicate': discovered.append(discovered[0])
                    if mutation == 'renamed': discovered[-1] += '_renamed'
                    if mutation == 'wrong_backend': discovered = inventories[other]
                    (Path(tmp) / 'listing').write_text(''.join(name + ': test\n' for name in discovered))
                    (Path(tmp) / 'ignored').write_text(names[-1] + ': test\n' if mutation == 'ignored' else '')
                    checked = run(['discover_suite'], inventory_declarations() + '''
declare -A DISCOVERED_COUNT=()
K20_VM_CMD=(fake_cargo)
INFRA_FAIL=0 LIST_MISMATCH=0 LIST_TARGET_TOTAL=0 LIST_TARGET_PASS=0 LIST_TARGET_FAIL=0
METHOD_DISCOVERED_TOTAL=0 LIST_ONLY=0
log() { :; }
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); printf '%s\n' "$*"; }
fake_cargo() {
  if [[ "$*" == *--ignored* ]]; then cat "$TARGET_DIR/ignored";
  else cat "$TARGET_DIR/listing"; fi
}
''' + call + '\nexit "$INFRA_FAIL"', {'TARGET_DIR': tmp, 'TXPLANE_MEMORY_BACKEND': backend})
                    self.assertEqual(checked.returncode == 0, mutation == 'none',
                                     checked.stdout + checked.stderr)

    def test_migrated_inventory_rejects_missing_extra_renamed_and_ignored_tests(self):
        for label, variable, count in (
            ('module_runtime', 'EXPECTED_SUITE4_RUNTIME', 26),
            ('chain_runner', 'EXPECTED_CHAIN_RUNNER', 8),
            ('t6_chain', 'EXPECTED_T6_CHAIN', 15),
            ('k20_real', 'EXPECTED_K20_REAL', 7),
        ):
            names = re.search(r'^' + variable + r'=\((.*?)\n\)', SCRIPT, re.M | re.S).group(1).split()
            digest = re.search(r'\[' + label + r'\]=([0-9a-f]{64})', SCRIPT).group(1)
            self.assertEqual(len(names), count)
            for mutation in ('none', 'empty', 'missing', 'extra', 'duplicate', 'renamed', 'ignored'):
                with self.subTest(label=label, mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                    discovered = list(names)
                    if mutation == 'empty': discovered = []
                    if mutation == 'missing': discovered.pop()
                    if mutation == 'extra': discovered.append('unexpected::test')
                    if mutation == 'duplicate': discovered.append(discovered[0])
                    if mutation == 'renamed': discovered[0] = 'runner::tests::old_path'
                    listing = Path(tmp) / 'listing'
                    listing.write_text(''.join(name + ': test\n' for name in discovered))
                    ignored = Path(tmp) / 'ignored'
                    ignored.write_text(names[0] + ': test\n' if mutation == 'ignored' else '')
                    declarations = f'''EXPECTED=({' '.join(names)})
declare -A EXPECTED_INVENTORY_SHA=([probe]={digest}) DISCOVERED_COUNT=()
CMD=(fake_cargo)
INFRA_FAIL=0 LIST_MISMATCH=0 LIST_TARGET_TOTAL=0 LIST_TARGET_PASS=0 LIST_TARGET_FAIL=0
METHOD_DISCOVERED_TOTAL=0 LIST_ONLY=0
'''
                    result = run(['discover_suite'], declarations + '''
log() { :; }
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); echo "$*"; }
fake_cargo() {
  if [[ "$*" == *--ignored* ]]; then cat "$TARGET_DIR/ignored";
  else cat "$TARGET_DIR/listing"; fi
}
discover_suite probe probe EXPECTED 1 "${#EXPECTED[@]}" CMD ""
exit "$INFRA_FAIL"
''', {'TARGET_DIR': tmp})
                    self.assertEqual(result.returncode == 0, mutation == 'none',
                                     result.stdout + result.stderr)

    def test_stable_function_receipt_checks_semantics_and_all_resource_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "function.log"
            receipt = ("status=Committed authority=TxPlaneGuestSealed native_instructions=30 "
                       "gas=40 hcalls=2 kcalls=2 copied_bytes=8 cross_domain_calls=0 "
                       "peak_memory_bytes=4096 trace=[private_view_generation] semantic_digest=" + "a" * 64)
            def write(repeat):
                log.write_text("invoke_before_function_activation: status=Rejected(InvalidEffect)\n"
                    + "invoke: " + receipt + "\ninvoke_repeat_2: " + repeat + "\n"
                    + "TXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 "
                    "configured_backend_count=1 fallback_count=0 source=single_backend_router "
                    "function_activation_probe=1 invocation_count=2\n")
            for mutation in (None, "gas=41", "hcalls=3", "kcalls=3", "copied_bytes=9",
                             "native_instructions=31", "cross_domain_calls=1", "peak_memory_bytes=8192",
                             "authority=Other", "semantic_digest=" + "b" * 64, "semantic_digest=missing"):
                repeat = receipt.replace("private_view_generation", "next_private_view_generation")
                if mutation:
                    key = mutation.split("=", 1)[0]
                    repeat = re.sub(r"\b" + key + r"=[^ ]+", mutation, repeat)
                write(repeat)
                checked = run(["validate_function_contract_log"],
                              'validate_function_contract_log activation "$CHECK_LOG"',
                              {"CHECK_LOG": str(log)})
                self.assertEqual(checked.returncode == 0, mutation is None, checked.stderr)

    def test_fixture_parallelism_keeps_all_builds_and_propagates_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {"TARGET_DIR": str(root), "PACKER_BIN": "unused", "META_GENERATOR_BIN": "unused"}
            for role in ("REENTRY_PAIR", "KCALL_PROBE", "OBJECT_EFFECT_PROBE", "TRUST_GROUP_PAIR"):
                folder = root / role
                folder.mkdir()
                env[f"T7_{role}_DIR"] = str(folder)
                env[f"T7_{role}_BPA"] = str(folder / "fixture.bpa")
            command = r'''
log() { printf '%s\n' "$*"; }
require_file() { test -s "$2"; }
make() {
  printf 'start %s\n' "$2" >>"$TARGET_DIR/events"
  sleep 0.1
  printf 'end %s\n' "$2" >>"$TARGET_DIR/events"
  [[ "${FAIL_BUILD:-0}" == 1 && "$2" == */KCALL_PROBE ]] && return 7
  printf 'unit fixture' >"$2/fixture.bpa"
}
build_t7_profile_contract_fixtures
'''
            for jobs, fail in ((1, 0), (2, 0), (4, 0), (2, 1), (4, 1)):
                events = root / "events"
                events.write_text("")
                result = run(["build_t7_profile_contract_fixtures"], command,
                             env | {"TXPLANE_ACCEPTANCE_BUILD_JOBS": str(jobs), "FAIL_BUILD": str(fail)})
                self.assertEqual(result.returncode, fail, result.stdout + result.stderr)
                active = peak = started = 0
                for line in events.read_text().splitlines():
                    if line.startswith("start "):
                        started += 1
                        active += 1
                        peak = max(peak, active)
                    else:
                        active -= 1
                self.assertEqual(started, 4)
                self.assertEqual(active, 0)
                self.assertLessEqual(peak, jobs)

    def test_stable_candidate_lock_can_run_evidence(self):
        # Stable V1's candidate checker is intentionally evidence-only: it
        # rejects self-authorized frozen flags, but a valid candidate remains
        # eligible for a real T6--T8 evidence run.  Publication approval is
        # outside this execution gate, so this helper must retain the same
        # candidate-validating behavior as validate_fixture_assets().
        validation = run(["validate_suite4_lock"], "validate_suite4_lock", {})
        readiness = run(["validate_suite4_lock", "suite4_release_is_ready"],
                        "suite4_release_is_ready", {})
        self.assertEqual(validation.returncode, 0, validation.stdout + validation.stderr)
        self.assertEqual(readiness.returncode, 0, readiness.stdout + readiness.stderr)

    def test_host_observer_reports_missing_logs_without_traceback(self):
        source = (ROOT / "vm/scripts/e2e-txplane-t6-t8-host-observer.sh").read_text()
        self.assertIn('if not path.is_file():', source)
        self.assertIn('missing required host-observer log: {name}', source)

    def test_k20_checks_are_wired_and_stack_samples_fail_closed(self):
        self.assertIn('"$KERNEL_DIR/scripts/check-module-image-binding.py" "$KERNEL_V1_ELF"', SCRIPT)
        self.assertIn('"$KERNEL_DIR/scripts/check-module-image-binding.py" "$KERNEL_V2_ELF"', SCRIPT)
        self.assertIn('run_cargo_suite k20_real ', SCRIPT)
        self.assertIn('verify_kernel_release_implementation || return', SCRIPT)
        self.assertIn('run_cargo_suite k20_vm ', SCRIPT)
        self.assertIn('"$REPO_ROOT/vm/scripts/check_kernel_stack.py" "$TARGET_DIR"', SCRIPT)
        spec = importlib.util.spec_from_file_location("stack", ROOT / "vm/scripts/check_kernel_stack.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with self.assertRaisesRegex(ValueError, "missing"):
                module.check(directory)
            # Current shared Kernel layout declares 256 KiB; the required
            # 256-byte margin and rejection of false observer capacities stay.
            for peak, capacity, valid in ((3376, 262144, True), (261888, 262144, True),
                                          (261889, 262144, False), (262145, 262144, False),
                                          (3376, 4096, False), (3376, 8192, False),
                                          (0, 262144, False)):
                (directory / "run-real.log").write_text(
                    "TXPLANE_ACCEPTANCE_EVENT artifact_id=100 "
                    f"txplane-k20-stack-v1;transaction_id=2;scope=observer;peak_bytes={peak};capacity={capacity}\n"
                )
                if valid:
                    module.check(directory)
                else:
                    with self.assertRaisesRegex(ValueError, "unsafe"):
                        module.check(directory)
            historical = ("TXPLANE_SUITE4_ACCEPTANCE_EVENT artifact_id=100 "
                          "txplane-k20-stack-v1;transaction_id=2;scope=observer;peak_bytes=3376;capacity=262144\n")
            (directory / "run-real.log").write_text(historical)
            module.check(directory)
            (directory / "run-real.log").write_text("trace: " + historical)
            with self.assertRaisesRegex(ValueError, "missing"):
                module.check(directory)

    def test_foundation_does_not_clear_dirty_source(self):
        source = (ROOT / "vm/scripts/e2e-txplane-foundation.sh").read_text()
        command = function("capture_source_provenance", source) + '''
capture_source_provenance
printf '%s' "$SOURCE_DIRTY_AT_START"
'''
        for path, tracked, expected in (("", False, "0"), ("vm/riscv32_vm/src/core/ecall.rs", True, "1"),
                                        ("chain/txplane-chain/assets/riscv32_kernel.elf", True, "1"),
                                        ("contract-examples/txplane_foundation_acceptance/out/example.bpa", False, "0"),
                                        ("contract-examples/txplane_foundation_acceptance/out/input.rs", True, "1")):
            with self.subTest(path=path, tracked=tracked), tempfile.TemporaryDirectory() as tmp:
                repo = source_repository(tmp)
                if path:
                    file = repo / path
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text("original\n")
                    if tracked:
                        source_commit(repo)
                        file.write_text("modified\n")
                result = subprocess.run(["bash", "-uc", command], capture_output=True, text=True,
                                        env=job_environment(REPO_ROOT=str(repo)))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

    def test_abi_mirror_preserves_source_metadata_and_removes_stale_files(self):
        spec = importlib.util.spec_from_file_location("shared_abi", ROOT / "kernel/scripts/prepare-shared-abi.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            seed_configuration_bridge(repo)
            source = repo / "common/txplane_abi"
            (source / "src").mkdir(parents=True)
            workspace = '[workspace]\n[workspace.package]\nversion = "0.1.0"\n'
            manifest = '[package]\nname = "txplane_abi"\nversion.workspace = true\n'
            (repo / "Cargo.toml").write_text(workspace)
            (source / "Cargo.toml").write_text(manifest)
            (source / "src/lib.rs").write_text("original")
            target = module.prepare(repo)
            self.assertEqual((target / "Cargo.toml").read_text(),
                             manifest.replace('[package]\n', '[package]\nworkspace = "../.."\n'))
            self.assertEqual((target.parents[1] / "Cargo.toml").read_text(), workspace)
            (target / "src/removed.rs").write_text("must not survive")
            (source / "src/lib.rs").write_text("updated")
            module.prepare(repo)
            self.assertEqual((target / "src/lib.rs").read_text(), "updated")
            self.assertFalse((target / "src/removed.rs").exists())
            self.assertEqual((source / "Cargo.toml").read_text(), manifest)

    def test_coin_semantics_participate_in_shared_source_identity(self):
        spec = importlib.util.spec_from_file_location("shared_abi", ROOT / "kernel/scripts/prepare-shared-abi.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            seed_configuration_bridge(repo)
            (repo / "Cargo.toml").write_text('[workspace]\n')
            for name in ("txplane_abi", "txplane_coin"):
                crate = repo / "common" / name
                (crate / "src").mkdir(parents=True)
                (crate / "Cargo.toml").write_text(f'[package]\nname = "{name}"\n')
                (crate / "src/lib.rs").write_text("original")
            target = module.prepare(repo)
            mirrored = target.parent / "txplane_coin"
            self.assertEqual((mirrored / "src/lib.rs").read_text(), "original")
            marker = target.parents[1] / ".txplane-abi-source.sha256"
            before = marker.read_text()
            (repo / "common/txplane_coin/src/lib.rs").write_text("updated")
            module.prepare(repo)
            self.assertNotEqual(marker.read_text(), before)
            self.assertEqual((mirrored / "src/lib.rs").read_text(), "updated")
            self.assertIn('workspace = "../.."', (mirrored / "Cargo.toml").read_text())
            # An unchanged mirror is reused rather than removed under readers.
            inode = mirrored.stat().st_ino
            module.prepare(repo)
            self.assertEqual(mirrored.stat().st_ino, inode)

    def test_head_drift_fails_even_when_both_trees_are_clean(self):
        for strict in ("0", "1"):
            for head, expected in (("frozen", 0), ("new-commit", 1), ("", 1)):
                with self.subTest(strict=strict, head=head), tempfile.TemporaryDirectory() as tmp:
                    repo = source_repository(tmp)
                    Path(tmp, "source-changes.txt").write_text("")
                    Path(tmp, "source-content.json").write_text("{}\n")
                    result = run(["verify_source_provenance_stable"], '''
write_source_content_snapshot() { printf '{}\\n' > "$1"; }
git() { [[ "$3" != rev-parse ]] || printf '%s' "$FINAL_HEAD"; }
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); echo "$*"; }
INFRA_FAIL=0
verify_source_provenance_stable
exit "$INFRA_FAIL"
''', {"TARGET_DIR": tmp, "SOURCE_COMMIT": "frozen", "FINAL_HEAD": head,
      "STRICT_SOURCE": strict, "REPO_ROOT": str(repo)})
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                    if expected:
                        self.assertIn("HEAD changed", result.stdout)

    def test_tracked_inputs_are_protected_but_untracked_contract_outputs_are_not(self):
        paths = (("chain/txplane-chain/assets/riscv32_kernel.elf", True, 1),
                 ("contract-examples/txplane_trust_group/modules/group_caller/out/package.abi", False, 0),
                 ("contract-examples/txplane_trust_group/modules/group_caller/out/input.rs", True, 1))
        for path, tracked, expected in paths:
            with self.subTest(path=path), tempfile.TemporaryDirectory() as tmp:
                repo = source_repository(tmp)
                file = repo / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text("original\n")
                if tracked:
                    source_commit(repo)
                    file.write_text("modified\n")
                result = run(["write_source_content_snapshot", "capture_source_provenance"], '''
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); }
log() { :; }
INFRA_FAIL=0
capture_source_provenance
exit "$INFRA_FAIL"
''', {"TARGET_DIR": tmp, "REPO_ROOT": str(repo), "STRICT_SOURCE": "1"})
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_market_runtime_mirror_is_generated_but_sources_remain_guarded(self):
        paths = (
            ("modules/market_front/deps/0x1/package.abi", 0),
            ("modules/settlement_hub/deps/0x1/package.layouts", 0),
            ("modules/market_front/deps/0x1/modules/entry_adapter", 0),
            ("modules/market_front/deps/0x2/package.abi", 1),
            ("modules/market_front/src/lib.rs", 1),
            ("config_abi_v2.mk", 1),
        )
        for path, expected in paths:
            for check in ("capture_source_provenance", "verify_source_provenance_stable"):
                with self.subTest(path=path, check=check), tempfile.TemporaryDirectory() as tmp:
                    repo = source_repository(tmp)
                    file = repo / "contract-examples/txplane_object_market" / path
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text("new dependency or source\n")
                    Path(tmp, "source-changes.txt").write_text("")
                    Path(tmp, "source-content.json").write_text("{}\n")
                    result = run(["write_source_content_snapshot", check], '''
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); }
log() { :; }
INFRA_FAIL=0
"$CHECK"
(( INFRA_FAIL == 0 ))
''', {"TARGET_DIR": tmp, "SOURCE_COMMIT": source_git(repo, "rev-parse", "HEAD").decode().strip(), "CHECK": check,
      "REPO_ROOT": str(repo),
      "STRICT_SOURCE": "1"})
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_development_checks_content_instead_of_staging_columns(self):
        for mutation, expected in (("stage", 0), ("unstage", 0), ("stage_new", 0),
                                   ("edit", 1), ("edit_new", 1), ("delete", 1),
                                   ("chmod", 1), ("rename", 1)):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "repo"
                repo.mkdir()
                evidence = Path(tmp) / "evidence"
                evidence.mkdir()
                helper = repo / "vm/scripts/source-content-snapshot.py"
                helper.parent.mkdir(parents=True)
                shutil.copy2(ROOT / "vm/scripts/source-content-snapshot.py", helper)
                policy = Path("experiments/support/runner/workspace_paths.py")
                (repo / policy).parent.mkdir(parents=True)
                shutil.copy2(ROOT / policy, repo / policy)
                source = repo / "source.rs"
                source.write_text("original\n")
                def git(*args):
                    subprocess.run(["git", "-C", str(repo), *args], check=True,
                                   capture_output=True, text=True)
                git("init", "-q")
                git("add", ".")
                git("-c", "user.name=Test", "-c", "user.email=test@localhost",
                    "commit", "-qm", "fixture")
                source.write_text("dirty before acceptance\n")
                (repo / "new source.rs").write_text("untracked before acceptance\n")
                if mutation == "unstage":
                    git("add", "source.rs")
                result = run(["write_source_content_snapshot", "capture_source_provenance",
                              "verify_source_provenance_stable"], '''
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); echo "$*"; }
log() { :; }
INFRA_FAIL=0
capture_source_provenance
case "$MUTATION" in
  stage) git -C "$REPO_ROOT" add source.rs;;
  unstage) git -C "$REPO_ROOT" reset -q HEAD -- source.rs;;
  stage_new) git -C "$REPO_ROOT" add "new source.rs";;
  edit) echo changed >> "$REPO_ROOT/source.rs";;
  edit_new) echo changed >> "$REPO_ROOT/new source.rs";;
  delete) rm "$REPO_ROOT/source.rs";;
  chmod) chmod +x "$REPO_ROOT/source.rs";;
  rename) mv "$REPO_ROOT/source.rs" "$REPO_ROOT/renamed.rs";;
esac
verify_source_provenance_stable
exit "$INFRA_FAIL"
''', {"REPO_ROOT": str(repo), "TARGET_DIR": str(evidence),
      "STRICT_SOURCE": "0", "MUTATION": mutation})
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_generated_outputs_pass_the_real_start_finish_and_content_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = source_repository(tmp)
            for name in (
                'target/config/cache/resolved.json',
                'contract-examples/txplane_foundation_acceptance/.make/module-deps.modules_root_a_modules_worker_b.mk',
                'contract-examples/txplane_foundation_acceptance/modules/root_a/deps/0x1/package.abi',
                'contract-examples/txplane_foundation_acceptance/modules/root_a/target-gen-meta/debug/build.o',
                'contract-examples/txplane_foundation_acceptance/modules/root_a/target/release/build.o',
                'contract-examples/txplane_foundation_acceptance/modules/root_a/out/root_a.so',
                'kernel/kernel.elf',
                'contract-examples/txplane_t7_entryprobe/security-modules/out/guard.elf',
            ):
                path = repo / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('previous build output\n')
            index = (repo / '.git/index').read_bytes()
            result = run(['write_source_content_snapshot', 'capture_source_provenance',
                          'verify_source_provenance_stable'], '''
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); echo "$*"; }
log() { :; }
INFRA_FAIL=0
capture_source_provenance
printf 'new build output\\n' > "$REPO_ROOT/target/new-output.o"
printf 'rebuilt\\n' > "$REPO_ROOT/kernel/kernel.elf"
verify_source_provenance_stable
[[ "$SOURCE_STATUS" == PASS ]] && (( INFRA_FAIL == 0 ))
''', {'REPO_ROOT': str(repo), 'TARGET_DIR': tmp, 'STRICT_SOURCE': '1'})
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((repo / '.git/index').read_bytes(), index)
            for name in ('source-changes.txt', 'source-changes-after.txt'):
                self.assertEqual(Path(tmp, name).read_text(), '')
            for name in ('source-content.json', 'source-content-after.json'):
                self.assertEqual(json.loads(Path(tmp, name).read_text()), {})

    def test_tracked_output_edits_cannot_bypass_the_content_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = source_repository(tmp)
            name = 'contract-examples/txplane_foundation_acceptance/modules/root_a/out/input.rs'
            path = repo / name
            path.parent.mkdir(parents=True)
            path.write_text('tracked input\n')
            source_commit(repo)
            path.write_text('edited before capture\n')
            result = run(['write_source_content_snapshot', 'capture_source_provenance',
                          'verify_source_provenance_stable'], '''
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); echo "$*"; }
log() { :; }
INFRA_FAIL=0
capture_source_provenance
printf 'changed again\\n' > "$REPO_ROOT/$INPUT"
verify_source_provenance_stable
exit "$INFRA_FAIL"
''', {'REPO_ROOT': str(repo), 'TARGET_DIR': tmp, 'STRICT_SOURCE': '0', 'INPUT': name})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('working-tree source content changed', result.stdout)
            before = json.loads(Path(tmp, 'source-content.json').read_text())
            after = json.loads(Path(tmp, 'source-content-after.json').read_text())
            self.assertIn(name, before)
            self.assertNotEqual(before[name]['sha256'], after[name]['sha256'])

    def test_hidden_index_edits_fail_real_capture_and_finish_checks(self):
        for flag in ('assume-unchanged', 'skip-worktree'):
            for check in ('capture_source_provenance', 'verify_source_provenance_stable'):
                with self.subTest(flag=flag, check=check), tempfile.TemporaryDirectory() as tmp:
                    repo = source_repository(tmp)
                    result = run(['write_source_content_snapshot', 'capture_source_provenance',
                                  'verify_source_provenance_stable'], '''
record_infra() { INFRA_FAIL=$((INFRA_FAIL + 1)); echo "$*"; }
log() { :; }
INFRA_FAIL=0
if [[ "$CHECK" == verify_source_provenance_stable ]]; then capture_source_provenance; fi
git -C "$REPO_ROOT" update-index "--$FLAG" source.rs
printf 'hidden source change\\n' > "$REPO_ROOT/source.rs"
"$CHECK"
exit "$INFRA_FAIL"
''', {'REPO_ROOT': str(repo), 'TARGET_DIR': tmp, 'STRICT_SOURCE': '1', 'CHECK': check, 'FLAG': flag})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('cannot inspect source status', result.stdout)
                    self.assertIn('hidden index flags', result.stderr)

    def test_git_failure_is_not_clean_for_foundation_or_t6_t8(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = source_repository(tmp)
            binary = Path(tmp, 'bin/git')
            binary.parent.mkdir()
            binary.write_text('#!/bin/sh\nexit 7\n')
            binary.chmod(0o755)
            env = job_environment(REPO_ROOT=str(repo))
            env['PATH'] = str(binary.parent) + os.pathsep + env['PATH']
            foundation = (ROOT / 'vm/scripts/e2e-txplane-foundation.sh').read_text()
            result = subprocess.run(['bash', '-uc', function('capture_source_provenance', foundation) +
                                     '\ncapture_source_provenance\n[[ "$SOURCE_DIRTY_AT_START" == 1 ]]'],
                                    env=env, text=True, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for check in ('capture_source_provenance', 'verify_source_provenance_stable'):
                result = run([check], '''
record_infra() { echo "$*"; }
"$CHECK"
''', env | {'TARGET_DIR': tmp, 'SOURCE_COMMIT': 'frozen', 'CHECK': check})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('cannot inspect source status', result.stdout)

    def test_kernel_pair_is_built_directly_into_the_evidence_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            default_elf = root / "kernel.elf"
            default_elf.write_bytes(b"developer-local-image")
            env = {"TARGET_DIR": tmp, "KERNEL_DIR": tmp, "KERNEL_BUILD_CACHE": "0",
                   "KERNEL_V1_CARGO_TARGET": str(root / "fresh-v1"),
                   "KERNEL_V2_CARGO_TARGET": str(root / "fresh-v2"),
                   "KERNEL_V1_ELF": str(root / "v1.elf"), "KERNEL_V2_ELF": str(root / "v2.elf"),
                   "KERNEL_V1_BUILD_COMMAND": str(root / "v1.command"),
                   "KERNEL_V2_BUILD_COMMAND": str(root / "v2.command"),
                   "KERNEL_RELEASE_IMPLEMENTATION": str(root / "implementation.txt"),
                   "KERNEL_BUILD_PROFILE": "release-lto",
                   "KERNEL_FEATURES": "security-evidence", "KERNEL_V2_FEATURES": "kernel-release-v2,security-evidence"}
            functions = ["verify_kernel_release_implementation", "cleanup_fresh_kernel_targets",
                         "build_kernel_pair"]
            command = '''
make() {
  local output= arg
  for arg in "$@"; do
    case "$arg" in KERNEL_ELF=*) output=${arg#KERNEL_ELF=};; esac
  done
  case "$*" in
    *check-toolchain*) echo 'rustc pinned';;
    *kernel-release-v2*) printf source-v2 > "$output";;
    *) printf source-v1 > "$output";;
  esac
}
nm() {
  case "$*" in
    *v1.elf*) echo 'fc001000 t minikernel::execution_profile::find_kcall_row_linear';;
    *v2.elf*) echo 'fc001000 t minikernel::execution_profile::find_kcall_row_binary';;
  esac
}
python3() { test "$2" = "$KERNEL_DIR/scripts/check-module-image-binding.py"; }
log() { echo "$*"; }
require_file() { test -s "$2"; }
configure_kernel_watchpoints() { :; }
acceptance_build_drain() { :; }
acceptance_build_kernel() {
  local _repo=$1 target=$2 output=$3 _profile=$4 features=$5 command_file=$6
  if [[ "$features" == *kernel-release-v2* ]]; then
    printf source-v2 >"$output"
  else
    printf source-v1 >"$output"
  fi
  printf 'test build\n' >"$command_file"
}
build_kernel_pair
'''
            result = run(functions, command, env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((root / "v1.elf").read_bytes(), b"source-v1")
            self.assertEqual((root / "v2.elf").read_bytes(), b"source-v2")
            self.assertEqual(default_elf.read_bytes(), b"developer-local-image")
            self.assertIn("v2_algorithm=ordered-binary-search",
                          (root / "implementation.txt").read_text())

            # A strict build must still reject existing intermediate targets.
            for name in ("fresh-v1", "fresh-v2"):
                (root / name).mkdir()
                (root / name / "sentinel").write_text("retained intermediate")
            rejected = run(functions, command, env)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("refusing stale Kernel reuse", rejected.stdout)

            # Development reuses intermediates, never a previous run's ELF or PASS.
            env["KERNEL_BUILD_CACHE"] = "1"
            (root / "v1.elf").write_bytes(b"stale-output")
            (root / "v2.elf").write_bytes(b"stale-output")
            cached = run(functions, command, env)
            self.assertEqual(cached.returncode, 0, cached.stdout + cached.stderr)
            self.assertEqual((root / "v1.elf").read_bytes(), b"source-v1")
            self.assertEqual((root / "v2.elf").read_bytes(), b"source-v2")
            for name in ("fresh-v1", "fresh-v2"):
                self.assertTrue((root / name / "sentinel").is_file())
            failed = run(functions, command.replace("\nbuild_kernel_pair\n",
                         "\nmake() { return 23; }\nbuild_kernel_pair\n"), env)
            self.assertEqual(failed.returncode, 23, failed.stdout + failed.stderr)

    def test_suite4_linking_skips_standalone_auxv_launch_material(self):
        prelink = (ROOT / "vm/riscv32_vm/src/core/prelink/mod.rs").read_text()
        minikernel = (ROOT / "vm/riscv32_vm/src/core/prelink/minikernel.rs").read_text()
        start = prelink.index("pub(crate) fn prepare_suite4_dynamic_contract")
        suite4 = prelink[start:prelink.index("\n}\n", start) + 2]
        self.assertIn("prepare_dynamic_contract_inner(state, libs, link_map_data, plan, None)", suite4)
        self.assertIn("if suite4_boot.is_some()", minikernel)
        self.assertIn("prepare_suite4_dynamic_contract(state, &libs, &link_map_data, &plan)?", minikernel)

        # The chain no longer constructs a legacy prelink execution. Check its
        # actual Ledger bootstrap: the selected Kernel starts at its own ELF
        # entry and owns SP; standalone auxv/ABI launch material cannot enter it.
        chain = (ROOT / "chain/txplane-chain/src/vm/backends/txplane_rv32/interpreter.rs").read_text()
        start = chain.index("fn create_inner_unprofiled(")
        factory = chain[start:chain.index("\n}\n", start) + 2]
        self.assertIn("let boot_report = bootstrap_txplane_with(", factory)
        self.assertIn("TransactionSource::Ledger {", factory)
        self.assertIn("RuntimeImageRef::Validated(&runtime_image)", factory)
        self.assertIn("require_canonical_host(&vm, boot_report.canonical_dispatcher.as_ref())?", factory)

        boot = (ROOT / "vm/riscv32_vm/src/core/txplane_boot.rs").read_text()
        # Both product entry points delegate to the same admission/bootstrap
        # body; Host content reuse must not bypass the canonical launch rules.
        entries = []
        for name in ("bootstrap_txplane_with", "bootstrap_txplane_prepared_host"):
            start = boot.index(f"pub fn {name}(")
            entry = boot[start:boot.index("\n}\n", start) + 2]
            self.assertIn("bootstrap_txplane_inner(", entry)
            entries.append(entry)
        self.assertIn("bootstrap_txplane_prepared_host as bootstrap_txplane_with", chain)
        start = boot.index("fn bootstrap_txplane_inner(")
        bootstrap = boot[start:boot.index("\n}\n", start) + 2]
        self.assertIn("let start_pc = kernel_elf.header.entry;", bootstrap)
        self.assertIn("state.pc = start_pc;", bootstrap)
        self.assertIn("state.preserve_guest_sp = true;", bootstrap)
        self.assertIn("vm.enable_gate(CallGateConfig {", bootstrap)
        for source in (factory, *entries, bootstrap):
            for standalone in ("prepare_dynamic_contract", "contract_abi_image", "auxv"):
                self.assertNotIn(standalone, source)

    def test_final_observer_requires_independent_kernel_evidence(self):
        cases = {
            "T7NativeKcallRequest": ("allow", "run-t7-native-kcall.log", {"handler_enter_ordinal": 3},
                                     {"kcall_id": 4, "handler_ordinal": 3, "deny_handler_invocations": 0}),
            "T7NativeTxEffectCheck": ("allow", "run-t7-native-effect.log",
                                     {"flags": 16, "tx_effect_check_count": 1,
                                      "tx_effect_check_ordinal": 2, "effect_stage_ordinal": 3},
                                     {"effect_stage_ordinal": 3, "deny_host_stage_count": 0,
                                      "effect_material_digest": sha(b"effect")}),
            "T7NativeCallEnterBeforeViewPublish": ("root-allow", "run-t8-security-call-enter.log",
                                     {"flags": 1, "call_enter_count": 1, "call_enter_ordinal": 2,
                                      "memory_view_publish_ordinal": 3},
                                     {"view_publish_ordinal": 3, "paths": "root,cross-domain",
                                      "allow_count": 2, "deny_count": 2, "denied_memory_batch_count": 0,
                                      "root_artifact_sha256": sha(b"fixture"),
                                      "root_security_module_sha256": sha(b"fixture")}),
        }
        for case, (phase, logfile, fields, values) in cases.items():
            for mutation in ("none", "missing", "duplicate", "wrong-transaction", "tampered"):
                with self.subTest(case=case, mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    fixture = root / "fixture"
                    fixture.write_bytes(b"fixture")
                    record = dict(schema="txplane.acceptance.observer.v1", case=case, run_id="test",
                                  source_commit="frozen", source="host-observer", backend="TxPlaneRv32",
                                  build_profile="release", kernel_profile="release-lto",
                                  configured_backend_count="1", fallback_count="0", scenario_id="test",
                                  transaction_id="42", origin="kernel", event_ordinal="2",
                                  kernel_sha256=sha(b"fixture"), artifact_sha256=sha(b"fixture"),
                                  security_module_sha256=sha(b"fixture"))
                    record.update({key: str(value) for key, value in values.items()})
                    wire = dict.fromkeys(FIELDS, 0) | dict(magic=0x31564553, version=1, byte_len=80, clock=10) | fields
                    encoded = struct.pack("<20I", *(wire[key] for key in FIELDS)).hex()
                    event = record | dict(schema="txplane.host.raw-event.v1", producer="vm-host",
                                          transaction_id=42, phase=phase, kernel_security_evidence=encoded)
                    tx = 43 if mutation == "wrong-transaction" else 42
                    log = f"TXPLANE_KERNEL_SECURITY_EVIDENCE transaction_id={tx} bytes={encoded}\n"
                    if mutation == "missing":
                        log = ""
                    elif mutation == "duplicate":
                        log *= 2
                    elif mutation == "tampered":
                        # Valid encoding, same host fields, but no longer the Kernel's bytes.
                        wire["clock"] = 11
                        event["kernel_security_evidence"] = struct.pack("<20I", *(wire[key] for key in FIELDS)).hex()
                    (root / logfile).write_text(log)
                    raw = json.dumps(event).encode()
                    (root / "raw.jsonl").write_bytes(raw)
                    record.update(raw_evidence_file="raw.jsonl", raw_evidence_sha256=sha(raw), raw_event_count="1")
                    record["evidence_digest"] = sha("".join(f"{key}={record[key]}\n" for key in sorted(record)).encode())
                    observation = root / "observation.txt"
                    observation.write_text("TXPLANE_ACCEPTANCE_OBSERVATION " + shlex.join(
                        f"{key}={value}" for key, value in record.items()))
                    env = {key: str(fixture) for key in (
                        "KERNEL_V1_ELF", "KERNEL_V2_ELF", "MARKET_BPA", "TRUST_GROUP_BPA", "ENTRYPROBE_BPA",
                        "FIB_BPA", "CALL_ROUTER_BPA", "GOVERNANCE_BPA", "FUNCTION_KCALL_BPA",
                        "FUNCTION_MODULE_TXAR", "SECURITY_MODULE_TXAR", "KCALL_SECURITY_MODULE_TXAR",
                        "FUNCTION_SECURITY_MODULE_TXAR",
                        "EFFECT_SECURITY_MODULE_TXAR", "CROSS_DOMAIN_SECURITY_MODULE_TXAR",
                        "T8_SECURITY_UPGRADE_TXAR")}
                    env.update(TARGET_DIR=tmp, CHAIN_ASSETS=tmp, RUN_ID="test", SOURCE_COMMIT="frozen",
                               OBSERVER_VALIDATION_LOG=str(root / "validation.log"))
                    result = run(["observer_case_valid"],
                                 f"observer_case_valid {shlex.quote(str(observation))} {case}", env)
                    diagnostic = (root / "validation.log").read_text() + result.stderr
                    self.assertEqual(result.returncode, 0 if mutation == "none" else 1, diagnostic)
                    if mutation != "none":
                        self.assertIn("Kernel", diagnostic)


if __name__ == "__main__":
    unittest.main()
