"""Verify that the K20 call graph checker accepts inlining and rejects missing security checks or hidden digest calls.

Synthetic disassembly covers inlined and non-inlined calls and nested Rust generic symbols without building or modifying the kernel.
Usage: python3 -B -m unittest discover -s kernel/scripts -p test_module_image_binding.py
Run check-module-image-binding.py on the real ELF. T6-T8 covers runtime behavior.
"""

import contextlib
import importlib.util
import io
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location(
    "module_image_binding", Path(__file__).with_name("check-module-image-binding.py")
)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)

SHA = "sha2::sha256::compress256"
GENERIC = "<kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_record"
NESTED = "<Wrapper<Vec<u32>> as Trait<Vec<u32>>>::resolve"


def valid_graph():
    graph = {symbol: set() for symbol in (*checker.BINDING_ROOTS, SHA)}
    for root, required in checker.REQUIRED_CHECKS.items():
        graph[root] = set(required)
        for symbol in required:
            graph.setdefault(symbol, set())
    graph[checker.BOOT_ROOT] = {checker.TRANSACTION_ROOT, checker.ENTRY_ROOT}
    return graph


def assembly(graph):
    # objdump emits exactly one complete target annotation per instruction.
    return "\n".join(
        "\n".join([f"{index * 64:08x} <{name}>:"]
        + [f"  {index * 64 + offset * 4:08x}: 000000ef  jal 0x0 <{target}>"
           for offset, target in enumerate(sorted(targets), 1)]
        + [f"  {index * 64:08x}: 00008067  ret"])
        for index, (name, targets) in enumerate(graph.items(), 1)
    )


class ModuleImageBindingTests(unittest.TestCase):
    def check(self, graph):
        self.check_listing(assembly(graph))

    def check_listing(self, listing):
        with contextlib.redirect_stdout(io.StringIO()):
            checker.check_graph(checker.parse_graph(listing))

    def test_transaction_admission_survives_inlined_internal_profile_checks(self):
        # Current release LTO folds descriptor/seal checks into this stable
        # validation boundary. Dispatch uses transaction-admitted immutable data.
        validation = "minikernel::execution_profile::validate_profile_for_binding"
        publication = "minikernel::execution_profile::publish_profile_identity"
        entry_checks = (
            "minikernel::entry_abi::validate_import_bundle",
            "minikernel::entry_abi::validate_import_entry",
            "minikernel::entry_abi::admit_import_binding_module",
        )
        graph = {
            checker.BOOT_ROOT: {checker.TRANSACTION_ROOT, checker.ENTRY_ROOT},
            checker.TRANSACTION_ROOT: {validation, publication},
            validation: {checker.VIOLATION}, publication: set(),
            checker.VIOLATION: set(), checker.ENTRY_ROOT: set(entry_checks),
            **{name: set() for name in entry_checks},
            "minikernel::execution_profile::system_hook_binding": {checker.BOUND_SYSTEM_HOOK_PROFILE},
            "minikernel::execution_profile::kcall_hook_binding": {checker.BOUND_PROFILE},
            checker.SYSTEM_HOOK_PRESENCE: {checker.BOUND_SYSTEM_HOOK_PROFILE},
            checker.BOUND_PROFILE: set(), checker.BOUND_SYSTEM_HOOK_PROFILE: set(),
        }
        self.check(graph)

    def test_inlined_admission_keeps_all_checks_in_live_caller(self):
        self.check(valid_graph())

    def test_out_of_line_admission_is_followed_from_live_caller(self):
        graph = valid_graph()
        graph[checker.ENTRY_ADMISSION] = graph[checker.ENTRY_ROOT]
        graph[checker.ENTRY_ROOT] = {checker.ENTRY_ADMISSION}
        self.check(graph)

    def test_missing_entry_caller_is_rejected_even_if_helper_remains(self):
        graph = valid_graph()
        graph[checker.ENTRY_ADMISSION] = graph.pop(checker.ENTRY_ROOT)
        with self.assertRaisesRegex(AssertionError, "missing required binding symbol"):
            self.check(graph)

    def test_entry_must_reach_each_security_check(self):
        for required in checker.ENTRY_CHECKS:
            with self.subTest(required=required):
                graph = valid_graph()
                graph[checker.ENTRY_ROOT].remove(required)
                with self.assertRaisesRegex(AssertionError, "entry admission lost required check"):
                    self.check(graph)

    def test_nested_rust_symbols_preserve_deep_edges(self):
        graph = valid_graph()
        graph[checker.ENTRY_ROOT].add(GENERIC)
        graph[GENERIC] = {NESTED}
        graph[NESTED] = set()
        self.assertEqual(checker.parse_graph(assembly(graph)), graph)
        self.check(graph)
        graph[NESTED].add(SHA)
        with self.assertRaisesRegex(AssertionError, "deep binding/dispatch reaches SHA"):
            self.check(graph)

    def test_each_original_binding_root_still_rejects_sha(self):
        for root in checker.BINDING_ROOTS:
            with self.subTest(root=root):
                graph = valid_graph()
                graph[root].add(SHA)
                with self.assertRaisesRegex(AssertionError, "deep binding/dispatch reaches SHA"):
                    self.check(graph)

    def test_retained_helper_is_checked_even_if_caller_has_inlined_copy(self):
        graph = valid_graph()
        graph[checker.ENTRY_ADMISSION] = {SHA}
        with self.assertRaisesRegex(AssertionError, "deep binding/dispatch reaches SHA"):
            self.check(graph)

    def test_unresolved_target_is_rejected(self):
        graph = valid_graph()
        graph[checker.ENTRY_ROOT].add("unknown::binding_target")
        with self.assertRaisesRegex(AssertionError, "unresolved binding/dispatch symbol"):
            self.check(graph)

    def test_raw_module_digest_cannot_remain_linked(self):
        graph = valid_graph()
        graph["minikernel::canonical_module_digest"] = set()
        with self.assertRaisesRegex(AssertionError, "raw module SHA still linked"):
            self.check(graph)

    def test_verified_publication_does_not_require_guest_sha(self):
        graph = valid_graph()
        del graph[SHA]
        self.check(graph)

    def test_system_hook_readers_reach_the_narrow_complete_identity_boundary(self):
        graph = valid_graph()
        for root in (checker.BINDING_ROOTS[2], checker.SYSTEM_HOOK_PRESENCE):
            self.assertEqual(graph[root], {checker.BOUND_SYSTEM_HOOK_PROFILE})
            self.assertNotIn(checker.BOUND_PROFILE, graph[root])
        self.check(graph)

    def test_each_system_hook_reader_cannot_bypass_the_retained_identity_guard(self):
        for root in (checker.BINDING_ROOTS[2], checker.SYSTEM_HOOK_PRESENCE):
            with self.subTest(root=root):
                graph = valid_graph()
                # The other reader and dead guard still exist. That must not
                # hide a bypass in the selected binding/existence query.
                graph[root].clear()
                with self.assertRaisesRegex(AssertionError, "binding path lost required check"):
                    self.check(graph)

    def test_missing_system_hook_guard_or_presence_reader_is_rejected(self):
        for missing in (checker.BOUND_SYSTEM_HOOK_PROFILE, checker.SYSTEM_HOOK_PRESENCE):
            with self.subTest(missing=missing):
                graph = valid_graph()
                del graph[missing]
                with self.assertRaisesRegex(AssertionError, "missing required binding symbol|unresolved binding/dispatch symbol"):
                    self.check(graph)

    def test_system_hook_guard_closure_rejects_deep_sha_and_unknown_targets(self):
        for target, error in ((SHA, "deep binding/dispatch reaches SHA"),
                              ("unknown::hook_identity_target", "unresolved binding/dispatch symbol")):
            with self.subTest(target=target):
                graph = valid_graph()
                graph[checker.BOUND_SYSTEM_HOOK_PROFILE] = {GENERIC}
                graph[GENERIC] = {NESTED}
                graph[NESTED] = {target}
                with self.assertRaisesRegex(AssertionError, error):
                    self.check(graph)

    def test_boot_cannot_bypass_admission_by_leaving_dead_binding_symbols(self):
        for required in (checker.TRANSACTION_ROOT, checker.ENTRY_ROOT):
            with self.subTest(required=required):
                graph = valid_graph()
                graph[checker.BOOT_ROOT].remove(required)
                with self.assertRaisesRegex(AssertionError, "boot bypasses required admission"):
                    self.check(graph)

    def test_retained_boot_import_helper_must_reach_entry(self):
        graph = valid_graph()
        graph[checker.BOOT_ROOT].remove(checker.ENTRY_ROOT)
        graph[checker.BOOT_ROOT].add(checker.BOOT_IMPORT)
        graph[checker.BOOT_IMPORT] = {checker.ENTRY_ROOT}
        self.check(graph)
        graph[checker.BOOT_IMPORT].clear()
        with self.assertRaisesRegex(AssertionError, "binding path lost required check"):
            self.check(graph)

    def test_boot_import_can_inline_while_a_checked_helper_remains_linked(self):
        graph = valid_graph()
        graph[checker.BOOT_IMPORT] = {checker.ENTRY_ROOT}
        self.check(graph)
        graph[checker.BOOT_IMPORT] = {SHA}
        with self.assertRaisesRegex(AssertionError, "deep binding/dispatch reaches SHA"):
            self.check(graph)

    def test_publication_and_entry_cannot_skip_admission_boundaries(self):
        for root, required in (
            (checker.TRANSACTION_ROOT, checker.PROFILE_VALIDATION),
            (checker.TRANSACTION_ROOT, checker.PROFILE_PUBLICATION),
            (checker.PROFILE_VALIDATION, checker.VIOLATION),
        ):
            with self.subTest(root=root, required=required):
                graph = valid_graph()
                # Remove all paths to the chosen check but leave its symbol linked.
                for edges in graph.values():
                    edges.discard(required)
                with self.assertRaisesRegex(AssertionError, "binding path lost required check"):
                    self.check(graph)

    def test_optional_inlined_helpers_still_reject_hidden_sha_when_retained(self):
        for helper in checker.OPTIONAL_BINDING_HELPERS:
            with self.subTest(helper=helper):
                graph = valid_graph()
                graph[helper] = {SHA}
                with self.assertRaisesRegex(AssertionError, "deep binding/dispatch reaches SHA"):
                    self.check(graph)

    def test_unannotated_rv32_calls_and_tail_calls_retain_deep_sha_edges(self):
        for upper_opcode in (0x17, 0x37):  # PC-relative AUIPC and absolute LUI.
            for destination, base in ((1, 1), (0, 1), (0, 5)):
                with self.subTest(upper_opcode=upper_opcode, destination=destination, base=base):
                    graph = valid_graph()
                    graph[checker.TRANSACTION_ROOT].add(GENERIC)
                    graph[GENERIC] = set()
                    listing = assembly(graph)
                    # A low-half negative offset and a high RV32 address exercise
                    # sign extension and 32-bit wraparound in the real LLVM format.
                    caller, target = 0xfffffff0, 0x7f0
                    delta = target - caller if upper_opcode == 0x17 else target
                    high = (delta + 0x800) & 0xfffff000
                    low = (delta - high) & 0xfff
                    upper = high | base << 7 | upper_opcode
                    lower = low << 20 | base << 15 | destination << 7 | 0x67
                    raw = lambda word: word.to_bytes(4, 'little').hex(' ')
                    listing += (f'\n{caller:08x} <{GENERIC}>:\n'
                                f'{caller:08x}: {raw(upper)}  auipc x{base}, 0\n'
                                f'{caller + 4:08x}: {raw(lower)}  jalr x{destination}, -1(x{base})\n'
                                f'{target:08x} <{NESTED}>:\n'
                                f'{target:08x}: 000000ef jal 0x0 <{SHA}>\n')
                    parsed = checker.parse_graph(listing)
                    self.assertIn(NESTED, parsed[GENERIC])
                    with self.assertRaisesRegex(AssertionError, "deep binding/dispatch reaches SHA"):
                        self.check_listing(listing)

    def test_unresolved_indirect_and_out_of_image_targets_fail_closed(self):
        for root in (checker.TRANSACTION_ROOT, checker.ENTRY_ROOT, checker.BOOT_ROOT,
                     checker.BOUND_SYSTEM_HOOK_PROFILE, checker.SYSTEM_HOOK_PRESENCE):
            for body in (
                '00000000: 000500e7 jalr ra, 0(a0)',
                '00000000: 00000297 auipc t0, 0\n00000004: 7ff28067 jalr zero, 2047(t0)',
                '00000000: 00000297 auipc t0, 0\n00000004: 000300e7 jalr ra, 0(t1)',
                '00000000: unknown jalr ra, 0(a0)',
            ):
                with self.subTest(root=root, body=body):
                    listing = assembly(valid_graph()) + f'\n00000000 <{root}>:\n' + body
                    with self.assertRaisesRegex(AssertionError, 'unresolved (binding/dispatch symbol|boot control transfer)'):
                        self.check_listing(listing)

    def test_jalr_zero_base_does_not_reuse_a_discarded_auipc_result(self):
        graph = checker.parse_graph('''00001000 <caller>:
1000: 00001017 auipc zero, 1
1004: 100000e7 jalr ra, 256(zero)
00000100 <callee>:
0100: 00008067 ret
''')
        self.assertEqual(graph, {'caller': {'callee'}, 'callee': set()})

    def test_plain_jal_and_branch_offsets_resolve_without_annotations(self):
        # JAL x0,+8; BEQ x0,x0,-8. Both cross-symbol edges must survive.
        graph = checker.parse_graph('''00001000 <caller>:
1000: 0080006f j 0x1008
00001008 <callee>:
1008: fe000ce3 beq zero, zero, 0x1000
''')
        self.assertEqual(graph, {'caller': {'callee'}, 'callee': {'caller'}})

    def test_cycles_and_branch_offsets_do_not_drop_external_calls(self):
        graph = valid_graph()
        graph[checker.ENTRY_ROOT].add(GENERIC + "+0x4")
        graph[GENERIC] = {checker.ENTRY_ROOT, GENERIC + "+0x8"}
        self.check(graph)


if __name__ == "__main__":
    unittest.main()
