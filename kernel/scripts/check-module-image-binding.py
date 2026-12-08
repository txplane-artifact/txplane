#!/usr/bin/env python3
"""Check K20: linked GK module binding and dispatch must not recompute the raw image digest.

Walk the full call graph from real entry points. Allow LTO to inline internal helpers while requiring the security checks.
Usage: python3 -B kernel/scripts/check-module-image-binding.py path/to/kernel.elf
Self-test: python3 -B -m unittest discover -s kernel/scripts -p test_module_image_binding.py
"""

import argparse
import pathlib
import re
import subprocess


ENTRY_ROOT = "minikernel::entry_abi::import_from_tx_input"
BOOT_ROOT = "minikernel::boot::txplane::run"
BOOT_IMPORT = "minikernel::boot::txplane::import_root_entry_metadata"
ENTRY_ADMISSION = "minikernel::execution_profile::admit_entry_security_module"
ENTRY_CHECKS = (
    "minikernel::entry_abi::validate_import_bundle",
    "minikernel::entry_abi::validate_import_entry",
    "minikernel::entry_abi::admit_import_binding_module",
)
TRANSACTION_ROOT = "minikernel::execution_profile::bind_for_transaction"
PROFILE_VALIDATION = "minikernel::execution_profile::validate_profile_for_binding"
PROFILE_PUBLICATION = "minikernel::execution_profile::publish_profile_identity"
BOUND_PROFILE = "minikernel::execution_profile::bound_profile"
BOUND_SYSTEM_HOOK_PROFILE = "minikernel::execution_profile::bound_system_hook_profile"
SYSTEM_HOOK_PRESENCE = "minikernel::execution_profile::has_system_hook"
VIOLATION = "minikernel::execution_profile::violation"
BINDING_ROOTS = (
    PROFILE_VALIDATION,
    ENTRY_CHECKS[2],
    "minikernel::execution_profile::system_hook_binding",
    "minikernel::execution_profile::kcall_hook_binding",
    SYSTEM_HOOK_PRESENCE,
)
REQUIRED_CHECKS = {
    TRANSACTION_ROOT: (PROFILE_VALIDATION, PROFILE_PUBLICATION),
    PROFILE_VALIDATION: (VIOLATION,),
    ENTRY_ROOT: ENTRY_CHECKS,
    # Both narrowed Hook readers must reach the stable complete bound/header/
    # full-seal check. Merely leaving a dead full Profile reader linked is not
    # proof that the optimized readers still verify the current publication.
    BINDING_ROOTS[2]: (BOUND_SYSTEM_HOOK_PROFILE,),
    BINDING_ROOTS[3]: (BOUND_PROFILE,),
    SYSTEM_HOOK_PRESENCE: (BOUND_SYSTEM_HOOK_PROFILE,),
}

# LTO may inline these into the stable admission boundaries above. If retained,
# still inspect them even when a caller uses an inlined copy. Their absence is
# not permission to omit validate_profile_for_binding or Entry admission.
OPTIONAL_BINDING_HELPERS = (
    ENTRY_ADMISSION,
    "minikernel::execution_profile::profile_matches_loaded_modules",
    "minikernel::execution_profile::loaded_row_matches_profile",
    "minikernel::execution_profile::enforce_typed_security_profile",
)


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def instruction_word(text):
    # LLVM prints little-endian bytes; GNU and synthetic listings may use a word.
    byte_match = re.match(r"((?:[0-9a-f]{2}\s+){4})", text)
    if byte_match:
        return int.from_bytes(bytes.fromhex(byte_match[1]), "little")
    word_match = re.match(r"([0-9a-f]{8})\s", text)
    return int(word_match[1], 16) if word_match else None


def parse_graph(assembly):
    graph = {}
    instructions = []
    owners = {}
    current = None
    for line in assembly.splitlines():
        symbol = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if symbol:
            current = symbol[1]
            graph.setdefault(current, set())
        elif current and (instruction := re.match(r"^\s*([0-9a-f]+):\s+(.*)$", line)):
            address = int(instruction[1], 16)
            owners[address] = current
            instructions.append((address, instruction_word(instruction[2]), current, line))

    previous = None
    for address, word, current, line in instructions:
        target = None
        numeric_target = None
        opcode = word & 0x7f if word is not None else None
        if opcode in (0x63, 0x67, 0x6f):
            # Keep nested Rust generic names intact in annotated call/branch edges.
            annotation = re.search(r"<(.+)>\s*$", line)
            if annotation:
                target = re.sub(r"\+0x[0-9a-f]+$", "", annotation[1])
            elif opcode == 0x6f:  # JAL, including JAL x0 tail calls.
                immediate = ((word >> 31) << 20 | ((word >> 12) & 0xff) << 12
                             | ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3ff) << 1)
                numeric_target = (address + signed(immediate, 21)) & 0xffffffff
            elif opcode == 0x63:
                immediate = ((word >> 31) << 12 | ((word >> 7) & 1) << 11
                             | ((word >> 25) & 0x3f) << 5 | ((word >> 8) & 0xf) << 1)
                numeric_target = (address + signed(immediate, 13)) & 0xffffffff
            else:
                destination, source = (word >> 7) & 31, (word >> 15) & 31
                immediate = signed(word >> 20, 12)
                # LLVM 14 leaves RV32 AUIPC/JALR direct calls unannotated.
                # Resolve only an adjacent, same-function matching-register pair.
                # Resolve pairs before RET: a tail call can also use ra as its base.
                if source == 0:
                    numeric_target = immediate & 0xfffffffe
                elif (previous and previous[0] + 4 == address and previous[2] == current
                        and previous[1] is not None and previous[1] & 0x7f in (0x17, 0x37)
                        and (previous[1] >> 7) & 31 == source):
                    base = previous[0] if previous[1] & 0x7f == 0x17 else 0
                    numeric_target = (base + (previous[1] & 0xfffff000) + immediate) & 0xfffffffe
                elif not (destination == 0 and source == 1 and immediate == 0):
                    target = f"unresolved indirect control transfer at 0x{address:08x}"
        elif word is None and re.search(r"\b(?:jalr?|jr|j)\b", line):
            target = f"unparsed control transfer at 0x{address:08x}"
        if numeric_target is not None:
            # A nearest-symbol lookup would incorrectly accept addresses in gaps.
            target = owners.get(numeric_target, f"unresolved direct control transfer to 0x{numeric_target:08x}")
        if target is not None and target != current:
            graph[current].add(target)
        previous = (address, word, current)
    return graph


def check_graph(graph):
    # The import caller remains the required entry even when LTO folds its
    # admission helper into it. Inspect an out-of-line helper as well if linked.
    roots = list(dict.fromkeys((*BINDING_ROOTS, *REQUIRED_CHECKS)))
    roots.extend(symbol for symbol in OPTIONAL_BINDING_HELPERS if symbol in graph)
    if BOOT_IMPORT in graph:
        roots.append(BOOT_IMPORT)
    for root in roots:
        assert root in graph, f"missing required binding symbol: {root}"
    assert not any("canonical_module_digest" in symbol for symbol in graph), "raw module SHA still linked"
    # The Host validates both Profile digests before immutable publication. Guest
    # admission binds that publication and retains Kernel/module constraints;
    # requiring a linked SHA implementation would reinstate the removed rehash.
    assert BOOT_ROOT in graph, f"missing live boot symbol: {BOOT_ROOT}"
    for target in graph[BOOT_ROOT]:
        assert target in graph, f"unresolved boot control transfer: {target}"
    assert TRANSACTION_ROOT in graph[BOOT_ROOT], f"boot bypasses required admission: {TRANSACTION_ROOT}"
    assert graph[BOOT_ROOT] & {BOOT_IMPORT, ENTRY_ROOT}, f"boot bypasses required admission: {ENTRY_ROOT}"
    print(f"K20_CALL_GRAPH PASS root={BOOT_ROOT} required_admission_edges=2")
    for root in roots:
        visited = set()
        pending = [root]
        while pending:
            symbol = pending.pop()
            if symbol in visited:
                continue
            visited.add(symbol)
            assert symbol in graph, f"unresolved binding/dispatch symbol: {root} -> {symbol}"
            assert "compress256" not in symbol, f"deep binding/dispatch reaches SHA: {root} -> {symbol}"
            pending.extend(graph[symbol])
        required_checks = (ENTRY_ROOT,) if root == BOOT_IMPORT else REQUIRED_CHECKS.get(root, ())
        for required in required_checks:
            message = "entry admission lost required check" if root == ENTRY_ROOT else "binding path lost required check"
            assert required in visited, f"{message}: {root} -> {required}"
        print(f"K20_CALL_GRAPH PASS root={root} reachable_symbols={len(visited)}")
    # Complete descriptor/seal validation now occurs once before publication;
    # dispatch reads transaction-admitted immutable tables. Internal row and
    # bound-state comparisons may be inlined. Reachability alone does not prove
    # those comparisons or publication ordering: real-Kernel mutation and
    # lifecycle tests remain required, independently of this no-rehash check.
    # These admission/binding closures must resolve statically; an unknown JALR
    # fails above. Arbitrary module dispatch outside these closures, inlined seal
    # field comparisons, immutable mappings and stack margins remain covered by
    # the separate real-Kernel and T1–T8 acceptance tests.
    # Boot also starts USER/module execution. Check its admission edges above,
    # not the unrelated arbitrary module calls below its enter_root branch.


def check(elf):
    assembly = subprocess.check_output(
        ["llvm-objdump", "-d", "--demangle", str(elf)], text=True
    )
    check_graph(parse_graph(assembly))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=pathlib.Path)
    check(parser.parse_args().elf)
