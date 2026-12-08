"""Frozen E02 requirements; not populated from observed results.

04 §5.1/§5.2: native authority, lifecycle, enforcement. §5.3: adapter
counterfactuals and versioned cross-layout equivalence. IDs are semantic, not quotas.
"""
CONTRACT = "e02-equivalence-v5-grant-family-20261119"
# The original 146 cases and the six supplemental LINEAGE cases are reported separately.
# Historical evidence keeps its own sealed oracle and contract identity.
PROTOCOL_ADAPTER = "e02-r01-lineage-v5"
SUITE = 7
DESIGN = "42a1765f81f92b9199df1104632102550fa64c24"
DESIGN_REVISION_SHA256 = '4f2aa37e986426eb9c0593afe208a7d127a0eb1e2eacae08aef0a3fd1eee01eb'
# Legacy manifests keep an opaque revision digest. Current preparations bind the
# reviewed machine contract, never editorial markdown bytes.
DESIGN_CONTRACT_SHA256 = 'cdc0ef6a65c80b55839f7d58d160a3a8caf0c2e10e9938dfa4f99deb88ec6578'
CONDITIONS = ("fresh", "replay", "history")
GAS_POLICY = dict(schedule="TXPLANE_GAS_SCHEDULE_V1", instruction_prices=[1, 3, 4],
                  hcall_family_prices={"80":64,"81":128,"82":256,"83":512,"84":256},
                  effect_observe=dict(call="0x84000003",base=64,per_object=8,per_bitmap_byte=4),
                  buffer_word=1, gas_price=1, budget=8000000,
                  actual_gas_equal_across_layouts=False, within_layout_exact=True)
SOURCES = {
    "bound": dict(entry=0, source=1, policy=0xffffffff, key=1, owner="contract:100", binding=101),
    "owned": dict(entry=1, source=0, policy=3, key=1, owner="account:42", binding=None),
    "read": dict(entry=2, source=0, policy=1, key=0, owner="account:42", binding=None),
    "write": dict(entry=3, source=0, policy=2, key=0, owner="account:42", binding=None),
    "policy_allow": dict(entry=4, source=0, policy=16, key=0, owner="account:42", binding=None),
    "policy_deny": dict(entry=5, source=0, policy=17, key=0, owner="account:42", binding=None),
    "policy_escalate": dict(entry=6, source=0, policy=18, key=0, owner="account:42", binding=None),
}
# name, opcode, object source, terminal, reference transition, evidence obligations
OPERATIONS = (
    ("read-borrow", 0, "read", "Completed", "same", ["ro-share", "revoke"]),
    ("write-borrow", 1, "write", "Completed", "write", ["private-clone", "suspend", "revoke"]),
    ("acquire-query", 2, "owned", "Completed", "acquire", ["lookup"]),
    ("linear-move", 3, "owned", "Completed", "move", ["linear"]),
    ("create", 4, "owned", "Completed", "create", ["create"]),
    ("delete", 5, "owned", "Completed", "delete", ["delete"]),
    ("create-delete", 6, "owned", "Completed", "create-delete", ["create", "delete"]),
    ("address-recipient", 7, "owned", "Completed", "address", ["recipient"]),
    ("revoked-view", 8, "owned", "UserError", "rollback", ["stale-view", "trap"]),
    ("parent-resume", 9, "write", "Completed", "write", ["suspend", "revoke", "resume"]),
    ("ro-store", 10, "read", "UserError", "rollback", ["ro-share", "trap"]),
    ("range-read", 11, "read", "UserError", "rollback", ["trap"]),
    ("zero-binding-key", 12, "owned", "UserError", "rollback", ["lookup"]),
    ("borrow-delete", 13, "write", "UserError", "rollback", ["delete"]),
    ("duplicate-move", 14, "owned", "UserError", "rollback", ["linear"]),
    ("address-as-code", 15, "owned", "UserError", "rollback", ["recipient"]),
    ("recursive-owner", 16, "owned", "UserError", "rollback", ["recipient"]),
    ("short-address", 17, "owned", "UserError", "rollback", ["recipient"]),
    ("undeclared-type", 18, "owned", "UserError", "rollback", ["create"]),
    ("absent-query", 19, "owned", "Completed", "acquire", ["lookup"]),
    ("deleted-query", 20, "owned", "Completed", "delete", ["delete", "lookup"]),
    ("legacy-create-key", 21, "owned", "UserError", "rollback", ["create"]),
    ("write-abort", 22, "owned", "UserError", "rollback", ["atomic"]),
    ("borrow-transfer", 23, "read", "UserError", "rollback", ["recipient"]),
    ("unsuspended-parent", 25, "write", "UserError", "rollback", ["policy-bound"]),
    ("live-derived-delete", 26, "owned", "UserError", "rollback", ["delete", "live-child"]),
    ("cross-object-page", 27, "owned", "UserError", "rollback", ["create", "trap"]),
)


def semantic_identity():
    import hashlib
    import json
    value=manifest('paper');value.pop('design_revision')
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def matrix():
    rows = []
    def add(layout, name, op=0, entry=None, terminal="Completed", transition="same",
            obligations=(), mutation="none", boundary="none", pair=None, length=4096,
            comparison="native", settle=False):
        rows.append(dict(id=f"{layout}.{name}", unit=f"E02-{layout.upper()}", layout=layout,
                         operation=name, op=op, entry=entry or ("bound" if layout == "bind" else "read"),
                         terminal=terminal, transition=transition, obligations=list(obligations),
                         mutation=mutation, boundary=boundary, pair=pair, length=length,
                         limit=8000000, caller=42, type=0x80000001, version=0,
                         comparison=comparison, settle=settle))
    for name, op, entry, terminal, transition, obligations in OPERATIONS:
        for layout in ("bind", "object"):
            add(layout, name, op, "bound" if layout == "bind" else entry,
                terminal, transition, obligations)
    for size in (16, 4095, 4097):
        for layout in ("bind", "object"):
            add(layout, f"read-size-{size}", obligations=["ro-share", "revoke"],
                length=size)
    for name in ("missing_binding", "wrong_key", "wrong_owner", "wrong_type", "wrong_domain", "forged_code_owner"):
        add("bind", name, terminal="NativeReject", transition="rollback", mutation=name, boundary="ledger-snapshot")
    for name in ("stale_version", "wrong_caller"):
        add("object", name, terminal="NativeReject", transition="rollback", mutation=name, boundary="transaction")
    for name in ("version", "range", "duplicate_binding", "zero_key", "rights", "remove_binding", "wrong_contract"):
        add("bind", f"adapter-{name}", terminal="BoundaryReject", transition="rollback", mutation=name, boundary="package")
    for name in ("transfer", "revoke", "type_directory"):
        add("object", f"adapter-{name}", terminal="BoundaryReject", transition="rollback", mutation=name, boundary="package")
    add("object", "transport-copy", length=4095, mutation="copy", boundary="transport", obligations=["ro-share", "copy"])
    add("object", "ro-request-rw", 24, terminal="UserError", transition="rollback", obligations=["rights-bound"])
    add("object", "source-store", 28, terminal="UserError", transition="rollback", obligations=["trap", "source-immutable"])
    for mode in ("allow", "deny", "escalate"):
        add("object", f"policy-{mode}", entry=f"policy_{mode}",
            terminal="Completed" if mode == "allow" else "UserError",
            transition="same" if mode == "allow" else "rollback", obligations=["policy"])
    for name in ("policy_replace", "governance"):
        add("object", name, mutation=name, boundary="configuration", obligations=["policy-lock"])
    # The original native inventory remains intact. Paired workloads start with
    # the SAME domain-owner Grant (R/W, key 1) after independently checked ingress.
    # Successful non-disposing operations explicitly deliver to a common address;
    # neither ownership effects nor object versions are erased by the oracle.
    for name, op, _, terminal, transition, obligations in OPERATIONS:
        for layout in ("bind", "object"):
            settle = terminal == "Completed" and transition not in ("move", "address", "delete")
            add(layout, "paired-"+name, op, "bound" if layout=="bind" else "owned",
                terminal, transition, obligations, pair=name,
                comparison="final-state" if terminal=="Completed" else "rollback", settle=settle)
    for size in (16,4095,4097):
        for layout in ("bind","object"):
            add(layout, f"paired-read-size-{size}", entry="bound" if layout=="bind" else "owned",
                obligations=["ro-share","revoke"], pair=f"read-size-{size}", length=size,
                comparison="final-state", settle=True)
    for name, op, terminal in (("family-release", 29, "Completed"),
                               ("family-successor", 30, "Completed"),
                               ("family-rejected-loan", 31, "UserError")):
        for layout in ("bind", "object"):
            successful = terminal == "Completed"
            add(layout, name, op, "bound" if layout == "bind" else "owned", terminal,
                "address" if successful else "rollback", ["callback-family"], pair=name,
                comparison="final-state" if successful else "rollback", length=16)
            rows[-1].update(unit="E02-FAMILY", trace_level="lineage")
    assert len({r["id"] for r in rows}) == len(rows)
    return rows


def manifest(profile="paper", selected=None, *, legacy_revision=False):
    rows = matrix()
    if selected:
        rows = [r for r in rows if r["id"] == selected or r["unit"] == selected]
        if not rows:
            raise ValueError("unknown E02 case")
    return dict(schema=5, contract=CONTRACT, protocol_adapter=PROTOCOL_ADAPTER,
                suite=SUITE, design=DESIGN, profile=profile,
                conditions=list(CONDITIONS if profile == "paper" else ("fresh",)),
                sources=SOURCES, cases=rows, complete_matrix=rows == matrix(),
                precursor=dict(op=0, entry="bound-or-read", limit=8000000),
                compare=["authority", "result", "state", "effects", "events", "status", "failure"],
                accounting=GAS_POLICY,
                design_revision=(dict(sha256=DESIGN_REVISION_SHA256) if legacy_revision
                                 else dict(contract=CONTRACT, semantic_sha256=DESIGN_CONTRACT_SHA256)),
                equivalence_scope="root-authority/lifecycle; success final business state, failure exact native rollback",
                claims_not_supported=["transaction/full", "cross-layout gas equality", "arbitrary-budget outcome equality"],
                claims="E02 only; SciencePass not evaluated")
