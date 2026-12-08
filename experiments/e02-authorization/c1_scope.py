"""Bounded C1 source inventory and evidence ledger; never a Full C1 verdict.

Source anchors establish reviewable structure, not execution or noninterference.
Runtime entries refer to already sealed/rechecked E02 records; this module does
not replace the independent oracle or invent a lineage validator.
"""
import hashlib
import re
from pathlib import Path

from oracle import digest, evidence


CORE = "chain/txplane-chain/src/chain/execution_core.rs"
GRANT = "kernel/src/grant.rs"
OBJECT = "kernel/src/object_table.rs"
LEDGER = "chain/txplane-chain/src/chain/ledger.rs"
BRIDGE = "chain/txplane-chain/src/vm/backends/txplane_rv32/ledger_bridge.rs"
CONTEXT = "common/txplane_abi/src/protocol/stable_v1/records/ledger/mod.rs"
FORBIDDEN = r"\b(?:ledger_layout|account_model|object_model|is_bind_layout|is_object_layout)\b"
RAW_STRING = re.compile(r'r(#+)?"')
CHAR_LITERAL = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'")

# Only these declarations are audited. Roles identify the actual import
# boundary separately from shared host validation and atomic publication.
ANCHORS = (
    (CORE, "native-root-adapter", ("resolve_object_inputs", "build_object_imports",
        "build_bound_state_access", "validate_root_bound_access", "build_root_argument_access")),
    (CORE, "import-orchestration", ("build_package",)),
    (OBJECT, "ingress-convergence", ("materialize_from_input",)),
    (GRANT, "native-root-adapter", ("mint_bound_state_root", "mint_root_argument_owner")),
    (GRANT, "common-runtime", ("mint_root", "mint_root_with_mapping", "apply_safety_bound",
        "stage_call_object_slots", "commit_staged_call", "publish_grant_projection_in_kcall",
        "publish_grant_projection", "revoke_grant_projection", "prepare_child_return_refs", "rewrite_pending_views",
        "on_child_frame_return", "transfer_object_in_kcall", "delete_object_by_grant_in_kcall")),
    ("kernel/src/grant/transition.rs", "common-runtime", ("consume_owner_in", "transfer", "call")),
    ("kernel/src/grant/authority.rs", "common-runtime", ("effective_status",)),
    ("kernel/src/grant/views.rs", "common-runtime", ("changed", "first_dirty")),
    ("kernel/src/policy/type_authority.rs", "common-runtime", ("user_mapping",)),
    (GRANT, "common-runtime", ("converge_parent_resume", "converge_object")),
    (OBJECT, "common-runtime", ("create_object_in_kcall", "collect_current_effect_object_materials",
        "collect_current_effect_ownership_materials")),
    ("kernel/src/write_epoch.rs", "common-runtime", ("open", "attach_current_effect_compact")),
    ("kernel/src/frame_table.rs", "common-runtime", ("publish_root", "publish_cross_domain")),
    ("kernel/src/hcall/effect.rs", "common-runtime", ("stage_root_success",)),
    ("kernel/src/hook.rs", "common-runtime", ("dispatch_tx_effect_seal",)),
    (BRIDGE, "common-host-validation", ()),  # Resolved from the frozen request type.
    (CONTEXT, "common-host-validation", ("validate_effect_stage_context",)),
    (CORE, "common-commit", ("commit_pending",)),
    (LEDGER, "common-commit", ("commit_execution_materials", "commit_materials_inner", "validate_and_stage")),
)


def _mask_rust(text):
    """Preserve offsets while removing comments/literals for brace matching.

    This is a lexical inventory, not a Rust parser or call-graph analysis.
    Lifetimes remain visible; quoted character literals are masked.
    """
    out = list(text)
    i = 0
    while i < len(text):
        start = i
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
        elif text.startswith("/*", i):
            i += 2
            depth = 1
            while i < len(text) and depth:
                if text.startswith("/*", i):
                    depth += 1; i += 2
                elif text.startswith("*/", i):
                    depth -= 1; i += 2
                else:
                    i += 1
            evidence(depth == 0, "unterminated Rust comment in C1 anchor")
        elif text[i] == "r" and (raw := RAW_STRING.match(text, i)):
            closing = '"' + (raw.group(1) or "")
            end = text.find(closing, raw.end())
            evidence(end >= 0, "unterminated Rust raw string in C1 anchor")
            i = end + len(closing)
        elif text[i] == '"':
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                elif text[i] == '"':
                    i += 1; break
                else:
                    i += 1
        elif text[i] == "'" and (char := CHAR_LITERAL.match(text, i)):
            i = char.end()
        else:
            i += 1
            continue
        for n in range(start, min(i, len(text))):
            if out[n] != "\n":
                out[n] = " "
    return "".join(out)


def _function(text, masked, symbol):
    matches = list(re.finditer(r"\bfn\s+" + re.escape(symbol) + r"\s*(?:<[^{};]*?>\s*)?\(", masked))
    evidence(len(matches) == 1, "C1 source function absent/ambiguous: " + symbol)
    start = matches[0].start()
    brace = masked.find("{", matches[0].end())
    evidence(brace >= 0, "C1 source function has no body: " + symbol)
    depth, end = 1, brace + 1
    while depth and end < len(masked):
        depth += (masked[end] == "{") - (masked[end] == "}")
        end += 1
    evidence(depth == 0, "C1 source function has unclosed body: " + symbol)
    return start, end


def _materialization_symbol(masked):
    # On older sources materialize_stage only dispatches the decoded request.
    matches = re.findall(r"\bfn\s+(materialize(?:_suite4)?_stage)\s*\(\s*"
                         r"request\s*:\s*&\s*(?:Suite4)?EffectStageRequestV1\b", masked)
    evidence(len(matches) == 1, "C1 typed effect materializer absent/ambiguous")
    return matches[0]


def source_audit(source):
    source = Path(source)
    rows, files, texts = [], {}, {}
    for path, role, symbols in ANCHORS:
        if path not in texts:
            text = (source / path).read_text()
            texts[path] = text, _mask_rust(text)
        text, masked = texts[path]
        files[path] = hashlib.sha256((source / path).read_bytes()).hexdigest()
        if path == BRIDGE:
            materialization = _materialization_symbol(masked)
            symbols = (materialization,)
        for symbol in symbols:
            start, end = _function(text, masked, symbol)
            body = text[start:end]
            rows.append(dict(id=path + "::" + symbol, file=path, function=symbol, role=role,
                start_line=text[:start].count("\n") + 1, lines=body.count("\n") + 1,
                byte_start=len(text[:start].encode()), byte_end=len(text[:end].encode()),
                sha256=hashlib.sha256(body.encode()).hexdigest(), hash_encoding="utf-8-source-bytes",
                layout_specific_identifiers=re.findall(FORBIDDEN, masked[start:end])))

    # These are ordered source responsibilities, not assertions that every
    # listed function ran in every sample or that all edges are direct calls.
    ref = lambda path, symbol: path + "::" + symbol
    shared = [
        ("Object", [ref(OBJECT, "materialize_from_input")]),
        ("Grant", [ref(GRANT, x) for x in ("mint_root", "mint_root_with_mapping", "apply_safety_bound", "stage_call_object_slots", "commit_staged_call")]),
        ("View", [ref(GRANT, x) for x in ("publish_grant_projection_in_kcall", "revoke_grant_projection", "prepare_child_return_refs", "on_child_frame_return", "converge_parent_resume", "converge_object")]),
        ("Ownership", [ref("kernel/src/grant/transition.rs", x) for x in ("call", "transfer", "consume_owner_in")]
            + [ref("kernel/src/grant/authority.rs", "effective_status"), ref("kernel/src/grant/views.rs", "changed"),
               ref("kernel/src/grant/views.rs", "first_dirty"), ref("kernel/src/policy/type_authority.rs", "user_mapping")]),
        ("Effect", [ref("kernel/src/hcall/effect.rs", "stage_root_success"),
            ref(OBJECT, "collect_current_effect_object_materials"),
            ref("kernel/src/write_epoch.rs", "attach_current_effect_compact"),
            ref(OBJECT, "collect_current_effect_ownership_materials"),
            ref("kernel/src/hook.rs", "dispatch_tx_effect_seal"),
            ref(BRIDGE, materialization), ref(CONTEXT, "validate_effect_stage_context")]),
        ("commit", [ref(CORE, "commit_pending"), ref(LEDGER, "commit_execution_materials"),
            ref(LEDGER, "commit_materials_inner"), ref(LEDGER, "validate_and_stage")]),
    ]
    paths = []
    for layout, importer, root in (("bind", "build_bound_state_access", "mint_bound_state_root"),
                                    ("object", "build_root_argument_access", "mint_root_argument_owner")):
        paths.append(dict(layout=layout, applicability="paired V2 natural-owner root; borrowed/custom-policy roots have separate entry rules",
            evidence_kind="source-structure", import_boundary=[ref(CORE, "build_package"),
                ref(CORE, "resolve_object_inputs"), ref(CORE, "build_object_imports"),
                ref(CORE, importer), ref(OBJECT, "materialize_from_input"), ref(GRANT, root)],
            shared_stages=[dict(stage=name, anchors=anchors) for name, anchors in shared]))
    boundary = source / "experiments/e02-authorization/driver/src/boundary.rs"
    boundary_text = boundary.read_text()
    checkpoints = {101: ref(GRANT, "stage_call_object_slots"),
        102: ref(OBJECT, "collect_current_effect_object_materials"),
        103: ref(GRANT, "prepare_child_return_refs"),
        104: GRANT + "::rewrite_pending_views",
        105: ref(OBJECT, "collect_current_effect_ownership_materials")}
    legacy = {(GRANT, name) for name in ("apply_safety_bound", "stage_call_object_slots",
        "publish_grant_projection", "revoke_grant_projection", "prepare_child_return_refs")}
    legacy.update((OBJECT, name) for name in ("collect_current_effect_object_materials",
        "collect_current_effect_ownership_materials"))
    legacy.update((CORE, name) for name in ("resolve_object_inputs", "build_object_imports",
        "build_bound_state_access", "validate_root_bound_access", "build_root_argument_access"))
    original_rows = [r for r in rows if (r["file"], r["function"]) in legacy]
    return dict(scope="listed lexical function bodies only; no whole-program security or execution proof",
        schema="e02-c1-source-paths-v1", functions=original_rows, path_functions=rows, files=files, paths=paths,
        runtime_checkpoint_symbols=checkpoints,
        adapter_lines=len(boundary_text.splitlines()), adapter_sha256=hashlib.sha256(boundary.read_bytes()).hexdigest(),
        adapter_interfaces=["VmFactory::" + n for n in re.findall(r"^    fn ([a-z_]+)\(", boundary_text, re.MULTILINE)],
        adapter_role="experiment mutation wrapper; not production root-import adapter",
        adapter_mutation_interface="VmFactory::create_preloaded",
        native_root_adapter_lines=sum(r["lines"] for r in original_rows if r["role"] == "native-root-adapter"),
        complete_listed_root_boundary_lines=sum(r["lines"] for r in rows if r["role"] == "native-root-adapter"),
        layout_branch_measure="listed identifier scan only; not complete ledger-specific branch count",
        no_layout_permission_branch_in_audited_scope=not any(r["layout_specific_identifiers"] for r in rows if r["role"].startswith("common-")))


def scope_ledger(audit, records, raws):
    """Bind evidence availability and existing oracle checks without promotion.

    Call after normal raw/seal verification. Counts are observations, not a
    newly introduced authorization verdict. Summary replay/pair gates remain
    the pipeline's responsibility.
    """
    evidence(set(records) == set(raws), "C1 scope record/raw inventory mismatch")
    samples, snapshot_read_errors = {}, {}
    selected = {name: [] for name in ("root", "path", "lifecycle", "physical", "mutation", "lineage", "writes", "frames", "grants", "origin")}
    counters = dict(write_provenance_rows=0, frame_records=0, grant_records=0, object_table_writes=0)
    for key in sorted(records):
        record, raw = records[key], raws[key]
        verdict = record.get("oracle", {})
        metrics = verdict.get("metrics", {})
        case = raw.get("case", {})
        obs = raw.get("execution", {}).get("observations", {})
        passed = verdict.get("status") == "pass"
        samples[key] = dict(raw_sha256=record.get("raw_sha256"), oracle_status=verdict.get("status"),
            case=case.get("id"), condition=raw.get("condition"))
        if passed and metrics.get("root_authority"):
            selected["root"].append(key)
        physical = metrics.get("physical", {})
        if passed and {101, 102, 103, 104, 105} <= set(physical.get("pc_tags", [])):
            selected["path"].append(key)
        if passed and physical:
            selected["lifecycle"].append(key)
            if set(case.get("obligations", [])) & {"ro-share", "private-clone", "source-immutable", "trap"}:
                selected["physical"].append(key)
        if passed and case.get("terminal") in ("NativeReject", "BoundaryReject") and raw.get("mutation"):
            selected["mutation"].append(key)
        if passed and (metrics.get("write_lineage") or metrics.get("grant_family", {}).get("writer")):
            selected["lineage"].append(key)
        writes = sum(len(obj.get("writes", [])) for stage in obs.get("effects", []) for obj in stage.get("objects", []))
        # The observer serializes Rust Result<Vec<_>, String>, not Option/Vec.
        # Err and malformed Result shapes remain explicit missing evidence;
        # neither a dictionary's key count nor an error is an observed record.
        decoded = {"frames": 0, "records": 0}
        errors = []
        for index, snapshot in enumerate(obs.get("grant_snapshots", [])):
            for field in decoded:
                result = snapshot.get(field) if isinstance(snapshot, dict) else None
                if isinstance(result, dict) and set(result) == {"Ok"} and isinstance(result["Ok"], list):
                    decoded[field] += len(result["Ok"])
                else:
                    error = result["Err"] if isinstance(result, dict) and set(result) == {"Err"} else "missing or malformed Rust Result<Vec<_>, String>"
                    errors.append(dict(snapshot=index, field=field, error=error))
        frames, grants = decoded["frames"], decoded["records"]
        if errors:
            snapshot_read_errors[key] = errors
        origins = sum(e.get("write", {}).get("tag") == 9 for e in obs.get("vm", []) if e.get("write"))
        for name, count in (("writes", writes), ("frames", frames), ("grants", grants), ("origin", origins)):
            if count:
                selected[name].append(key)
        counters["write_provenance_rows"] += writes
        counters["frame_records"] += frames
        counters["grant_records"] += grants
        counters["object_table_writes"] += origins

    def row(identifier, obligation, group, checked, fields, missing):
        return dict(id=identifier, obligation=obligation,
            status="PARTIAL" if selected[group] else "MISSING", samples=selected[group],
            oracle_checked=checked, raw_fields=fields, missing=missing)

    obligations = [
        row("C1-A", "representative root authority convergence", "root", True,
            ["observations.input.bound/arguments", "observations.vm[].write tags 6,8", "oracle.metrics.root_authority"],
            ["Full representation claim extends beyond the paired V2 natural-owner roots."]),
        row("C1-PATH", "shared runtime path", "path", True,
            ["oracle.metrics.physical.pc_tags", "observations.vm[].kind/call"],
            ["Five instruction checkpoints cover only listed functions; full control-flow/branch completeness is not proven."]),
        row("C1-B", "borrow/transfer/revoke/create/delete and rollback", "lifecycle", True,
            ["observations.vm[].write tag 6", "receipt.events/failure", "after.objects/bindings", "oracle.canonical"],
            ["Grant checks establish selected status transitions, not every parent dependency/generation invariant.",
             "Origin and ancestry are independently checked for the staged lifecycle workloads with write lineage."]),
        row("C1-LINEAGE", "finite Grant/Frame/Origin for staged write epochs",
            "lineage" if selected["lineage"] else "writes", bool(selected["lineage"]),
            ["oracle.metrics.write_lineage", "oracle.metrics.grant_family.writer", "observations.effects[].objects[].writes",
             "observations.grant_snapshots", "observations.vm[].write tags 6,9"],
            ["Applies only to the independently checked W-LIFECYCLE-2 epochs.",
             "Traces without checked lineage give no independent authorization verdict."]),
        row("C1-INGRESS-NEGATIVE", "native and adapter boundary rejection", "mutation", True,
            ["mutation.name/boundary/hit_count/before/after", "oracle.metrics.rejection_stage", "execution.before/after"],
            ["Ingress mutations are not substitutes for forged Effect/write-provenance rejection."]),
        row("C1-D", "physical mapping realization", "physical", True,
            ["source_pages.before/after", "observations.vm[].pages/copy_bytes", "oracle.metrics.physical"],
            ["Selected RO sharing/private clone/immutable source checks do not prove every PTE/TLB or writable-alias transition.",
             "Cross-process transport and complete E07 physical coverage are outside this E02 batch."]),
        dict(id="C1-C", obligation="V2 scoped cross-layout equivalence and exact same-layout replay",
            status="EXTERNAL_GATE", samples=sorted(records), oracle_checked=False,
            raw_fields=["oracle.canonical", "oracle.equivalence", "oracle.metrics.fees"],
            required_summary_fields=["coverage_complete", "replay_status", "xreplay", "accounting_status"],
            missing=["This scope ledger does not recompute pair/replay gates; use the pipeline verification result.",
                     "V2 compares final-state/rollback business scope with separate gas accounting, not equal transaction bytes or gas."]),
    ]
    from contract import matrix
    def bounded(identifier, description, cases, predicate, scope):
        members = {key: raw["case"]["id"] for key, raw in raws.items()
                   if raw.get("case", {}).get("id") in cases}
        checked = [key for key in members if records[key].get("oracle", {}).get("status") == "pass"
                   and predicate(raws[key]["case"], records[key]["oracle"].get("metrics", {}))]
        missing = sorted(cases - set(members.values()))
        unchecked = sorted(set(members) - set(checked))
        return dict(id=identifier, obligation=description, samples=sorted(checked), oracle_checked=bool(checked),
                    status="PASS" if not missing and not unchecked else "PARTIAL" if checked else "MISSING",
                    missing=missing, unchecked_samples=unchecked, scope=scope)

    inventory = matrix()
    obligations.append(bounded("C1-FAMILY", "live loan at ownership transfer in both native layouts",
        {c["id"] for c in inventory if c["unit"] == "E02-FAMILY"}, lambda c, m: m.get("grant_family"),
        "Registered paths and observed conditions only. Independent roots and slot reuse have separate Kernel tests."))
    obligations.append(bounded("C1-DEFINING-WRITER", "imported object written in its defining domain",
        {c["id"] for c in inventory if c["pair"] == "write-borrow"},
        lambda c, m: m.get("root_authority") and any(w["object"] == 0 and w["origin"] == "imported"
            and w["frame"] == 1 for w in m.get("write_lineage", [])),
        "The non-defining owner has a read-only physical mapping. Both native roots delegate the actual write to the definer."))
    obligations.append(bounded("C1-KEYLESS-CREATE", "keyless creation, type admission and retired format rejection",
        {c["id"] for c in inventory if c["pair"] in ("create", "create-delete", "undeclared-type", "legacy-create-key")},
        lambda c, m: m.get("create_request_bytes") == (12 if c["op"] == 21 else 8),
        "Both layouts. Native verdict includes exact effect/ownership or rollback, and the RV32 trap supplies the request length."))
    return dict(schema="e02-c1-scope-v1", full_c1=False, status="PARTIAL" if records else "MISSING",
        source_audit_sha256=digest(audit), samples=samples, observations=counters,
        raw_availability={name: selected[name] for name in ("writes", "frames", "grants", "origin")},
        snapshot_read_errors=snapshot_read_errors,
        obligations=obligations,
        limits=["Source structure and raw availability are distinct from per-run independent validation.",
                "No finite lineage record is claimed to log every individual value write.",
                "A V2 PASS cannot promote any missing obligation to Full C1."])
