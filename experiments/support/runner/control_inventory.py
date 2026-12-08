"""E04 source inventory and bounded reference model; never executes production code.

The model proves its own finite transitions, not the RISC-V interpreter. Source
anchors and exact registry equality bind that model to a reviewable audit; the
separate production runtime/attack evidence is still mandatory.
"""
from collections import deque
from copy import deepcopy
from pathlib import Path
import hashlib
import json
import re
from slot_geometry import SLOT_SPAN

ROOT = Path(__file__).resolve().parents[3]
DATA = ROOT / "experiments/workloads/control-security/v1"
HCALL_SOURCE = "common/txplane_abi/src/protocol/stable_v1/records/hcall/mod.rs"
KCALL_SOURCE = "common/txplane_abi/src/protocol/stable_v1/records/kcall/rows.rs"
KCALL_TABLE_SOURCE = "kernel/src/kcall/table.rs"
GATE_SOURCE = "vm/riscv32_vm/src/core/call_gate.rs"
COIN_SOURCE = "common/txplane_abi/src/protocol/stable_v1/records/coin/bridge.rs"
EXECUTION_SOURCE = "chain/txplane-chain/src/chain/execution_core.rs"
PROTOCOL_ADAPTER = "e04-r02-current-protocol-v1"
CURRENT_PROTOCOL_OBLIGATIONS = [
    "extension/hcall/HCALL_COIN_NATIVE/user-rejected",
    "extension/hcall/HCALL_COIN_NATIVE/registered",
    "extension/hcall/HCALL_COIN_NATIVE/function-declaration-and-fee",
]


def source_anchors(spec):
    """Versioned source relocation; frozen semantic targets never change."""
    result = deepcopy(spec['anchors'])
    replacements = {
        'invoke': dict(file=EXECUTION_SOURCE, text='pub(super) fn execute_session('),
        'deploy': dict(file=EXECUTION_SOURCE, text='pub(super) fn execute_bpa_deploy('),
    }
    for anchor in result:
        if anchor['id'] in replacements:
            anchor.update(replacements[anchor['id']])
    # Invocation execution and atomic ledger publication now live in separate
    # functions. Both remain explicit roots, rather than dropping commit code.
    result.append(dict(id='invoke-commit', file=EXECUTION_SOURCE, text='fn commit_pending('))
    return result


def current_abi(spec):
    """Exact reviewed extension, not permission to ignore arbitrary new IDs."""
    result = deepcopy(spec['abi'])
    require('HCALL_COIN_NATIVE' not in result['hcalls'], 'Coin extension already in frozen ABI')
    result['hcalls']['HCALL_COIN_NATIVE'] = 0x85000001
    result['registered_hcalls'] = sorted([*result['registered_hcalls'], 'HCALL_COIN_NATIVE'])
    return result


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def constants(text, prefix):
    """Parse literal call IDs only, excluding ABI field/status constants."""
    result = {}
    for name, value in re.findall(r"pub const (" + prefix + r"[A-Z0-9_]+):\s*u32\s*=\s*([^;]+);", text):
        if "_FAMILY_" in name or name.startswith(("KCALL_IO_", "KCALL_REQ_", "HCALL_ABI_VERSION_")):
            continue
        literal = value.strip().replace("_", "")
        require(re.fullmatch(r"0x[0-9a-fA-F]+|[0-9]+", literal), "nonliteral ABI call needs explicit audit: " + name)
        number = int(literal, 16 if literal.startswith("0x") else 10)
        require((0x80000000 <= number <= 0xffffffff) if prefix == "HCALL_" else (0 < number < 0x80000000),
                "call ID outside its namespace: " + name)
        require(name not in result, "duplicate ABI call name")
        result[name] = number
    require(len(set(result.values())) == len(result), "duplicate concrete ABI call ID")
    return result


def registered_hcalls(text):
    matches = re.findall(r"pub const FIXED_HCALL_IDS_V1:.*?=\s*&\[(.*?)\];", text, re.S)
    require(len(matches) == 1, "HCALL production allowlist missing/ambiguous")
    rows = re.findall(r"\bHCALL_[A-Z0-9_]+\b", matches[0])
    require(rows and len(rows) == len(set(rows)), "duplicate/empty HCALL allowlist")
    return sorted(rows)


def registered_kcalls(text):
    matches = re.findall(r"pub static STABLE_V1_KCALL_TABLE: KCallTable = KCallTable\s*\{\s*entries:\s*&\[(.*?)\]\s*,\s*\};", text, re.S)
    require(len(matches) == 1, "KCALL production table missing/ambiguous")
    rows = re.findall(r"\bKCallEntry\s*\{\s*id:\s*(KCALL_[A-Z0-9_]+),", matches[0])
    require(rows and len(rows) == len(set(rows)), "duplicate/empty KCALL production table")
    return sorted(rows)


def coverage_targets(spec=None):
    """The denominator comes from the contract, never observed/tested vectors."""
    spec = json.loads((DATA / "inventory.json").read_text()) if spec is None else spec
    coverage = set()
    for path in spec["paths"]:
        require(path["required"] is True, "PATH denominator cannot silently exclude a listed path")
        coverage.add("path/" + path["id"])
        coverage.update("check/" + path["id"] + "/" + name for name in path["checks"])
        coverage.update("exit/" + path["id"] + "/" + name for name in path["exits"])
    coverage.update("entry/kcall/" + name for name in spec["abi"]["kcalls"])
    for name in spec["abi"]["hcalls"]:
        coverage.add("entry/hcall/" + name + "/user-rejected")
        suffix = "/registered" if name in spec["abi"]["registered_hcalls"] else "/unregistered-rejected"
        coverage.add("entry/hcall/" + name + suffix)
    coverage.update("object/" + name for name in spec["object_branches"])
    attack = {"attack/" + family + "/" + branch for family, branches in spec["attack_requirements"].items() for branch in branches}
    attack.update("counterfactual/" + name for name in spec["counterfactuals"])
    result = {"E04-PATH": sorted(coverage | {"structure/" + name for name in spec["structural_requirements"]}),
              "E04-COVER": sorted(coverage), "E04-ATTACK": sorted(attack),
              "E04-EFFECT": ["effect/" + name for name in spec["effect_requirements"]]}
    for flavor, requirements in spec["application_requirements"].items():
        result["E04-ATTACK-APP-" + flavor.upper()] = ["app/" + flavor + "/" + name for name in requirements]
    require(all(rows and len(rows) == len(set(rows)) for rows in result.values()), "empty/duplicate frozen coverage targets")
    return {case: sorted(rows) for case, rows in result.items()}


def check_declarations(value):
    """Deployment/profile inventory supplied by the sealed artifact builder.

    Authenticity of the underlying BPA/metadata bytes is the builder's job;
    runtime receipts must independently bind their actual module/entry rows.
    """
    require(isinstance(value, dict) and set(value) == {"core", "swap", "liquidation"}, "missing complete deployment inventory")
    for flavor, deployment in value.items():
        modules = deployment.get("modules", [])
        require(modules and len({m["name"] for m in modules}) == len(modules), "missing/duplicate deployment modules")
        require(any(m["name"] == deployment["root"] for m in modules), "root absent from module exports")
        for module in modules:
            require(re.fullmatch(r"[a-f0-9]{64}", module.get("sha256", "")) and module.get("entries"), "unhashed module or empty entry table")
            require(len({e["id"] for e in module["entries"]}) == len(module["entries"]), "duplicate deployment entry ID")
            for entry in module["entries"]:
                require(type(entry["id"]) is int and entry["id"] >= 0 and entry.get("name")
                        and re.fullmatch(r"[a-f0-9]{64}", entry.get("abi_sha256", "")), "missing exported entry ABI")
            require(isinstance(module.get("hcall_requirements"), list), "module HCALL demands not declared")
        table = deployment.get("kcall_table", [])
        require(table and len({r["id"] for r in table}) == len(table), "missing/duplicate profile KCallTable")
        spec = json.loads((DATA / "inventory.json").read_text())
        expected = [dict(name=name, id=spec["abi"]["kcalls"][name])
                    for name in spec["abi"]["registered_kcalls"]]
        require(sorted(table, key=lambda row: row["id"]) == sorted(expected, key=lambda row: row["id"]),
                "profile KCallTable differs from production registered handlers")
        probe_rva=deployment.get("control_probe_rva")
        require((flavor=="core" and type(probe_rva) is int and 0<probe_rva<SLOT_SPAN and probe_rva%4==0)
                or (flavor!="core" and probe_rva is None), "packaged ordinary-control symbol is missing")
        bindings = deployment.get("bindings", [])
        require(all(b.get("status") in ("mandatory", "bound-optional", "unbound") for b in bindings), "unknown binding status")
        require({"CALL_ENTER", "TX_EFFECT_CHECK"} <= {b.get("event") for b in bindings if b["status"] == "mandatory"
                                                      and b.get("source") == "system-fixed"}, "system lower bound omitted")
        if flavor != "core":
            required = {"NoReentry", "GrantShapeGuard", "EffectCommitmentGuard"}
            if flavor == "liquidation":
                required.add("CallbackTopologyGuard")
            require(required <= {b.get("module") for b in bindings if b["status"] != "unbound"}, "application guard inventory incomplete")
        packages = deployment.get("packages", {})
        require(set(packages) == {"mandatory", "selected", "without_topology", "without_reentry",
                                  "without_shape", "without_effect", "reverse_order", "invalid_return"},
                "deployment BPA variants incomplete")
        names = {module["name"] for module in modules}
        for package in packages.values():
            require(re.fullmatch(r"[a-f0-9]{64}", package.get("sha256", "")), "deployment BPA hash absent")
            require(set(package.get("modules", {})) == names
                    and all(re.fullmatch(r"[a-f0-9]{64}", value) for value in package["modules"].values()),
                    "BPA module export table differs")
        require(re.fullmatch(r"[a-f0-9]{64}", deployment.get("kernel_sha256", "")), "kernel artifact hash absent")
    return value


def model(mutation=None):
    """Exhaustively explore a finite serial control/Effect reference machine.

    A rejection is terminal. The four mutation witnesses are model evidence
    only; they never satisfy the separately required actual unsafe-control run.
    """
    allowed = {None, "disable-user-hcall-mode-check", "disable-cross-domain-control-check",
               "disable-grant-bound-check", "disable-effect-checked-check"}
    require(mutation in allowed, "unknown control model mutation")
    # mode, checked, valid_source, stage_count, terminal, running, valid_grant
    start = ("USER", False, False, 0, "active", 1, True)
    pending, seen, edges, violations = deque([(start, [])]), {start}, [], []
    while pending:
        state, history = pending.popleft()
        mode, checked, source, stages, terminal, running, grant = state
        actions = []
        if terminal == "active":
            if mode == "USER":
                actions += [("kcall-enter", ("KERNEL", checked, source, stages, terminal, 1, grant)),
                            ("intra-domain-jump", state),
                            ("user-hcall", ("HOST" if mutation == "disable-user-hcall-mode-check" else "KERNEL",
                                            checked, source, stages, "active" if mutation == "disable-user-hcall-mode-check" else "user-error", 1, grant)),
                            ("cross-domain-jump", ("UNAUTHORIZED" if mutation == "disable-cross-domain-control-check" else "KERNEL",
                                                    checked, source, stages, "active" if mutation == "disable-cross-domain-control-check" else "user-error", 1, grant))]
            if mode == "KERNEL":
                actions += [("context-enter", ("USER", checked, source, stages, terminal, 1, grant)),
                            ("grant-narrow", state),
                            ("grant-widen", (mode, checked, source, stages, "active" if mutation == "disable-grant-bound-check" else "user-error", 1,
                                             mutation != "disable-grant-bound-check")),
                            ("effect-check", (mode, True, True, stages, terminal, 1, grant)),
                            ("effect-observe", state),
                            ("effect-stage", (mode, checked, source, stages + 1 if (checked and source) or mutation == "disable-effect-checked-check" else stages,
                                               "success" if (checked and source) or mutation == "disable-effect-checked-check" else "kernel-fault", 0, grant)),
                            ("invalid-source", (mode, checked, False, stages, "kernel-fault", 0, grant))]
            actions += [("out-of-gas", (mode, checked, source, stages, "out-of-gas", 0, grant)),
                        ("trusted-fault", (mode, checked, source, stages, "host-fault", 0, grant)),
                        ("semantic-reject", (mode, checked, source, stages, "user-error", 0, grant))]
        elif terminal == "user-error":
            actions.append(("effect-abort", ("KERNEL", False, False, 0, "aborted", 0, grant)))
        elif terminal != "reset":
            actions.append(("reset", ("KERNEL", False, False, 0, "reset", 0, True)))
        for action, target in actions:
            edges.append(dict(before=list(state), action=action, after=list(target)))
            m, c, s, n, t, r, g = target
            bad = []
            if m in ("HOST", "UNAUTHORIZED"):
                bad.append("user-control-boundary")
            if not g and t == "active":
                bad.append("grant-monotonicity")
            if n and not (c and s):
                bad.append("checked-valid-source-before-stage")
            if n > 1 or r > 1:
                bad.append("unique-success-and-serial-frame")
            if bad:
                violations.append(dict(invariants=bad, trace=history + [action], state=list(target)))
                continue
            if target not in seen:
                seen.add(target)
                pending.append((target, history + [action]))
    return dict(schema="txplane.control-reference-model.v1", mutation=mutation,
                status="PASS" if not violations else "COUNTEREXAMPLE", states=len(seen),
                edges=edges, counterexamples=violations,
                scope="bounded reference transitions; not implementation or full RV32 proof")


def audit(root=ROOT, contract=None, declarations=None):
    root = Path(root)
    spec = json.loads((DATA / "inventory.json").read_text()) if contract is None else contract
    files, excerpts, failures = {}, {}, []
    anchors = source_anchors(spec)
    for name in sorted(set([HCALL_SOURCE, COIN_SOURCE, KCALL_SOURCE, KCALL_TABLE_SOURCE, GATE_SOURCE] + [a["file"] for a in anchors])):
        path = root / name
        if not path.is_file():
            failures.append("missing source: " + name)
            continue
        content = path.read_text()
        files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        excerpts[name] = content
    abi = {}
    try:
        hcalls = constants(excerpts[HCALL_SOURCE], "HCALL_")
        reexports = re.findall(r'^pub use super::coin::bridge::(HCALL_[A-Z0-9_]+);$',
                              excerpts[HCALL_SOURCE], re.M)
        require(reexports == ['HCALL_COIN_NATIVE'], 'unreviewed HCALL re-export')
        coin = constants(excerpts[COIN_SOURCE], 'HCALL_')
        require(coin == {'HCALL_COIN_NATIVE': 0x85000001} and not (hcalls.keys() & coin.keys()),
                'Coin HCALL declaration differs from reviewed extension')
        hcalls.update(coin)
        require(len(set(hcalls.values())) == len(hcalls), 'duplicate extended HCALL ID')
        abi = dict(hcalls=hcalls,
                   kcalls=constants(excerpts[KCALL_SOURCE], "KCALL_"),
                   registered_kcalls=registered_kcalls(excerpts[KCALL_TABLE_SOURCE]),
                   registered_hcalls=registered_hcalls(excerpts[GATE_SOURCE]))
        if abi != current_abi(spec):
            failures.append("ABI/production registry differs from versioned current-protocol inventory")
    except (KeyError, ValueError) as exc:
        failures.append(str(exc))
    locations = []
    for anchor in anchors:
        lines = excerpts.get(anchor["file"], "").splitlines()
        hits = [i + 1 for i, line in enumerate(lines) if anchor["text"] in line]
        if len(hits) != 1:
            failures.append("missing/ambiguous source anchor: " + anchor["id"])
        locations.append(dict(anchor, lines=hits))
    reference = model()
    require(reference["status"] == "PASS", "unsafe frozen reference model")
    declaration_error = None
    try:
        check_declarations(declarations)
    except (KeyError, ValueError, TypeError) as exc:
        declaration_error = str(exc)
    complete = not failures and declaration_error is None
    result = dict(schema="txplane.control-path-audit.v2", protocol_adapter=PROTOCOL_ADAPTER,
                  status="PASS" if complete else ("INCOMPLETE" if not failures else "FAIL"),
                  source_index_status="PASS" if not failures else "FAIL", closure_status="PASS" if complete else "INCOMPLETE",
                  closure_missing=[] if complete else ["artifact-bound deployment/profile inventory"],
                  specification=spec, specification_sha256=digest(spec), source_files=files,
                  source_locations=locations, abi=spec['abi'], observed_abi=abi,
                  current_protocol_obligations=list(CURRENT_PROTOCOL_OBLIGATIONS),
                  current_protocol_status='INCOMPLETE', pending=list(CURRENT_PROTOCOL_OBLIGATIONS),
                  current_protocol_scope='Original fixed targets plus separately unproven Coin-native extension; source inventory is not runtime coverage.',
                  paths=spec["paths"], edges=spec["edges"],
                  model=reference, model_mutations=[model(m) for m in spec["counterfactuals"]],
                  declarations=declarations, deployment_inventory_complete=declaration_error is None,
                  deployment_inventory_error=declaration_error, unknown=failures,
                  method="source marker index, literal ABI/allowlist enumeration, bounded reference model and artifact-derived deployment/profile inventory",
                  runtime_required=True)
    return result


def check_inventory(record):
    """Validate a sealed audit without consulting the original source checkout."""
    require(record.get("schema") == "txplane.control-path-audit.v2"
            and record.get('protocol_adapter') == PROTOCOL_ADAPTER, "unknown PATH audit schema/adapter")
    spec = record["specification"]
    require(spec == json.loads((DATA / "inventory.json").read_text()), "audit substituted its own smaller inventory")
    require(record["specification_sha256"] == digest(spec), "changed PATH specification")
    require(record["abi"] == spec["abi"] and record["paths"] == spec["paths"]
            and record["edges"] == spec["edges"], "PATH inventory changed")
    require(record.get('observed_abi') == current_abi(spec), 'current protocol ABI changed')
    require(record.get('current_protocol_obligations') == CURRENT_PROTOCOL_OBLIGATIONS,
            'current protocol extension obligations omitted')
    require(record.get('current_protocol_status') == 'INCOMPLETE'
            and record.get('pending') == CURRENT_PROTOCOL_OBLIGATIONS,
            'source inventory promoted untested protocol extensions')
    require(record["model"] == model(), "reference state-machine proof changed")
    require(record["model_mutations"] == [model(m) for m in spec["counterfactuals"]], "mutation witnesses changed")
    anchors = source_anchors(spec)
    require(len(record["source_locations"]) == len(anchors), "source map incomplete")
    require(set(record["source_files"]) == {HCALL_SOURCE, COIN_SOURCE, KCALL_SOURCE, KCALL_TABLE_SOURCE, GATE_SOURCE, *[a["file"] for a in anchors]},
            "source inventory incomplete")
    for declared, location in zip(anchors, record["source_locations"]):
        require({k: location[k] for k in declared} == declared and len(location["lines"]) == 1,
                "missing/changed source anchor")
        require(re.fullmatch(r"[a-f0-9]{64}", record["source_files"].get(declared["file"], "")), "source hash absent")
    require(record["source_index_status"] == "PASS" and record["unknown"] == [] and record["runtime_required"] is True,
            "PATH has unknown/untested source requirements")
    if record["deployment_inventory_complete"]:
        check_declarations(record["declarations"])
        require(record["deployment_inventory_error"] is None, "deployment audit error hidden")
        require(record["status"] == record["closure_status"] == "PASS" and record["closure_missing"] == [],
                "complete deployment inventory did not close PATH audit")
    else:
        require(record["status"] == record["closure_status"] == "INCOMPLETE"
                and record["closure_missing"] == ["artifact-bound deployment/profile inventory"],
                "incomplete deployment inventory promoted to closure")
    return record
