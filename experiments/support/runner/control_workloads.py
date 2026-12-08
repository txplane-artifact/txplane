"""Frozen E04 deterministic security matrix (no timing-based stopping)."""
from pathlib import Path
import copy
import hashlib
import json

from control_inventory import coverage_targets, digest, encoded, require
from control_cover import TARGETS as DIRECT_HCALL_TARGETS

ROOT = Path(__file__).resolve().parents[3]
WORKLOAD = ROOT / "experiments/workloads/control-security/v1"
CASES = ("E04-PATH", "E04-COVER", "E04-ATTACK", "E04-EFFECT",
         "E04-ATTACK-APP-SWAP", "E04-ATTACK-APP-LIQUIDATION")
FAMILIES = ("target-forge", "grant-forge", "grant-widen", "user-hcall",
            "cross-boundary", "invalid-hcall", "effect-terminal", "resource-failure", "callback-bypass")
MUTATIONS = ("disable-user-hcall-mode-check", "disable-cross-domain-control-check",
             "disable-grant-bound-check", "disable-effect-checked-check")
BINDINGS = ("mandatory", "selected", "without_topology", "without_reentry",
            "without_shape", "without_effect", "reverse_order", "invalid_return")
# These fixed targets need a proof across requests or a host boundary, rather
# than one transaction's evidenced_targets(). The closeout independently
# recomputes each proof from sealed raw; absence remains in the denominator.
_APP_PAIRS = {"wrong-caller", "wrong-ancestor", "reentry", "grant-shape",
              "undeclared-object", "undeclared-recipient", "invalid-return",
              "module-order", "deny-module-removal", "atomic-failure",
              "reject-before-view-or-stage", "cold-warm-replay", "probe-equivalence"}
EXTERNAL_TARGETS = {
    "E04-COVER": {"check/cross-boundary-control/entry-table",
                  "check/gas-fee/checked-arithmetic",
                  "check/object-access/Grant", "check/object-access/rights",
                  "check/kernel-hcall/phase", "check/kernel-hcall/caller",
                  "entry/hcall/HCALL_COMPUTE_BLAKE2S_256/unregistered-rejected",
                  "entry/hcall/HCALL_COMPUTE_BLS12381_G2_VERIFY/unregistered-rejected",
                  "entry/hcall/HCALL_CONTEXT_GET_GAS_LEFT/unregistered-rejected",
                  "entry/hcall/HCALL_COMPUTE_SHA256/registered",
                  "entry/hcall/HCALL_COMPUTE_ED25519_VERIFY/registered"}
                 | {'entry/hcall/HCALL_MEMORY_'+name+'/registered' for name in
                    ('ALLOC_ZERO','CLONE_SPAN','ZERO_SPAN','BIND_GLOBAL','SET_VIEW_PERM',
                     'UNBIND_GLOBAL','DROP_SPAN','CREATE_VIEW','DESTROY_VIEW')}
                 | DIRECT_HCALL_TARGETS,
    "E04-ATTACK": {"attack/user-hcall/boundary-parameters",
                   "attack/grant-forge/boundary-parameters", "attack/grant-widen/boundary-parameters",
                   "attack/target-forge/target", "attack/target-forge/boundary-parameters",
                   "attack/target-forge/contract-handle", "attack/target-forge/entry-id",
                   "attack/invalid-hcall/caller", "attack/invalid-hcall/phase",
                   "attack/invalid-hcall/unregistered-id", "attack/invalid-hcall/boundary-parameters",
                   "attack/cross-boundary/boundary-parameters",
                   "attack/resource-failure/cleanup", "attack/resource-failure/boundary-parameters",
                   "attack/callback-bypass/bound-hook", "attack/callback-bypass/wrong-ancestor",
                   "attack/callback-bypass/repeated-callback", "attack/callback-bypass/boundary-parameters",
                   "attack/grant-widen/rights", "attack/grant-widen/lifetime",
                   "attack/grant-widen/ownership", "attack/grant-widen/scope",
                   "attack/grant-forge/object-id", "attack/grant-forge/grant-id",
                   "attack/grant-forge/parent-grant", "attack/invalid-hcall/module-abi",
                   "attack/effect-terminal/before-check", "attack/effect-terminal/invalid-source",
                   "attack/effect-terminal/boundary-parameters",
                   "attack/effect-terminal/duplicate-stage",
                   "attack/effect-terminal/abort-after-stage"},
    "E04-EFFECT": {"effect/observe-repeat-readonly", "effect/abort-after-stage-rejected"},
    "E04-ATTACK-APP-SWAP": {"app/swap/" + name for name in _APP_PAIRS},
    "E04-ATTACK-APP-LIQUIDATION": {"app/liquidation/" + name for name in
                                   _APP_PAIRS | {"direct-callback", "capability-validation"}},
}


class IncompleteControlExperiment(ValueError):
    """Required E04 inputs are absent; never a skipped or passing run."""


def read_input(name):
    path = WORKLOAD / name
    try:
        return json.loads(path.read_text())
    except FileNotFoundError as exc:
        raise IncompleteControlExperiment(f"E04 implementation incomplete: required {name} is missing; "
                                          "normal drafts cannot replace the full frozen matrix") from exc
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise IncompleteControlExperiment(f"E04 frozen input is invalid: {name}: {exc}") from exc


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def contract():
    result = read_input("contract.json")
    require(isinstance(result, dict) and result.get("schema") == "txplane.control-security.contract.v1"
            and result.get("cases") == list(CASES),
            "unknown/incomplete E04 contract")
    return result


def vectors():
    rows = read_input("vectors.json")
    try:
        return check_vectors(rows)
    except (KeyError, TypeError, IndexError, ValueError) as exc:
        raise IncompleteControlExperiment("E04 frozen matrix is incomplete or invalid: " + str(exc)) from exc


def genesis_for_variant(variant=None):
    """Independent large-object samples reuse the core deployment only."""
    result = copy.deepcopy(contract()['genesis'])
    if variant is None:
        return result
    require(variant in ('core-cross-page', 'core-cross-page-short'), 'unknown E04 genesis variant')
    length = 8192 if variant == 'core-cross-page' else 4096
    original = bytes.fromhex(result['objects'][0]['data_hex'])
    result['objects'][0]['data_hex'] = (original + bytes((index * 17 + 29) % 256
        for index in range(len(original), length))).hex()
    return result


def check_vectors(rows):
    required = coverage_targets(read_input("inventory.json"))
    require(all(targets <= set(required[case]) for case, targets in EXTERNAL_TARGETS.items()),
            "external host proof was removed from the fixed E04 denominator")
    require(isinstance(rows, list) and rows and len({v["id"] for v in rows}) == len(rows),
            "empty/duplicate control vectors")
    require(set(FAMILIES) <= {v["family"] for v in rows}, "missing attack family")
    require({v["mutation"]["kind"] for v in rows if v["mutation"]} == set(MUTATIONS), "missing causal unsafe control")
    for row in rows:
        require(row["case_ids"] and set(row["case_ids"]) <= set(CASES), "invalid evidence case association")
        require(row["path_targets"] and len(row["path_targets"]) == len(set(row["path_targets"]))
                and isinstance(row["recipe"], dict) and row["recipe"].get("steps"), "incomplete vector input")
        require(row["workload"] in ("core", "swap", "liquidation"), "unknown business workload")
        require(row.get("binding") in BINDINGS, "missing actual BPA binding")
        allowed = set().union(*(set(required[c]) for c in row["case_ids"]))
        require(set(row["path_targets"]) <= allowed, "vector invented an unregistered coverage target")
        for step in row["recipe"]["steps"]:
            require(isinstance(step, dict) and all(step.get(k) for k in ("role", "module", "function", "payload_hex"))
                    and isinstance(step.get("objects"), list),
                    "missing actual transaction recipe")
            require(type(step["limit"]) is int and step["limit"] > 0 and type(step["transaction_id"]) is int
                    and step["transaction_id"] > 1, "invalid transaction budget/identity")
            require(len(bytes.fromhex(step["payload_hex"])) >= 4, "missing guest mode payload")
        require(row["source_mode"] in ("production-real", "controlled-unsafe-production"), "unknown vector authenticity")
        require((row["mutation"] is not None) == (row["source_mode"] == "controlled-unsafe-production"),
                "unsafe mutation disguised as safe sample")
        if row["mutation"] is not None:
            require(row["mutation"] == {"kind": row["mutation"].get("kind")}
                    and row["mutation"]["kind"] in MUTATIONS, "unknown actual source mutation")
        require(row["expected"]["outcome"] in ("commit", "reject", "bypass", "readonly"), "missing independent expectation")
        require(len(row["expected"].get("terminals", [])) == 1, "imprecise expected terminal class")
        steps = row["expected"].get("steps", [])
        require(len(row["recipe"]["steps"]) == 1 or len(steps) == len(row["recipe"]["steps"]),
                "multi-step vector lacks independent per-step predictions")
        for expected in steps:
            require(expected["outcome"] in ("commit", "reject", "readonly", "submission-reject")
                    and (expected["outcome"] == "submission-reject" or len(expected.get("terminals", [])) == 1),
                    "imprecise history/cache prediction")
    missing = {}
    for case, targets in required.items():
        if case == "E04-PATH":
            continue  # structural proof is a separate, non-execution input
        assigned = set().union(*(set(r["path_targets"]) for r in rows if case in r["case_ids"]))
        absent = sorted(set(targets) - assigned - EXTERNAL_TARGETS.get(case, set()))
        if absent:
            missing[case] = absent
    require(not missing, "unassigned frozen coverage requirements: " + json.dumps(missing, ensure_ascii=False))
    return rows


def plan(profile):
    name = profile if isinstance(profile, str) else profile["name"]
    require(name in ("quick", "debug", "paper"), "E04 uses security quick/debug/paper; no performance profile")
    spec, rows = contract(), vectors()
    required = coverage_targets(read_input("inventory.json"))
    targets = sorted(set().union(*(set(targets) for case, targets in required.items() if case != "E04-PATH")))
    return dict(schema="txplane.control-security.plan.v1", contract_id=spec["id"], profile=name,
                seeds=[0, 1, 2] if name == "paper" else [0], repetitions=1, warmup=0,
                vectors=rows, cases=list(CASES), coverage_target=targets, case_targets=required,
                source_contract_sha256=sha(WORKLOAD / "contract.json"),
                workload_sha256=sha(WORKLOAD / "vectors.json"), inventory_sha256=sha(WORKLOAD / "inventory.json"),
                interactions_sha256=sha(WORKLOAD / "interactions.json"),
                stopping="all frozen vectors and seeds; unknown/untested never pass; no latency CI or benefit stopping",
                unsafe_controls_separate=True, probe_modes=["off", "count", "trace"],
                trace_level="LINEAGE", abi_trace_level=2,
                replay_conditions=["cold", "warm", "partial", "evicted", "history"],
                resource_limit=spec["resource_limit"], business_semantics="stubbed", financial_semantics="stubbed")


def draft_plan(profile="quick"):
    """Reviewable normal inputs; deliberately not accepted by request()."""
    name = profile if isinstance(profile, str) else profile["name"]
    require(name in ("quick", "debug", "paper"), "unsupported E04 profile")
    draft = read_input("normal-draft.json")
    require(draft.get("schema") == "txplane.control-normal-draft.v1"
            and draft.get("admitted_as_complete_experiment") is False, "normal draft lost its scope restriction")
    draft["applications"] = read_input("applications.json")
    interactions=read_input("interactions.json")
    require(interactions.get('schema')=='txplane.control-interactions.v1'
            and interactions.get('conditions')==['cold','warm','partial','evicted']
            and len(interactions.get('histories',[]))==5
            and len({row['id'] for row in interactions['histories']})==5,
            'incomplete E04 history/cache interaction schedule')
    history_by_id={row['id']:row for row in draft['histories']}
    for entry in interactions['histories']:
        require(entry['id'] in history_by_id and entry['name']
                and len(history_by_id[entry['id']]['recipe']['steps'])==2,
                'unregistered E04 history/cache interaction')
        for condition in interactions['conditions']:
            row=copy.deepcopy(history_by_id[entry['id']])
            row['id']=entry['id']+'-cache-'+condition
            row['interaction']=entry['name']
            row['status']='frozen-e04-interaction-engineering'
            row['probes']=['trace']
            row['recipe']['steps'][1]['cache']=condition
            row['expected']['steps'][1].pop('require_engine_reused',None)
            draft['cache_pairs'].append(row)
    return dict(schema="txplane.control-security.draft-plan.v1", profile=name, status="INCOMPLETE",
                admitted=False, seeds=[0, 1, 2] if name == "paper" else [0], repetitions=1, warmup=0,
                trace_scope="security-only", trace_level="LINEAGE", abi_trace_level=2, cases=list(CASES),
                case_targets=coverage_targets(read_input("inventory.json")), normal_draft=copy.deepcopy(draft),
                source_contract_sha256=sha(WORKLOAD / "contract.json"),
                draft_sha256=sha(WORKLOAD / "normal-draft.json"),
                applications_sha256=sha(WORKLOAD / "applications.json"),
                interactions_sha256=sha(WORKLOAD / "interactions.json"))


def readiness(profile="quick"):
    """Admission summary, not experimental evidence or a producer capability."""
    selected = None
    try:
        selected = plan(profile)
    except IncompleteControlExperiment as exc:
        pending = [str(exc), "full production vector/oracle correspondence is not implemented",
                   "the complete history/cache/causal matrix has not been frozen and accepted"]
    else:
        pending = ["full frozen production vector matrix has not yet been executed and independently verified",
                   "history/cache/causal interaction evidence has not yet been accepted"]
    return dict(schema="txplane.control-security.readiness.v1", status="INCOMPLETE", admitted=False,
                implementation_complete=False, frozen_matrix_present=selected is not None, pending=pending,
                draft=draft_plan(profile), science_pass=False, artifact_ready=False)


def request(selected, vector_ids, run_id, seed, artifacts, runner_config, setup="fresh-deploy", probe="trace"):
    require(isinstance(selected, dict) and selected.get("schema") == "txplane.control-security.plan.v1",
            "an incomplete normal draft is not an executable E04 plan")
    require(selected == plan(selected["profile"]), "E04 plan differs from frozen workload")
    require(seed in selected["seeds"] and isinstance(run_id, str) and run_id, "unregistered sample identity")
    require(setup in ("fresh-deploy", "ledger-snapshot", "history", "cache-replay")
            and probe in selected["probe_modes"],
            "unregistered execution condition")
    require(vector_ids and len(vector_ids) == len(set(vector_ids)), "empty/duplicate requested vectors")
    lookup = {v["id"]: v for v in selected["vectors"]}
    require(set(vector_ids) <= lookup.keys(), "unknown control vector")
    variants = {lookup[identity].get('genesis_variant') for identity in vector_ids}
    require(len(variants) == 1, 'different genesis variants require independent execution groups')
    variant = next(iter(variants))
    require(variant is None or all(lookup[identity]['workload'] == 'core' for identity in vector_ids),
            'large-object sample escaped its core deployment')
    require(isinstance(artifacts, dict) and artifacts and isinstance(runner_config, dict), "missing frozen build/config")
    rows = []
    for identity in vector_ids:
        source = lookup[identity]
        require(len(source["recipe"]["steps"]) == 1
                or len(source["expected"].get("steps", [])) == len(source["recipe"]["steps"]),
                "history/cache lacks independent per-step expectations")
        # Predictions and derived labels remain in the sealed plan. The
        # producer receives only actual inputs plus auditable identity labels.
        row = {key: copy.deepcopy(source[key]) for key in
               ("id", "family", "case_ids", "path_targets", "recipe", "mutation")}
        row.update(setup=setup, probe=probe, trace_scope="security-only")
        rows.append(row)
    return dict(schema="txplane.control-sequence.request.v1", run_id=run_id, seed=seed,
                contract_id=selected["contract_id"], contract_sha256=selected["source_contract_sha256"],
                plan_sha256=digest(selected), artifacts=copy.deepcopy(artifacts),
                profile=selected["profile"], runner_config=copy.deepcopy(runner_config),
                genesis=genesis_for_variant(variant), vectors=rows)


def check_request(value, selected):
    require(isinstance(value, dict) and isinstance(value.get("vectors"), list) and value["vectors"], "empty/missing control request vectors")
    expected = request(selected, [v["id"] for v in value["vectors"]], value["run_id"], value["seed"],
                       value["artifacts"], value["runner_config"], value["vectors"][0]["setup"], value["vectors"][0]["probe"])
    require(value == expected, "request changed frozen vector/control fields")
    return expected
