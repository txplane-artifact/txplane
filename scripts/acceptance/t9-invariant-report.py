"""Fail-closed invariant verdicts; case PASS never fills missing evidence.

The versioned map freezes evidence obligations, not execution outcomes. Pending
facts may only be removed after their producer and oracle have been implemented.
"""

STATUSES = ("PASS", "FAIL", "BLOCKED", "PARTIAL", "NOT_RUN")


def evaluate_invariants(spec, cases, execution, abi_suite=7):
    def require(condition, message):
        if not condition:
            raise ValueError(message)

    require(spec.get("schema_version") == 1, "unsupported invariant map")
    require(abi_suite == 7, "unsupported invariant runtime")
    rules = spec.get("invariants", [])
    require([r["id"] for r in rules] == list(range(1, 11)), "expected exactly ordered invariants 1..10")
    case_by_id = {c["case_id"]: c for c in cases}
    require(len(case_by_id) == len(cases), "duplicate case evidence")
    gates = {e["name"]: e["status"] for e in execution if e["kind"] == "GATE"}
    verdicts = []
    for rule in rules:
        required = rule["cases"]
        require(required and len(set(required)) == len(required), "empty/duplicate invariant cases")
        require(set(required) <= case_by_id.keys(), "invariant references unknown case")
        pending = rule["pending_evidence"]
        require(isinstance(pending, list) and all(isinstance(p, str) and p for p in pending), "invalid pending evidence")
        evidence = [case_by_id[c] for c in required]
        require(all(c["status"] in {"PASS", "FAIL", "BLOCKED", "NOT_RUN"} for c in evidence), "invalid case status")
        # A failure takes precedence over a blocked prerequisite. Do not hide a
        # real regression behind N05c or a not-yet-instrumented producer.
        failed = [c["case_id"] for c in evidence if c["status"] == "FAIL"]
        blocked = [c["case_id"] for c in evidence if c["status"] == "BLOCKED"]
        unrun = [c["case_id"] for c in evidence if c["status"] == "NOT_RUN"]
        required_gates = list(rule.get("gates", []))
        if abi_suite == 7 and rule["id"] in (4, 6, 8):
            required_gates += ["stable-release", "stable-module", "typed-projection-evidence"]
        failed_gates = [g for g in required_gates if gates.get(g) == "FAIL"]
        absent_gates = [g for g in required_gates if gates.get(g) not in {"PASS", "FAIL"}]
        if failed or failed_gates:
            status = "FAIL"
        elif blocked:
            status = "BLOCKED"
        elif unrun or absent_gates:
            status = "NOT_RUN"
        elif pending:
            status = "PARTIAL"
        else:
            status = "PASS"
        verdicts.append({
            "invariant_id": rule["id"], "name": rule["name"], "status": status,
            "abi_suite_id": abi_suite,
            "scope": rule.get("scope", "Design correctness invariant"),
            "required_cases": required, "required_gates": required_gates,
            "evidence_suites": sorted({s for c in evidence for s in c.get("evidence_suites", [])}),
            "failed_cases": failed, "blocked_cases": blocked, "not_run_cases": unrun,
            "failed_gates": failed_gates, "missing_gates": absent_gates,
            "pending_evidence": pending,
        })
    return verdicts, {s: sum(v["status"] == s for v in verdicts) for s in STATUSES}
