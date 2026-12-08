"""One scoped coverage vocabulary; evidence, measurement and admission stay separate.

This describes a delivery, not the whole repository. Missing evidence never
inherits a historical PASS. Consumers validate raw evidence before summarizing.
"""

OPTIMIZATION_PENDING = {
    "OPT-001-full": "PENDING_MATCHED_COMPARISON: full P1/P2/P3 not assessed by this delivery",
    "OPT-002": "PENDING_MATCHED_COMPARISON: host-mmu implemented; matched software/host evidence and admission still required",
}


def observed_backends(sequences):
    from t6_scan import require
    values = {s.get("configuration", {}).get("engine", {}).get("memory_backend") for s in sequences}
    require(not (None in values and len(values) > 1), "partially missing execution backend evidence")
    values.discard(None)
    require(values <= {"software-mmu", "host-mmu"} and len(values) <= 1,
            "report mixes memory backends; use an explicit matched cross-backend experiment")
    return sorted(values)


def backend_rows(observed=()):
    """Implementation availability is NOT current-run or optimization evidence."""
    from t6_scan import require
    observed = set(observed)
    require(observed <= {"software-mmu", "host-mmu"}, "unknown observed memory backend")
    return [{"id": backend, "implementation": "IMPLEMENTED",
             "measurement": "OBSERVED_THIS_REPORT" if backend in observed else "NOT_OBSERVED_THIS_REPORT",
             "performance_admission": "NOT_ASSESSED_BY_BACKEND_SELECTION",
             "scope": "recorded execution backend; no cross-backend equivalence or benefit claim"}
            for backend in ("software-mmu", "host-mmu")]


def extension_rows(reports):
    rows = []
    for name, scope in (
        ("authorization", "POLICY root/child; transaction-governed FUNCTION/Kernel activation and exact-wire replay"),
        ("market-observation", "1/4/16/64 existing wallets; retained-record growth; early/late/OOG failure and four followups"),
    ):
        report = reports.get(name)
        rows.append({"id": name, "scope": scope,
            "business": report["status"] if report else "NOT_RUN_THIS_DELIVERY",
            "measurement": report["measurement_status"] if report else "NOT_RUN_THIS_DELIVERY",
            "performance_admission": report["performance_admission"] if report else "NOT_EVALUATED",
            "limitations": report["pending"] if report else ["no matching evidence supplied"]})
    return rows


def pending(reports):
    # Long-run scope is deliberately not closed by a short activation sequence.
    result = ["SECURITY-governed entry-bound business", "FUNCTION existing-binding replacement",
              "sustained growing-ledger workload",
              "arrival tail sample/stability admission", "multi-worker unsupported",
              *OPTIMIZATION_PENDING.values()]
    checks = (("market-observation", "deep_oog_followups", "deep-OOG matched-prestate followups"),
              ("market-observation", "panic_discard_observation", "guest failure onset/effect discard observation"),
              ("authorization", "continuous_activation", "continuous same-kind activation"),
              ("authorization", "activation_longrun", "Kernel/FUNCTION activation long-run"))
    for name, field, label in checks:
        if reports.get(name, {}).get("coverage", {}).get(field) is not True: result.append(label)
    for row in extension_rows(reports):
        if row["business"] == "NOT_RUN_THIS_DELIVERY":
            result.append(row["id"] + ": not run in this delivery")
        elif row["performance_admission"] == "NOT_EVALUATED":
            result.append(row["id"] + ": noise/resource admission not evaluated")
    return result


def load_extensions(paths, campaigns=None):
    """Recompute with this delivery's frozen validator, never trust report labels."""
    from authorization_workloads import check_seal, report as authorization_report
    from market_observation import report as market_report
    from t6_scan import read, require
    validators = {"authorization": authorization_report, "market-observation": market_report}
    result = {}
    for name, (plan, run) in paths.items():
        require(name in validators, "unknown coverage extension")
        check_seal(plan)
        check_seal(run)
        value = validators[name](plan, run)
        require(value == read(run / "report.json"), "coverage report differs from raw: " + name)
        if (campaigns or {}).get(name) is not None:
            campaign = campaigns[name]
            require(plan.resolve() == (campaign/"plan").resolve() and run.resolve() == (campaign/"candidate").resolve(),
                    "admission does not refer to this extension candidate")
            from extension_admission import report as admission_report
            admission = admission_report(campaign)
            require(admission == read(campaign/"admission.json"), "extension admission differs from raw")
            value = dict(value, performance_admission=admission["status"], admission_scope=admission["scope"])
            value["pending"] = [p for p in value["pending"] if p not in (
                "noise and resource admission", "noise/resource admission for this new matrix")]
            value["pending"].append("only service means/receipt resources gated; authorization RSS and tails not admitted")
        result[name] = value
    return result
