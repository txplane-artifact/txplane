"""Frozen process deadlines, not Gas limits or statistical admission thresholds."""
from t6_scan import require

SCHEMA = "txplane.e06-execution-budget.v1"
FIELDS = {"diagnostic_timeout_seconds", "timing_timeout_seconds", "calibration_max_utilization_percent"}


def validate(value):
    require(isinstance(value, dict) and set(value) == FIELDS | {"schema"}
            and value["schema"] == SCHEMA, "invalid E06 execution budget schema")
    for name in FIELDS:
        require(type(value[name]) is int and value[name] > 0, f"invalid E06 budget {name}")
    require(value["calibration_max_utilization_percent"] <= 100, "invalid calibration headroom")
    return dict(value)


def plan_fields(profile):
    # Non-E06 profiles and old snapshots retain the old 600-second behaviour.
    # New formal campaigns require an explicit budget; no mutable CLI override.
    if "e06_execution" not in profile:
        return {}
    return {"execution_budget": validate({"schema": SCHEMA, **profile["e06_execution"]})}


def resolve(plan, *, explicit=False):
    if "execution_budget" in plan:
        return validate(plan["execution_budget"])
    require(not explicit, "formal E06 plan needs a frozen execution budget; rebuild first")
    return {"schema": SCHEMA, "diagnostic_timeout_seconds": 600,
            "timing_timeout_seconds": 600, "calibration_max_utilization_percent": 80}


def for_job(plan, job):
    budget = resolve(plan)
    phase = "diagnostic" if job["probe"] == "diagnostic" else "timing"
    return {"budget_phase": phase, "timeout_seconds": budget[f"{phase}_timeout_seconds"]}


def check_attempt(plan, job, attempt):
    expected = for_job(plan, job)
    # Historical runs are replayed by their frozen tools. Keep the legacy
    # schema readable, but never accept a missing field on a new budgeted plan.
    if "execution_budget" in plan or any(key in attempt for key in expected):
        require(all(type(attempt.get(k)) is type(v) and attempt.get(k) == v
                    for k, v in expected.items()), "attempt execution budget differs from frozen plan")
