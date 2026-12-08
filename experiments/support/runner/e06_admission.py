"""E06 admission from validated raw-run analyses, never comparison labels alone."""
from collections import defaultdict
import math

from noise_admission import KEYS, calibrate


def aa_check(reports, maximum_noise_percent=None):
    """Calibrate each complete run, without pooling short/interrupted runs.

    An observed envelope is not an acceptable-noise threshold. Until a ceiling
    is preregistered, report calibration but do not grant scientific admission.
    """
    expected, covered, rows, errors = set(), set(), [], []
    for report in reports:
        chart = report["chart"]
        strata = {(report.get("plan_sha256"), *(row[k] for k in KEYS)) for row in chart.get("pairs", [])}
        expected.update(strata)
        if report["comparison"] != "reference-aa":
            continue
        try:
            policy = calibrate(chart)
        except (ValueError, KeyError, TypeError) as error:
            errors.append(str(error))
            continue
        covered.update(strata)
        rows.extend({"run_id": report.get("run_id"), "plan_sha256": report.get("plan_sha256"), **row}
                    for row in policy["strata"])
    ceiling_valid = (type(maximum_noise_percent) in (int, float)
                     and math.isfinite(maximum_noise_percent) and maximum_noise_percent >= 0)
    complete = bool(expected) and covered == expected and not errors
    passed = complete and ceiling_valid and all(
        row["noise_envelope_percent"] <= maximum_noise_percent for row in rows)
    return {"status": "PASS" if passed else "NOT_ADMITTED", "calibration_complete": complete,
            "maximum_noise_percent": maximum_noise_percent,
            "threshold_status": "FROZEN" if ceiling_valid else "NOT_FROZEN",
            "missing_strata": [list(key) for key in sorted(expected - covered, key=str)],
            "errors": errors, "strata": rows}


def probe_check(reports):
    # A probe pair from another plan/cell/lifecycle cannot fill this gap.
    rows, covered, expected, modes = [], defaultdict(set), set(), set()
    for report in reports:
        chart = report["chart"]
        strata = {(report.get("plan_sha256"), *(row[k] for k in KEYS)) for row in chart.get("pairs", [])}
        expected.update(strata)
        if report["comparison"] not in ("probe", "probe-count", "probe-trace"):
            continue
        arms = {chart.get("baseline"), chart.get("candidate")}
        modes.update(arms)
        if chart.get("overhead"):
            for key in strata:
                covered[key].update(arms)
        rows.extend({"run_id": report.get("run_id"), "comparison": report["comparison"], **row}
                    for row in chart.get("overhead", []))
    missing = sorted({"off", "count", "trace"} - modes)
    missing_strata = [{"stratum": list(key), "modes": sorted({"off", "count", "trace"} - covered[key])}
                      for key in sorted(expected, key=str) if not {"off", "count", "trace"} <= covered[key]]
    return {"status": "PASS" if rows and expected and not missing and not missing_strata else "NOT_ADMITTED",
            "observed_modes": sorted(modes - {None}), "missing_modes": missing,
            "missing_strata": missing_strata, "rows": rows,
            "scope": "matched off/count/trace by plan/cell/result/role/lifecycle; no transport deltas"}


def failure_check(samples, classify):
    """Require failures and post-failure recovery within each transaction pair.

    State readbacks come from an independently validated, receipt-equivalent
    diagnostic, never from inside the timing window. A minimal recovery call
    does not prove same-operation retry. Retry may reject deterministically.
    """
    groups = defaultdict(list)
    for sample in samples:
        groups[sample.get("_comparison", "probe")].append(sample)
    rows = []
    required = {"success", "early-reject", "late-reject", "deep-oog"}
    for comparison, population in sorted(groups.items(), key=str):
        if comparison not in ("direct-copy", "ipc-copy", "cold-rebuild"):
            continue
        arms = defaultdict(set)
        failures = []
        for sample in population:
            seq = sample["sequence"]
            txs = seq.get("transactions", [])
            diagnostic, diagnostic_loaded = None, False
            for index, tx in enumerate(txs):
                if tx.get("role") not in ("measure", "recovery"):
                    continue
                receipt = tx.get("receipt", {})
                classes, _ = classify([{"cell_id": seq["cell_id"], "status": receipt.get("raw_status")}])
                arms[sample["probe"]].update(classes)
                if not classes - {"success"}:
                    continue
                if not diagnostic_loaded:
                    diagnostic = sample.get("_diagnostic_sequence")
                    diagnostic_loaded = True
                state_tx = diagnostic["transactions"][index] if diagnostic else tx
                before, after = state_tx.get("objects_before"), state_tx.get("objects_after")
                rollback = (before is not None and after is not None and before == after and all(
                    receipt.get(key) == [] for key in ("changed_objects", "created_objects", "deleted_objects", "events")))
                later = txs[index + 1:]
                recovery = any(row.get("role") == "recovery" and row.get("receipt", {}).get("raw_status") == "Committed"
                               for row in later)
                # A deterministic denial may remain denied on its retry. The
                # last retry is evidence of the pair, not an obligation to
                # append an infinite chain of further failed retries.
                retry = any(other != index and
                            (row.get("receipt", {}).get("raw_status") == receipt.get("raw_status")
                             or other > index and row.get("receipt", {}).get("raw_status") == "Committed") and
                            all(key in tx and key in row and row[key] == tx[key]
                                for key in ("module", "function", "payload_hex", "resource_limit"))
                            for other, row in enumerate(txs))
                failures.append({"run_id": sample.get("_source_run_id"),
                                 "diagnostic_source": sample.get("_diagnostic_source"),
                                 "rollback_scope": "paired-diagnostic" if diagnostic else "transaction-readback",
                                 "process_instance_id": seq.get("process_instance_id"),
                                 "transaction_id": receipt.get("transaction_id"), "arm": sample["probe"],
                                 "rollback_observed": rollback, "recovery_observed": recovery,
                                 "same_operation_retry_observed": retry})
        passed = (len(arms) == 2 and all(required <= classes for classes in arms.values()) and bool(failures)
                  and all(row["rollback_observed"] and row["recovery_observed"] and
                          row["same_operation_retry_observed"] for row in failures))
        rows.append({"run_ids": sorted({s.get("_source_run_id", "") for s in population}),
                     "comparison": comparison, "status": "PASS" if passed else "NOT_ADMITTED",
                     "outcomes_by_arm": {arm: sorted(classes) for arm, classes in sorted(arms.items())},
                     "failures": failures})
    missing = sorted({"direct-copy", "ipc-copy", "cold-rebuild"} - {row["comparison"] for row in rows})
    return {"status": "PASS" if rows and not missing and all(row["status"] == "PASS" for row in rows)
            else "NOT_ADMITTED", "missing_comparisons": missing, "rows": rows}
