"""Named-site coverage, not a claim that all work in a cost family is observed."""
from stage_stats import PARENTS
from coverage_index import backend_rows, OPTIMIZATION_PENDING


def coverage(chart):
    stages = {s["name"] for r in chart["absolute"] for s in r["stages"]}
    rows = [{"name": name, "status": "OBSERVED" if name in stages else "NOT_OBSERVED",
             "scope": "exclusive synchronous Host span; nested costs subtracted"} for name in sorted(PARENTS)]
    sites = sorted({name for tx in chart.get("diagnostic_path_costs", [])
                    for name in tx["observation"]["rows"]})
    for name, prefixes in (("integrity_hash", ("sha256.", "fnv.")), ("instruction_record_scan", ("scan.",)),
                           ("copy", ("copy.",)), ("zero_fill", ("zero.", "fill.")),
                           ("reclaim", ("reclaim.",)), ("software_translate", ("translate_",))):
        matched = [site for site in sites if site.startswith(prefixes)]
        rows.append({"name": name, "status": "NAMED_SITES_OBSERVED" if matched else "NOT_OBSERVED",
                     "sites": matched, "scope": "separate diagnostic; inclusive times may overlap; not added to G3"})
    stage_records = {row["stage"] for tx in chart.get("diagnostic_stage_observation", [])
                     for row in tx["observation"].get("records", [])}
    for name in ("entry/ecall", "domain/frame", "auth/Grant", "view/map",
                 "copy/materialize", "effect/commit/abort", "reclaim/reset", "eviction/rebuild"):
        rows.append({"name": name, "status": "BOUNDARY_OBSERVED" if name in stage_records else "NOT_OBSERVED",
                     "scope": "real VM event/inclusive span; not an additive wall-time claim"})
    failures = [row["observation"] for row in chart.get("diagnostic_guest_failures", [])]
    discard = [row for row in failures if row.get("event_write_epoch_discard_ns") is not None
               and row.get("panic_request_to_discard_ns") is not None]
    rows.append({"name": "guest_failure_onset_and_effect_discard",
                 "status": "BOUNDARY_OBSERVED" if discard else "NOT_OBSERVED",
                 "observed_transactions": len(discard),
                 "scope": "diagnostic panic/EventLog/WriteEpoch interval only; not all rollback or OOG cleanup"})
    rows.extend({"name": name, "status": "NOT_OBSERVED", "scope": scope} for name, scope in (
        ("hardware_mmu", "hardware-specific observations not inferred from host-mmu selection; no PMU/TLB cost claim"),
        ("opt001_new_kernel", OPTIMIZATION_PENDING["OPT-001-full"]),
        ("background_work", "current spans cover synchronous measurement thread only"),
        ("calibrated_tails", "ECDF and service-mean A/A do not calibrate p95/p99")))
    return {"schema": "txplane.observation-coverage.v1", "science_pass": False,
            "backends": backend_rows(chart.get("memory_backends", [])),
            "optimization_admission": OPTIMIZATION_PENDING,
            "absence": "NOT_OBSERVED is not zero; historical reports are not backfilled",
            "stages_sample_scope": "measure/recovery only; diagnostic named sites include deploy separately",
            "rows": rows}
