"""E06 attribution ledger: observed time is not necessarily explained time.

Only validated same-run spans are additive. Nested diagnostic counters and
other processes never enter the wall ledger. This module does not grant C2/H5.
"""
from collections import defaultdict
import csv
from html import escape
import random
import statistics

from benchmark_stats import quantile
from stage_stats import analyze as analyze_stages, validate_stages
from t6_scan import ROOT, encoded, integer, read, require, sha, write_new
from execution_symbol_timing import has_symbol_timing
from e06_completeness import has_deployment_proof, validate_deployment, FAMILIES as DEPLOYMENT_FAMILIES, SOURCE_SCOPE

CONFIG = ROOT / "experiments/e06-cost-breakdown/config"
POLICY = "measurement-policy.json"
BASELINES = "baselines.json"

# Exclusive components only. A partial coarse wrapper is not the missing guest
# entry/auth/frame mechanism inside vm.run_to_exit. None stays unattributed.
SITES = {
    **{"kernel." + name: name for name in ("entry", "domain/frame", "auth", "ipc/transport",
        "copy/materialize", "view/map", "effect", "load")},
    "kernel.auth/security": "auth",
    "chain.deploy_validate": "auth", "chain.deploy_normalize": "load",
    "chain.deploy_publish": "host/commit",
    "vm.entry_ecall": "entry", "vm.domain_frame": "domain/frame",
    "vm.domain_frame_authority": "domain/frame", "vm.auth_grant": "auth",
    "vm.copy_materialize": "copy/materialize", "vm.copy_materialize_span": "copy/materialize",
    "vm.effect_commit_abort": "effect", "vm.view_map_publish": "view/map",
    "vm.reclaim_reset": "reclaim/reset",
    **{"vm.transport_" + name: "ipc/transport" for name in ("install", "flush", "discard")},
    **{"vm." + name: "eviction/rebuild" for name in (
        "eviction_rebuild", "eviction_restore", "eviction_restore_store", "eviction_evict")},
    # build_package / encode_execution_package are host input preparation,
    # neither constant fixed cost nor cross-domain IPC transport.
    "chain.input_prepare": "host/commit",
    "chain.package_encode": "host/commit",
    "ledger.import_tx": "host/commit",
    "ledger.stage_request": "effect", "ledger.stage_read": "copy/materialize",
    "ledger.stage_validate": "effect", "ledger.stage_materialize": "effect",
    "ledger.stage_authority": "auth", "ledger.stage_write_watch": "effect",
    "ledger.stage_events": "copy/materialize", "ledger.stage_return": "copy/materialize",
    "ledger.stage_objects": "effect",
    "vm.engine_build": "load", "vm.engine_reuse": "load",
    "chain.cold_preparation_reset": "reclaim/reset", "vm.cold_factory_reset": "reclaim/reset",
    "chain.preload_materials": "load", "chain.vm_prepare": "load",
    **{f"vm.{s}": "load" for s in ("profile_prepare", "kernel_validate_parse", "bootstrap",
        "domain_artifact", "member_validate_header", "artifact_cache_lookup", "domain_parse_verify", "artifact_identity_lookup")},
    **{f"ledger.abort_{s}": "effect" for s in ("request", "read", "validate", "materialize")},
    **{s: "reclaim/reset" for s in ("chain.vm_cleanup", "vm.reclaim", "vm.release_session")},
    "reclaim.reset.inclusive_ns": "reclaim/reset",
    "entry.ecall.inclusive_ns": "entry",
    "domain.frame.inclusive_ns": "domain/frame",
    "domain.frame_authority.inclusive_ns": "domain/frame",
    "auth.grant.inclusive_ns": "auth",
    "copy.materialize.inclusive_ns": "copy/materialize",
    "copy.materialize_span.inclusive_ns": "copy/materialize",
    "effect.commit_abort.inclusive_ns": "effect",
    "view.map_publish.inclusive_ns": "view/map",
    "eviction.rebuild.inclusive_ns": "eviction/rebuild",
    "eviction.restore.inclusive_ns": "eviction/rebuild",
    "eviction.restore_store.inclusive_ns": "eviction/rebuild",
    "eviction.evict.inclusive_ns": "eviction/rebuild",
    **{s: "host/commit" for s in ("chain.result_validate", "chain.fee_prepare", "chain.fee_ledger_commit",
        "chain.rejected_fee_commit", "chain.rejected_fee_prepare", "chain.rejected_ledger_commit",
        "vm.terminal_projection", "vm.result_encode")},
}
REQUIRED = ("entry", "domain/frame", "ipc/transport", "auth", "view/map",
            "copy/materialize", "load", "effect", "reclaim/reset", "eviction/rebuild", "host/commit")


def freeze_config(output):
    for name in (POLICY, BASELINES):
        write_new(output / "config" / ("e06-" + name), read(CONFIG / name))


def frozen_config(output):
    result = []
    for name in (POLICY, BASELINES):
        value = read(output / "config" / ("e06-" + name))
        relative = str((CONFIG / name).relative_to(ROOT))
        source_hash = read(output / "config/build/source-files.json").get(relative)
        require(source_hash == sha((CONFIG / name).read_bytes()), "E06 configuration differs from recorded source")
        require(encoded(value) == encoded(read(CONFIG / name)), "E06 policy/baseline drift after freeze")
        result.append(value)
    return result


def validate_clocks(sequence, *, allow_host_diagnostics=False):
    require(not has_symbol_timing(sequence), "exclusive symbol timing is diagnostic-only, not formal clock evidence")
    return _validate_clock_evidence(sequence, allow_host_diagnostics=allow_host_diagnostics)


def _validate_clock_evidence(sequence, *, allow_host_diagnostics=False):
    """Clock structure only; explicit diagnostic protocol validation also uses it."""
    require(allow_host_diagnostics or "host_execution_diagnostics" not in sequence,
            "host diagnostic counters are not matrix timing evidence")
    value = sequence.get("cost_measurement")
    require(isinstance(value, dict) and value.get("schema") == "txplane.e06-clocks.v1", "missing E06 clock evidence")
    require(value.get("cpu_clock") == "CLOCK_THREAD_CPUTIME_ID"
            and value.get("wall_clock") == "std::time::Instant", "unknown E06 clock domain")
    calibration = value.get("calibration", {})
    require(type(calibration.get("samples")) is int and calibration["samples"] == 128
            and type(calibration.get("batch_size")) is int and calibration["batch_size"] == 32, "wrong E06 calibration size")
    for name in ("wall_bracket_ns", "thread_cpu_bracket_ns", "empty_loop_32_ns", "stage_guard_bracket_ns"):
        samples = calibration.get(name)
        require(isinstance(samples, list) and len(samples) == 128 and all(integer(v) for v in samples),
                f"missing/invalid E06 calibration {name}")
    require(isinstance(calibration.get("resolution"), dict) and
            all(integer(calibration["resolution"].get(k), 1) for k in ("wall_ns", "thread_cpu_ns")),
            "missing E06 clock resolution")
    rows = value.get("transactions")
    require(isinstance(rows, list) and len(rows) == len(sequence["transactions"]) <= 4096, "missing/extra E06 CPU records")
    for cpu, tx in zip(rows, sequence["transactions"]):
        require(type(cpu.get("transaction_id")) is int and cpu["transaction_id"] == tx["receipt"]["transaction_id"]
                and integer(cpu.get("thread_cpu_ns")), "invalid E06 CPU identity/time")
    require(value.get("counter_availability") == {"host_cycles": "unavailable", "pmu": "unavailable"},
            "unsupported host-cycle/PMU claim")
    return calibration, rows


def distribution(values):
    median = statistics.median(values)
    return {"samples": len(values), "median": median, "q25": quantile(values, .25), "q75": quantile(values, .75),
            "mad": statistics.median(abs(v-median) for v in values), "min": min(values), "max": max(values)}


def validate_cold_rebuild(sequence):
    """Attest executed reset/build paths, not request labels or elapsed-time guesses."""
    counted = sequence.get('host_stages', {}).get('probe') == 'count'
    if counted:
        from stage_stats import validate_counts
        validate_counts(sequence)
        costs = [{r['name']: r['count'] for r in tx['counts']} for tx in sequence['host_stages']['transactions']]
    else:
        costs = validate_stages(sequence)
    observed = []
    for tx, cost in zip(sequence["transactions"], costs):
        if tx["role"] == "deploy":
            require(not any("cold_" in name for name in cost), "deployment must not rebuild execution caches")
            continue
        required = {"chain.cold_preparation_reset", "vm.cold_factory_reset", "vm.engine_build", "vm.kernel_validate_parse"}
        missing = sorted(required - cost.keys())
        reused = "vm.engine_reuse" in cost
        require(not missing and not reused,
                f"cold arm did not rebuild actual engine/materials: cell {sequence.get('cell_id')}, "
                f"transaction {tx['receipt']['transaction_id']}; missing stages={missing}; engine_reuse={reused}")
        cache = tx["receipt"].get("cache")
        if tx["receipt"]["raw_status"] == "Committed":
            require(cache is not None, "committed cold invocation is missing cache evidence")
        if cache is not None:
            require(cache["cache_hits"] == 0 and integer(cache["cache_misses"], 1), "cold arm reused member image cache")
        observed.append({"transaction_id":tx["receipt"]["transaction_id"],
            "reset_ns":None if counted else cost["chain.cold_preparation_reset"]+cost["vm.cold_factory_reset"],
            "engine_build_ns":None if counted else cost["vm.engine_build"], "member_cache":cache,
            **({'observation': 'COUNT_ONLY', 'counts': {name: cost[name] for name in sorted(required)}} if counted else {})})
    require(observed, "cold baseline has no actual invocation")
    return observed


def cluster_ci(clusters, policy, identity):
    if len(clusters) < policy["minimum_independent_sequences"]:
        return None
    rng = random.Random(int(sha(encoded(identity))[:16], 16))
    totals = [(sum(values), len(values)) for _, values in sorted(clusters.items())]
    draws = []
    for _ in range(policy["bootstrap_resamples"]):
        chosen = [rng.choice(totals) for _ in totals]
        draws.append(sum(t for t, _ in chosen) / sum(n for _, n in chosen))
    alpha = (1-policy["confidence"])/2
    return [quantile(draws, alpha), quantile(draws, 1-alpha)]


def tail(clusters, policy, percentile):
    values = [v for group in clusters.values() for v in group]
    key = f"p{percentile}"
    # Preserve the empirical sequence inputs for diagnosis even when the
    # published tail remains null. These quantiles do not grant admission.
    sequence_quantiles = [{"process_instance_id": process, "sample_count": len(group),
                           "quantile_ns": quantile(group, percentile/100) if group else None}
                          for process, group in sorted(clusters.items())]
    if len(clusters) < policy["minimum_independent_sequences"] or len(values) < policy[key+"_minimum_samples"] \
            or any(len(v) < policy[key+"_minimum_samples_per_sequence"] for v in clusters.values()):
        return {"ns": None, "status": "INSUFFICIENT_INDEPENDENT_SAMPLES",
                "relative_spread": None, "sequence_quantiles": sequence_quantiles}
    per_sequence = [row["quantile_ns"] for row in sequence_quantiles]
    middle = statistics.median(per_sequence)
    spread = (max(per_sequence)-min(per_sequence))/middle
    if spread > policy["tail_sequence_relative_spread_limit"]:
        return {"ns": None, "status": "UNSTABLE", "relative_spread": spread,
                "sequence_quantiles": sequence_quantiles}
    return {"ns": quantile(values, percentile/100), "status": "ENGINEERING_DIAGNOSTIC",
            "relative_spread": spread, "sequence_quantiles": sequence_quantiles}


def analyze(samples, policy, baselines, comparison="probe", *, plan=None, proof_binding=None):
    # Reject partial pairs, overlap and invalid identities even in direct tests.
    stages = analyze_stages(samples, comparison)
    require(policy == read(CONFIG / POLICY), "unrecognized E06 frozen policy")
    require(baselines == read(CONFIG / BASELINES), "unrecognized E06 baseline registry")
    cold = [{"process_instance_id":s["sequence"]["process_instance_id"],
             "transactions":validate_cold_rebuild(s["sequence"])} for s in samples
             if s['sequence'].get('execution_request', {}).get('configuration', {}).get('execution_condition') == 'cold-rebuild-v1'
             or s['probe'] == 'cold-rebuild']
    rows, calibrations, groups, sites = [], [], defaultdict(list), set()
    scoped_sites = defaultdict(dict)
    role_coverage, deployment_proofs = defaultdict(list), []
    has_deployment = any(has_deployment_proof(item["sequence"]) for item in samples)
    for item in samples:
        seq, arm = item["sequence"], item["probe"]
        deployment = validate_deployment(seq, binding=proof_binding)
        deployment_by_id = {}
        if deployment is not None:
            deployment_proofs.append({"cell_id": seq["cell_id"], "arm": arm,
                "process_instance_id": seq["process_instance_id"], **deployment})
            deployment_by_id = {row["transaction_id"]: row for row in deployment["transactions"]}
        calibration, cpus = validate_clocks(seq)
        calibrations.append({"process_instance_id":seq["process_instance_id"], "arm":arm, "raw":calibration})
        costs = validate_stages(seq) if arm not in ("off", "count") else [None]*len(seq["transactions"])
        if arm not in ("off", "count"):
            scoped_sites[(seq["cell_id"], arm)][seq["process_instance_id"]] = {
                name for cost in costs for name in cost if name in SITES}
        guard_ns = max(calibration["resolution"]["wall_ns"], statistics.median(calibration["stage_guard_bracket_ns"]))
        for tx, cost, cpu in zip(seq["transactions"], costs, cpus):
            duration = tx["service_end_ns"]-tx["service_start_ns"]
            require(integer(duration, 1), "invalid E06 service duration")
            row = {"cell_id":seq["cell_id"], "seed":seq["seed"], "repetition":seq["repetition"],
                "process_instance_id":seq["process_instance_id"], "arm":arm,
                "transaction_id":tx["receipt"]["transaction_id"], "role":tx["role"],
                "status":tx["receipt"]["raw_status"], "lifecycle":tx["lifecycle_phase"],
                "service_wall_ns":duration, "service_thread_cpu_ns":cpu["thread_cpu_ns"],
                "native_instructions":tx["receipt"]["native_instructions"],
                "gas_consumed":tx["receipt"].get("gas_consumed"),
                "guest_wall_ns":None, "fixed_ns":None, "wait_ns":None, "interaction_ns":None,
                "attributed_ns":None, "coarse_unclassified_ns":None, "uncovered_ns":None,
                "residual_ns":None, "residual_ratio":None, "attribution_status":"COUNT_ONLY" if arm == "count" else "PROBE_OFF",
                "exclusive_families_ns":None, "residual_sources_ns":None, "short_stages":[]}
            if cost is not None:
                families = defaultdict(int)
                for name, ns in cost.items():
                    if name in SITES:
                        families[SITES[name]] += ns
                        sites.add(name)
                # Known coarse VM/runner intervals are NOT zero-cost guest,
                # entry/auth/etc, nor unexplained time forced into T_fixed.
                guest = cost.get("guest.execute")
                attributed = sum(families.values()) + (guest if guest is not None else 0)
                uncovered = cost["service.residual"]
                unclassified = duration-attributed-uncovered
                residual = duration-attributed
                require(unclassified >= 0 and attributed+unclassified+uncovered == duration, "E06 ledger does not reconcile")
                ratio = residual/duration
                status = "MAJOR_STAGES_EXPLAINED" if ratio <= policy["residual_explained_ratio"] else \
                    "PARTIALLY_EXPLAINED" if ratio <= policy["residual_partial_ratio"] else "UNEXPLAINED_RESIDUAL"
                absolute = policy["residual_absolute_limit_ns"]
                if absolute is not None and residual > absolute:
                    status = "UNEXPLAINED_RESIDUAL"
                row.update(guest_wall_ns=guest, attributed_ns=attributed, coarse_unclassified_ns=unclassified, uncovered_ns=uncovered,
                    residual_ns=residual, residual_ratio=ratio, attribution_status=status,
                    residual_sources_ns={name: ns for name, ns in cost.items() if name not in SITES and name != "guest.execute"},
                    exclusive_families_ns=dict(families),
                    short_stages=[name for name, ns in cost.items() if name in SITES and ns < policy["minimum_bracket_multiple"]*guard_ns])
            rows.append(row)
            proof = deployment_by_id.get(row["transaction_id"])
            # Only the new deployment proof scope needs transaction references.
            # Keep legacy/invoke populations in their existing conservative
            # coverage tables instead of multiplying every row by 11 families.
            for family in sorted(set(DEPLOYMENT_FAMILIES.values())) if has_deployment and row["role"] == "deploy" else ():
                names = sorted(name for name in (cost or {}) if SITES.get(name) == family)
                paths = [name for name, stage in DEPLOYMENT_FAMILIES.items() if stage == family]
                status = ("PROBE_OFF" if arm == "off" else "COUNT_ONLY" if arm == "count" else
                          "PARTIAL" if names else "NOT_OBSERVED")
                if proof is not None and paths and row["role"] == "deploy":
                    status = proof["status"]
                role_coverage[(row["cell_id"], arm, row["role"], family)].append({
                    "process_instance_id": row["process_instance_id"], "transaction_id": row["transaction_id"],
                    "status": status, "sources": names,
                    **({"expected_counts": {name: proof["expected_counts"][name] for name in paths},
                        "observed_counts": {name: proof["observed_counts"][name] for name in paths},
                        "issues": proof["issues"]} if proof is not None and paths else {})})
            groups[tuple(row[k] for k in ("cell_id", "arm", "role", "status", "lifecycle"))].append(row)
    summaries = []
    for identity, population in sorted(groups.items()):
        clusters = defaultdict(list)
        for row in population:
            clusters[row["process_instance_id"]].append(row["service_wall_ns"])
        residual = [r["residual_ratio"] for r in population if r["residual_ratio"] is not None]
        summaries.append({**dict(zip(("cell_id", "arm", "role", "status", "lifecycle"), identity)),
            "independent_sequences":len(clusters), "service_wall_ns":distribution([r["service_wall_ns"] for r in population]),
            "valid_samples":len(population), "excluded_samples":0,
            "service_thread_cpu_ns":distribution([r["service_thread_cpu_ns"] for r in population]),
            "mean_wall_ns":statistics.mean(r["service_wall_ns"] for r in population),
            "mean_wall_ci95_ns":cluster_ci(clusters, policy, identity),
            "p95":tail(clusters, policy, 95), "p99":tail(clusters, policy, 99),
            "residual_ratio":distribution(residual) if residual else None,
            "residual_status_counts":{status:sum(r["attribution_status"] == status for r in population)
                                      for status in sorted({r["attribution_status"] for r in population})}})
    coverage = [{"stage":name, "status":"PARTIAL" if any(SITES[s] == name for s in sites) else "NOT_OBSERVED",
                 "sources":sorted(s for s in sites if SITES[s] == name),
                 "scope":"observed exclusive named sites only, not whole mechanism"} for name in REQUIRED]
    coverage_by_cell_arm = []
    for (cell, arm), sequences in sorted(scoped_sites.items()):
        for stage in REQUIRED:
            sources = sorted({site for names in sequences.values() for site in names if SITES[site] == stage})
            observed = sum(any(SITES[site] == stage for site in names) for names in sequences.values())
            coverage_by_cell_arm.append({"cell_id": cell, "arm": arm, "stage": stage,
                "status": "PARTIAL" if sources else "NOT_OBSERVED", "sources": sources,
                "observed_sequences": observed, "expected_sequences": len(sequences),
                "missing_sequences": len(sequences) - observed, "completeness": "NOT_PROVEN",
                "scope": "observed sites per cell/arm; no frozen applicability or complete reachable-path proof"})
    coverage_by_role = []
    for (cell, arm, role, stage), transactions in sorted(role_coverage.items()):
        statuses = {row["status"] for row in transactions}
        status = (next(iter(statuses)) if len(statuses) == 1 else
                  "PARTIAL" if statuses & {"FULL", "PARTIAL", "COUNTED_COMPLETE"} else "NOT_OBSERVED")
        sources = sorted({name for row in transactions for name in row["sources"]})
        coverage_by_role.append({"cell_id": cell, "arm": arm, "role": role, "stage": stage,
            "status": status, "sources": sources, "expected_transactions": len(transactions),
            "fully_observed_transactions": sum(row["status"] == "FULL" for row in transactions),
            "transactions": transactions,
            "scope": "deployment-only registered paths" if role == "deploy" else "observed role sites; mechanism completeness unproven",
            "source_scope": {name: SOURCE_SCOPE[name] for name in DEPLOYMENT_FAMILIES
                             if role == "deploy" and DEPLOYMENT_FAMILIES[name] == stage}})
    domain = None
    if any(s['sequence'].get('workload_id') == 'W-T6-SCAN' for s in samples):
        from e06_domain import analyze as analyze_domain
        domain = analyze_domain(samples, plan, policy)
    mechanism = {}
    declared = [c for c in (plan or {}).get("cells", []) if "mechanism_proof" in c]
    if declared:
        from e06_mechanisms import MODE, TIMED_ARMS, observe
        require(all(c.get("mechanism_proof") == MODE for c in declared), "unknown mechanism proof selector")
        selected = {c["id"] for c in declared}
        observed = [s for s in samples if s["sequence"]["cell_id"] in selected
                    and (s["probe"] == "count" or s["probe"] in TIMED_ARMS)]
        mechanism["mechanism_evidence"] = observe(observed, bindings=[proof_binding] * len(observed))
    return {"schema":"txplane.e06-cost-report.v1", "science_pass":False,
        "status":"DIAGNOSTIC_ONLY", "comparison":comparison, **mechanism,
        "checks":{"paired_execution_and_accounting_valid":True,
            "all_required_mechanisms_fully_attributed":False,
            "all_baselines_measured":False,
            "all_transaction_residuals_within_explained_band":all(r["residual_ratio"] <= policy["residual_explained_ratio"]
                for r in rows if r["residual_ratio"] is not None),
            "has_near_timer_floor_stages":any(r["short_stages"] for r in rows)},
        "policy":policy, "baselines":baselines, "coverage":coverage, "coverage_by_cell_arm":coverage_by_cell_arm,
        "coverage_by_role":coverage_by_role, "deployment_completeness":deployment_proofs,
        "rows":rows, "summary":summaries, "calibrations":calibrations,
        "probe_pairs":stages["pairs"] if comparison in ("probe", "probe-count", "probe-trace") else [],
        "baseline_pairs":stages["pairs"] if comparison in ("cold-rebuild", "direct-copy", "ipc-copy") else [],
        "cold_rebuild_evidence":cold,
        "domain_baselines":domain,
        "limits":["C2/H0/H1/H6 gates are not granted by this report",
            "cold-rebuild resets software preparation, member/image caches and engine per invocation, not OS or CPU caches",
            "stage_authority is host terminal effect authorization only, not guest Grant/Frame authorization",
            "service wall is run_next, not whole application end-to-end or queue time",
            "CPU encloses wall bracket; wall minus CPU is NOT measured wait",
            "off means stage-probe off, not clock-free; both arms collect CPU outside the wall bracket",
            "all valid samples including statistical outliers are retained; failed captures invalidate the run",
            "VM envelope includes guest and kernel; not guest-only time",
            "guest.execute is host interpreter elapsed time dispatching guest instructions, not native machine cycles",
            "execution partition complete means collector closure, not whole-mechanism coverage proof",
            "deploy_validate covers deployment/package validation; deploy_normalize covers artifact/member image normalization; deploy_publish covers ledger publication",
            "diagnostic HCALL/hash/copy intervals overlap and are not additive",
            "not-observed and absent calibration are never zero",
            "deploy/warmup/recovery kept separately; activation requires explicit lifecycle timing observations",
            "no optimization superiority; required B-* baselines and fine mechanism timings remain incomplete"]}


def render(output, report, *, compact=False):
    """Called inside the new stage report directory; outer lineage hashes files."""
    if compact:
        from report_storage import write_record
        refs = {'fine_diagnostics': 'e06-fine-diagnostics.json'} if 'fine_diagnostics' in report else {}
        if 'lifecycle_cost' in report and (output / 'lifecycle-cost.json').exists():
            refs['lifecycle_cost'] = 'lifecycle-cost.json'
        write_record(output / 'e06-cost.json', report, refs)
    else:
        write_new(output / "e06-cost.json", report)
    with (output / "e06-residual-sources.tsv").open("x", newline="") as handle:
        fields = ["cell_id", "arm", "process_instance_id", "transaction_id", "role", "lifecycle", "source", "exclusive_ns"]
        writer = csv.DictWriter(handle, fieldnames=fields, delimiter="\t")
        writer.writeheader()
        for row in report["rows"]:
            for source, ns in (row["residual_sources_ns"] or {}).items():
                writer.writerow({**{key: row[key] for key in fields[:-2]}, "source": source, "exclusive_ns": ns})
    fields = ["cell_id", "arm", "seed", "repetition", "process_instance_id", "transaction_id", "role", "status", "lifecycle",
              "service_wall_ns", "service_thread_cpu_ns", "native_instructions", "gas_consumed", "guest_wall_ns", "attributed_ns",
              "coarse_unclassified_ns", "uncovered_ns", "residual_ns", "residual_ratio", "attribution_status"]
    with (output / "e06-transactions.tsv").open("x", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore", delimiter="\t")
        writer.writeheader(); writer.writerows(report["rows"])
    write_new(output / "e06-coverage.json", {"coverage":report["coverage"],
        "coverage_by_cell_arm":report["coverage_by_cell_arm"], "coverage_by_role": report["coverage_by_role"],
        "deployment_completeness": report["deployment_completeness"], "baselines":report["baselines"], "limits":report["limits"]})
    domain = report['domain_baselines']
    if domain is not None:
        write_new(output / 'e06-domain-baselines.json', domain)
        with (output / 'e06-domain-pairs.tsv').open('x', newline='') as handle:
            fields = list(domain['rows'][0]) if domain['rows'] else ['separate_cell', 'same_cell']
            writer = csv.DictWriter(handle, fieldnames=fields, delimiter='\t')
            writer.writeheader(); writer.writerows(domain['rows'])
    def table(headers, rows):
        return '<table border="1"><tr>' + ''.join('<th>'+escape(h)+'</th>' for h in headers) + '</tr>' + ''.join(
            '<tr>'+''.join('<td>'+escape(str(v) if v is not None else 'N/A')+'</td>' for v in row)+'</tr>' for row in rows) + '</table>'
    text = ('<!doctype html><meta charset="utf-8"><title>E06 cost attribution</title><h1>E06 — DIAGNOSTIC_ONLY</h1>'
            '<p>Business/clock validation is not science admission. Exact span accounting is not full mechanism attribution.</p>'
            '<p><a href="e06-cost.json">Numerical source, calibration, policy and confidence intervals</a> · '
            '<a href="e06-transactions.tsv">Per-transaction residual ledger</a>'
            ' · <a href="e06-residual-sources.tsv">Exclusive residual sources (still unexplained)</a>'
            + (' · <a href="lifecycle-cost.html">Lifecycle cost layers</a>'
               if report.get("lifecycle_cost") else '')
            + '</p><h2>Required stages</h2>')
    text += table(['Stage', 'Coverage', 'Observed sites'], [(r['stage'], r['status'], ', '.join(r['sources'])) for r in report['coverage']])
    text += '<h2>Required baselines (not inferred from counters)</h2>' + table(['Baseline', 'Status', 'Limit'],
        [(r['id'], r['status'], r['reason']) for r in report['baselines']['baselines']])
    if domain is not None:
        text += '<h2>Same/separate domain: matched read-only outcomes</h2><p>' + escape(domain['status']) + '</p>'
        text += '<p>Different guest call paths, member layouts and security scope. Not a domain-switch-only estimate. '
        text += '<a href="e06-domain-baselines.json">Equivalence, outcome digests and confidence intervals</a> · '
        text += '<a href="e06-domain-pairs.tsv">Every paired transaction, actual Gas/instructions/calls and CPU</a></p>'
        text += table(['Calls', 'Bytes', 'Probe', 'Role', 'Lifecycle', 'Independent pairs', 'Transactions',
                       'Separate wall median', 'Same wall median', 'Mean delta CI95'],
            [(r['calls'], r['object_bytes'], r['probe'], r['role'], r['lifecycle'], r['independent_pairs'],
              r['transaction_pairs'], r['separate_wall_ns']['median'], r['same_wall_ns']['median'],
              r['mean_delta_wall_ci95_ns']) for r in domain['summary']])
        text += ''.join('<p>'+escape(v)+'</p>' for v in domain['limits'])
    if report['cold_rebuild_evidence']:
        text += '<h2>B-COLD executed-path evidence</h2><p>Each invocation resets software caches and rebuilds the engine inside service timing. OS/CPU caches are not flushed. Matched results are in <a href="probe-pairs.tsv">paired costs</a>.</p>'
        text += table(['Process', 'Transaction', 'Reset ns', 'Engine build ns', 'Member cache'],
            [(p['process_instance_id'], t['transaction_id'], t['reset_ns'], t['engine_build_ns'], t['member_cache'])
             for p in report['cold_rebuild_evidence'] for t in p['transactions']])
    fine = report.get('fine_diagnostics', [])
    if fine:
        text += '<h2>Guest internal instruction-body counts</h2><p>Same-build RX symbols; inlined callees count with emitted caller. Counts are not wall time and do not reduce the time residual.</p>'
        text += table(['Cell', 'Transaction', 'Kernel bodies', 'Unclassified', 'Exclusive families'],
            [(s['cell_id'], t['transaction_id'], t['kernel_steps'], t['unclassified_steps'], t['families'])
             for s in fine for t in s['guest']])
        text += '<h2>B-HOST-PATH: matched native SHA-256</h2><p>Operation/partial only. Service allocation and digest included; guest transport, Grant/Frame, Gas and commit absent. Batches in one process are not independent repetitions; no speedup or tail claim.</p>'
        text += table(['Cell', 'Input bytes', 'Matched guest calls', 'Batch operations', 'Median batch wall ns', 'Median batch CPU ns'],
            [(s['cell_id'], len(c['input_hex'])//2, len(c['matches']), s['host_path']['batch_size'],
              statistics.median(v['wall_ns'] for v in c['samples']), statistics.median(v['thread_cpu_ns'] for v in c['samples']))
             for s in fine for c in s['host_path']['cases']])
    text += '<h2>Stratified service costs — ns</h2>' + table(
        ['Cell', 'Arm', 'Role', 'Terminal', 'Lifecycle', 'Processes', 'Samples', 'Wall median', 'Thread CPU median', 'Mean CI95', 'Residual ratio max', 'p95', 'p99'],
        [(r['cell_id'], r['arm'], r['role'], r['status'], r['lifecycle'], r['independent_sequences'],
          r['service_wall_ns']['samples'], r['service_wall_ns']['median'], r['service_thread_cpu_ns']['median'],
          r['mean_wall_ci95_ns'], r['residual_ratio']['max'] if r['residual_ratio'] else None,
          r['p95']['ns'], r['p99']['ns']) for r in report['summary']])
    text += '<h2>Limits</h2>' + ''.join('<p>'+escape(v)+'</p>' for v in report['limits'])
    with (output / 'e06.html').open('x') as handle:
        handle.write(text)
