"""E03 statistics over oracle-checked, whole independent collection blocks.

No guest execution, outlier filtering, timing subtraction, or scientific credit
is performed here. Callers retain each immutable raw attempt and freeze the
returned policy before starting a distinct paper run.
"""
import math
import random
import statistics
from bisect import bisect_right
from functools import cache

from benchmark_stats import quantile
from domain_workloads import CURRENT_SAMPLING_REVISION
from t6_scan import encoded, require, sha


QUANTILES = {"p50": .50, "p95": .95, "p99": .99}
MINIMUM = {"p50": 1, "p95": 1000, "p99": 10000}
LIMITS = {"p50": .10, "p95": .20, "p99": .30}


def freeze_policy(pilot_id, pilot_sha256, cells, warmup_transactions, *,
                  bootstrap_replicates=1000, seed=303, extension_blocks=(),
                  relative_ci_limits=None, split_drift_limits=None, revision=CURRENT_SAMPLING_REVISION, samples_per_block=None):
    """Freeze validity-only stopping rules; numerical thresholds are advisory.

    Revision 1 retains the historical 20 x 500 population and tail diagnostics.
    Revision 2 freezes 20 x 50 (or a preselected 100) for paired effects; tails
    remain descriptive and never trigger automatic whole-matrix extension.
    Revision 3 keeps that population and measures p95 as its only tail.
    Pilot data live in another run and cannot enter either paper population.
    """
    require(isinstance(pilot_id, str) and pilot_id, "missing pilot identity")
    require(isinstance(pilot_sha256, str) and len(pilot_sha256) == 64
            and all(c in "0123456789abcdef" for c in pilot_sha256), "invalid pilot hash")
    cells = list(cells)
    require(cells and all(isinstance(c, str) and c for c in cells)
            and len(set(cells)) == len(cells), "missing/duplicate policy cells")
    require(type(warmup_transactions) is int and 0 <= warmup_transactions <= 64,
            "warmup must fit the driver transaction limit")
    require(type(bootstrap_replicates) is int and bootstrap_replicates >= 1000,
            "at least 1000 bootstrap replicates required")
    require(type(seed) is int and seed >= 0, "invalid bootstrap seed")
    require(type(revision) is int and revision in (1, 2, 3), "unknown statistics revision")
    samples_per_block = (500 if revision == 1 else 50) if samples_per_block is None else samples_per_block
    require(type(samples_per_block) is int and samples_per_block in ((500,) if revision == 1 else (50, 100)),
            "sample count is not permitted by the registered revision")
    extension_blocks = list(extension_blocks)
    require(revision == 1 or not extension_blocks, "paired protocol has no automatic extension")
    require(all(type(n) is int and n > 20 for n in extension_blocks)
            and extension_blocks == sorted(set(extension_blocks)), "invalid fixed extension schedule")
    names = ("p50", "p95") if revision == 3 else tuple(QUANTILES)
    default_limits = {name: LIMITS[name] for name in names}
    ci = dict(default_limits if relative_ci_limits is None else relative_ci_limits)
    drift = dict(default_limits if split_drift_limits is None else split_drift_limits)
    for limits in (ci, drift):
        require(set(limits) == set(names) and all(type(x) in (float, int)
                and math.isfinite(x) and 0 < x <= 1 for x in limits.values()), "invalid stability limits")
    policy = dict(schema=f"txplane.domain-statistics-policy.v{revision}", pilot_id=pilot_id,
                  pilot_sha256=pilot_sha256, cells=cells, warmup_transactions=warmup_transactions,
                  initial_blocks=20, samples_per_block=samples_per_block, block_checkpoints=[20] + extension_blocks,
                  minimum_clusters=20, minimum_observations={name: MINIMUM[name] for name in names}, confidence=.95,
                  bootstrap_replicates=bootstrap_replicates, seed=seed,
                  relative_ci_limits=ci, split_drift_limits=drift,
                  sampling_unit="whole independent sequence or fresh-instance collection block",
                  selection="all planned blocks; no outlier removal; infrastructure-only whole-block retries",
                  stopping="at fixed checkpoints, stop only on coverage and validity; never on benefit",
                  threshold_action="warning; does not block execution, replay or export",
                  pilot_reuse=False, timing_subtraction=False)
    if revision >= 2:
        policy.update(primary="paired block mean cost difference and 95% CI",
                      tails=("p95 descriptive diagnostic" if revision == 3 else
                             "descriptive diagnostics; no all-cell p95/p99 completion gate"),
                      stopping="complete the frozen population and semantics; no precision/significance/benefit gate",
                      automatic_extension=False)
    return policy | {"policy_sha256": sha(encoded(policy))}


def validate_policy(policy):
    schemas = {f"txplane.domain-statistics-policy.v{v}": v for v in (1, 2, 3)}
    require(policy.get("schema") in schemas, "unknown statistics policy")
    revision = schemas[policy["schema"]]
    body = {k: v for k, v in policy.items() if k != "policy_sha256"}
    require(policy.get("policy_sha256") == sha(encoded(body)), "statistics policy changed after freeze")
    expected = freeze_policy(policy["pilot_id"], policy["pilot_sha256"], policy["cells"],
                             policy["warmup_transactions"], bootstrap_replicates=policy["bootstrap_replicates"],
                             seed=policy["seed"], extension_blocks=policy["block_checkpoints"][1:],
                             relative_ci_limits=policy["relative_ci_limits"],
                             split_drift_limits=policy["split_drift_limits"], revision=revision,
                             samples_per_block=policy["samples_per_block"])
    require(policy == expected, "unsupported/relaxed statistics policy")


def _population(clusters, expected_blocks):
    """Reject omissions/duplicates. Preserve failures; never analyze survivors."""
    expected = list(expected_blocks)
    require(expected and len(set(expected)) == len(expected), "missing/duplicate expected blocks")
    grouped = {block: [] for block in expected}
    identities, processes, attempts = set(), set(), []
    for cluster in clusters:
        block, identity = cluster["block_id"], cluster["sequence_id"]
        require(block in grouped, "unplanned statistical block")
        require(isinstance(identity, str) and identity and identity not in identities,
                "duplicate/missing independent sequence identity")
        identities.add(identity)
        attempt = cluster.get("attempt", 1)
        require(type(attempt) is int and attempt >= 1, "invalid attempt index")
        require(cluster["status"] in ("valid", "infrastructure-failure", "business-failure"),
                "unknown sequence status")
        process = cluster.get("process_instance_id")
        if cluster["status"] == "valid" or process is not None:
            require(isinstance(process, str) and process and process not in processes,
                    "missing/reused independent process identity")
            processes.add(process)
        grouped[block].append(cluster)
        attempts.append(dict(block_id=block, sequence_id=identity, attempt=attempt,
                             status=cluster["status"], observations=len(cluster.get("observations", [])),
                             raw_sha256=cluster.get("raw_sha256"), failure=cluster.get("failure")))
    selected = []
    for block in expected:
        rows = sorted(grouped[block], key=lambda c: c.get("attempt", 1))
        require(rows, "missing planned statistical block")
        require([r.get("attempt", 1) for r in rows] == list(range(1, len(rows) + 1)),
                "duplicate/missing attempt in statistical block")
        require(all(r["status"] == "infrastructure-failure" and r.get("failure") for r in rows[:-1]),
                "only documented infrastructure failures permit a whole-block retry")
        selected.append(rows[-1])
    valid = all(c["status"] == "valid" for c in selected)
    if valid:
        require(all(c.get("observations") for c in selected), "empty valid statistical block")
        for key in ("input_sha256", "artifact_sha256"):
            values = [c.get(key) for c in selected]
            require(all(isinstance(v, str) and v for v in values) and len(set(values)) == 1,
                    f"missing/changed {key} inside statistical population")
    return selected, attempts, valid


def _values(clusters, metric):
    values = [[observation.get(metric) for observation in c["observations"]] for c in clusters]
    require(all(type(value) in (float, int) and math.isfinite(value) and value >= 0
                for cluster in values for value in cluster), "missing/nonfinite/negative metric")
    return values


def _relative(delta, center):
    return abs(delta) / abs(center) if center else (0.0 if delta == 0 else None)


def _cluster_quantiles(values, replicates, seed, quantiles=QUANTILES):
    """Exact pooled quantiles after resampling whole clusters with replacement.

    Sort once and index each cluster's cumulative observation count. Resampled
    cluster multiplicities then give an integer weighted CDF, so binary search
    finds the same order statistics without scanning every observation for
    every replicate. Ties retain their original value/type and cluster order.
    """
    count = len(values)
    ordered = sorted((value, i) for i, block in enumerate(values) for value in block)
    counts, prefixes = [0] * count, []
    for _, cluster in ordered:
        counts[cluster] += 1
        prefixes.append(tuple(counts))
    sizes = [len(block) for block in values]
    rng = random.Random(seed)
    output = {name: [] for name in quantiles}
    for _ in range(replicates):
        weights = [0] * count
        for _ in range(count):
            weights[rng.randrange(count)] += 1
        n = sum(size * weight for size, weight in zip(sizes, weights))
        indices = {name: (n - 1) * fraction for name, fraction in quantiles.items()}
        targets = sorted({int(i) for i in indices.values()} | {math.ceil(i) for i in indices.values()})
        active = [(cluster, weight) for cluster, weight in enumerate(weights) if weight]

        @cache
        def cumulative(index):
            prefix = prefixes[index]
            return sum(prefix[cluster] * weight for cluster, weight in active)

        found, lower = {}, 0
        for target in targets:
            lower = bisect_right(range(len(ordered)), target, lo=lower, key=cumulative)
            found[target] = ordered[lower][0]
        for name, index in indices.items():
            low = int(index)
            output[name].append(found[low] + (found[math.ceil(index)] - found[low]) * (index - low))
    return {name: [quantile(points, .025), quantile(points, .975)] for name, points in output.items()}


def distribution(clusters, expected_blocks, policy, metric="wall_ns"):
    """Return pooled observations, with unavailable tails explicitly unqualified."""
    validate_policy(policy)
    selected, attempts, valid = _population(clusters, expected_blocks)
    result = dict(schema="txplane.domain-distribution.v1", metric=metric, attempts=attempts,
                  independent_clusters=len(selected), policy_sha256=policy["policy_sha256"],
                  samples_per_cluster=[len(c.get("observations", [])) for c in selected],
                  source_run_ids=list(dict.fromkeys(c.get("run_id") for c in selected)),
                  bootstrap_unit=policy["sampling_unit"], quantile="linear interpolation at (n-1)*p",
                  status="invalid" if not valid else "diagnostic", quantiles={},
                  selection="all observations including high latency; no trimming",
                  failure_attempts=sum(a["status"] != "valid" for a in attempts))
    if not valid:
        return result | dict(n=sum(len(c.get("observations", [])) for c in selected),
                             unavailable_reason="a planned block failed; no surviving-subset statistics")
    values = _values(selected, metric)
    pooled = [value for block in values for value in block]
    median = quantile(pooled, .5)
    quantiles = {name: fraction for name, fraction in QUANTILES.items() if name in policy["minimum_observations"]}
    intervals = _cluster_quantiles(values, policy["bootstrap_replicates"], policy["seed"], quantiles)
    split = len(values) // 2
    first = [v for b in values[:split] for v in b]
    last = [v for b in values[split:] for v in b]
    result.update(n=len(pooled), median=median, minimum=min(pooled), maximum=max(pooled),
                  mean=statistics.mean(pooled), q25=quantile(pooled, .25), q75=quantile(pooled, .75),
                  iqr=quantile(pooled, .75) - quantile(pooled, .25),
                  mad=statistics.median(abs(v - median) for v in pooled))
    for name, fraction in quantiles.items():
        point = quantile(pooled, fraction)
        interval = intervals[name]
        width = _relative(interval[1] - interval[0], point)
        drift = _relative(quantile(last, fraction) - quantile(first, fraction), point) if first else None
        reasons = []
        if len(pooled) < policy["minimum_observations"][name]:
            reasons.append("insufficient request observations")
        if len(selected) < policy["minimum_clusters"]:
            reasons.append("insufficient independent clusters")
        if width is None or width > policy["relative_ci_limits"][name]:
            reasons.append("confidence interval wider than frozen limit")
        if drift is None or drift > policy["split_drift_limits"][name]:
            reasons.append("first/last block halves drift beyond frozen limit")
        result["quantiles"][name] = dict(estimate=point if not reasons or name == "p50" else None,
            diagnostic_estimate=point, ci95=interval, relative_ci_width=width, split_relative_drift=drift,
            qualified=not reasons, unavailable_reasons=reasons)
    if all(q["qualified"] for q in result["quantiles"].values()):
        result["status"] = "qualified"
    return result


def paired_comparison(baseline, candidate, expected_blocks, policy, metric="wall_ns"):
    """Paired cluster bootstrap of mean cost differences, never unpaired ratios."""
    validate_policy(policy)
    left, left_attempts, left_valid = _population(baseline, expected_blocks)
    right, right_attempts, right_valid = _population(candidate, expected_blocks)
    require(not ({c["sequence_id"] for c in baseline} & {c["sequence_id"] for c in candidate}),
            "paired populations reuse a sequence")
    require(not ({c.get("process_instance_id") for c in baseline if c.get("process_instance_id")}
                 & {c.get("process_instance_id") for c in candidate if c.get("process_instance_id")}),
            "paired populations reuse a process")
    result = dict(schema="txplane.domain-paired-comparison.v1", metric=metric,
                  independent_pairs=len(left), baseline_attempts=left_attempts,
                  candidate_attempts=right_attempts, policy_sha256=policy["policy_sha256"],
                  statistic="mean of paired block arithmetic-mean costs and percentage changes",
                  status="diagnostic", pairs=[])
    if not (left_valid and right_valid):
        return result | dict(status="invalid", unavailable_reason="paired block failed; no surviving pairs")
    lv, rv = _values(left, metric), _values(right, metric)
    for a, b, av, bv in zip(left, right, lv, rv):
        require(a["input_sha256"] == b["input_sha256"], "paired input mismatch")
        require(a.get("semantic_digests") and a["semantic_digests"] == b.get("semantic_digests")
                and len(a["semantic_digests"]) == len(av) == len(bv), "paired semantic/population mismatch")
        am, bm = statistics.mean(av), statistics.mean(bv)
        result["pairs"].append(dict(block_id=a["block_id"], baseline_sequence_id=a["sequence_id"],
            candidate_sequence_id=b["sequence_id"], baseline=am, candidate=bm, delta=bm - am,
            overhead_percent=(bm / am - 1) * 100 if am else None))
    rng = random.Random(policy["seed"])
    for metric_name in ("delta", "overhead_percent"):
        points = [p[metric_name] for p in result["pairs"]]
        if any(v is None for v in points):
            result[metric_name] = dict(estimate=None, ci95=None, unavailable_reason="zero baseline")
            continue
        boot = [statistics.mean(points[rng.randrange(len(points))] for _ in points)
                for _ in range(policy["bootstrap_replicates"])]
        result[metric_name] = dict(estimate=statistics.mean(points), ci95=[quantile(boot, .025), quantile(boot, .975)])
    if len(left) >= policy["minimum_clusters"]:
        result["status"] = "paired-ci-available"  # validity is independent of benefit/sign
    return result


def probe_semantics(raw, request):
    """Project an oracle-verified sequence for same-deployment probe equality.

    The independent oracle verifies every state transition, including optional
    trace readbacks. Equal instance genesis and the entire ordered transition
    prefix therefore establish equal prestate at each matched transaction;
    endpoint equality alone, or the business digest (which omits fees), cannot.
    Physical process identities, timing and diagnostic trace payloads are not
    semantic outputs. The return value is still read from the canonical trace.
    """
    from domain_oracle import canonical_receipt

    require(raw["request_sha256"] == sha(encoded(request)), "probe request hash mismatch")
    require(raw["configuration"] == request["execution"]["configuration"], "probe configuration mismatch")
    require(request["probe"] in ("off", "count", "trace"), "unknown probe")
    require(request.get("cold_setup", "fresh-deploy") == "fresh-deploy",
            "probe equivalence requires the same fresh-deploy initialization")
    configuration = {k: v for k, v in raw["configuration"].items() if k not in (
        "domain_probe", "state_readbacks", "security_invocation_observer",
        "function_invocation_observer", "user_execution_observer")}
    inputs = {k: v for k, v in request.items() if k not in (
        "sequence_id", "execution", "probe", "bpa", "kernel")}
    inputs.update(configuration=configuration, driver_sha256=raw["driver_sha256"],
                  members=raw["members"], backend=raw["backend"])
    indices = {row["instance_id"]: index for index, row in enumerate(raw["instances"])}
    require(indices and len(indices) == len(raw["instances"]), "missing/duplicate probe instance")
    instances = [dict(state_before_sha256=sha(encoded(row["state_before"])),
                      state_after_sha256=sha(encoded(row["state_after"])),
                      pending_transactions_after=row["pending_transactions_after"])
                 for row in raw["instances"]]
    transactions = []
    for tx in raw["transactions"]:
        receipt = canonical_receipt(tx["receipt"])
        returned = [t.split(";returned=", 1)[1] for t in receipt["trace"]
                    if t.startswith("txplane-suite4-result-v1;returned=")]
        if tx["role"] == "deploy":
            require(not returned and tx["receipt"]["returned_hex"] == "", "unexpected deployment return")
            returned_hex = ""
        else:
            require(len(returned) == 1, "missing/duplicate canonical probe return")
            returned_hex = "" if returned[0] == "-" else returned[0]
            require(returned_hex == tx["receipt"]["returned_hex"], "probe return changed")
        # Keep status, effects, error material, all accounting counters, and the
        # independently decoded fee. Neither ordinary JSON nor a business-only
        # semantic digest is a substitute for this canonical receipt.
        projection = {k: v for k, v in receipt.items() if k not in ("trace", "transaction_id")}
        projection["returned_hex"] = returned_hex
        transactions.append(dict(instance=indices[tx["instance_id"]], role=tx["role"],
                                 command=tx.get("command"), receipt=projection))
    require(transactions and sum(tx["role"] == "measure" for tx in transactions)
            == request["measured_transactions"], "incomplete probe transition sequence")
    return dict(schema="txplane.domain-probe-semantics.v1", inputs=inputs,
                instances=instances, transactions=transactions)


def probe_equivalence(probes, expected_blocks):
    """Check complete, independently executed calibration arms without timing bootstrap."""
    require(set(probes) == {"off", "count", "trace"}, "off/count/trace calibration incomplete")
    selected, failures, pairs = {}, [], []
    identities, processes = set(), set()
    for probe, rows in probes.items():
        for row in rows:
            require(row.get("probe") == probe, "probe label mismatch")
            require(row["sequence_id"] not in identities, "probe populations reuse a sequence")
            identities.add(row["sequence_id"])
            process = row.get("process_instance_id")
            require(process is None or process not in processes, "probe populations reuse a process")
            if process is not None:
                processes.add(process)
        selected[probe], _, _ = _population(rows, expected_blocks)
        for row in selected[probe]:
            evidence = row.get("probe_semantics")
            if (row["status"] != "valid" or not isinstance(evidence, dict)
                    or evidence.get("schema") != "txplane.domain-probe-semantics.v1"
                    or not all(evidence.get(k) for k in ("inputs", "instances", "transactions"))):
                failures.append(dict(probe=probe, block_id=row["block_id"],
                                     reason="failed block or missing canonical probe semantics"))
    for probe in ("count", "trace"):
        for off, observed in zip(selected["off"], selected[probe]):
            require(off.get("artifact_sha256") == observed.get("artifact_sha256"),
                    "probe calibration changed artifacts")
            left, right = off.get("probe_semantics"), observed.get("probe_semantics")
            comparable = (off["status"] == observed["status"] == "valid"
                          and isinstance(left, dict) and isinstance(right, dict))
            equal = comparable and left == right and off["input_sha256"] == observed["input_sha256"]
            pairs.append(dict(probe=probe, block_id=off["block_id"], status="PASS" if equal else "FAIL",
                baseline_sequence_id=off["sequence_id"], candidate_sequence_id=observed["sequence_id"],
                baseline_raw_sha256=off.get("raw_sha256"), candidate_raw_sha256=observed.get("raw_sha256"),
                baseline_semantics_sha256=sha(encoded(left)) if left else None,
                candidate_semantics_sha256=sha(encoded(right)) if right else None))
            if comparable and not equal:
                failures.append(dict(probe=probe, block_id=off["block_id"],
                    reason="same-deployment input/state/ordered canonical receipt mismatch",
                    differing_components=[k for k in ("inputs", "instances", "transactions") if left.get(k) != right.get(k)]))
    return dict(schema="txplane.domain-probe-equivalence.v1",
                status="PASS" if not failures and all(p["status"] == "PASS" for p in pairs) else "FAIL",
                required_probes=["off", "count", "trace"], pairs=pairs, failures=failures,
                scope="same deployment, temperature, input, initial state, budget and complete transaction prefix; Gas/Fee included")


def probe_calibration(probes, expected_blocks, policy, metric="wall_ns"):
    equivalence = probe_equivalence(probes, expected_blocks)
    return dict(schema="txplane.domain-probe-calibration.v1", metric=metric,
                status="valid" if equivalence["status"] == "PASS" else "invalid",
                semantic_equivalence=equivalence,
                baseline="off retains normal LINEAGE/load-set/VM logs; not zero instrumentation",
                distributions={p: distribution(rows, expected_blocks, policy, metric) for p, rows in probes.items()},
                increments={p: paired_comparison(probes["off"], probes[p], expected_blocks, policy, metric)
                            for p in ("count", "trace")}, timing_subtraction=False)


def timing_calibration(empty_brackets_ns, empty_loops_ns, stage_samples_ns, *, batch_size=1):
    """Consume raw calibration from the measured driver's actual clock path.

    Stage samples are complete bracket durations, including any legal batch.
    Empty loops execute the same batch trip count. The caller records the clock,
    code path and permitted batching; a Python timer is not a Rust clock proxy.
    """
    require(type(batch_size) is int and batch_size > 0, "invalid timing batch size")
    for values in (empty_brackets_ns, empty_loops_ns, stage_samples_ns):
        require(len(values) >= 32 and all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in values),
                "calibration needs at least 32 finite nonnegative raw observations")
    overhead = max(quantile(empty_brackets_ns, .95), quantile(empty_loops_ns, .95))
    typical = quantile(stage_samples_ns, .5)
    resolved = typical >= 10 * overhead and typical > 0
    return dict(schema="txplane.domain-timing-calibration.v1", batch_size=batch_size,
                empty_brackets_ns=list(empty_brackets_ns), empty_loops_ns=list(empty_loops_ns),
                stage_samples_ns=list(stage_samples_ns), conservative_overhead_p95_ns=overhead,
                minimum_resolved_bracket_ns=10 * overhead, median_bracket_ns=typical,
                median_per_operation_ns=typical / batch_size if resolved else None,
                status="resolved" if resolved else "requires-legal-batching-or-coarser-stage",
                decision="retain raw duration; no fixed subtraction", subtraction_ns=0)


def descriptive_p95_present(report):
    quantiles = report.get("quantiles", {})
    if set(quantiles) != {"p50", "p95"}:
        return False
    tail = quantiles["p95"]
    interval = tail.get("ci95")
    return (isinstance(interval, list) and len(interval) == 2 and type(tail.get("qualified")) is bool
            and all(type(v) in (float, int) and math.isfinite(v) for v in [tail.get("diagnostic_estimate"), *interval])
            and interval[0] <= interval[1])


def complete_population(report, blocks, samples_per_block):
    """A noisy complete population is usable; missing/invalid samples are not."""
    sources = report.get("source_run_ids")
    return (report.get("status") in ("qualified", "diagnostic")
            and report.get("independent_clusters") == blocks
            and report.get("n") == blocks * samples_per_block
            and report.get("samples_per_cluster") == [samples_per_block] * blocks
            and isinstance(sources, list) and len(sources) == 1
            and isinstance(sources[0], str) and bool(sources[0]))


def threshold_warnings(report, policy):
    """Retain failed precision/drift criteria without invalidating observations."""
    warnings = []
    for name, quantile in report.get("quantiles", {}).items():
        for metric, limits in (("relative_ci_width", "relative_ci_limits"),
                               ("split_relative_drift", "split_drift_limits")):
            value = quantile.get(metric)
            limit = policy[limits].get(name)
            if limit is not None and value is not None and value > limit:
                warnings.append(dict(kind="statistics", quantile=name, metric=metric,
                                     observed=value, threshold=limit))
    return warnings


def stopping_decision(policy, completed_blocks, reports):
    """Only frozen checkpoints and complete validity can stop a paper run."""
    validate_policy(policy)
    require(type(completed_blocks) is int and completed_blocks >= 0, "invalid completed block count")
    checkpoints = policy["block_checkpoints"]
    require(completed_blocks <= checkpoints[-1], "sampling exceeds frozen stopping schedule")
    if completed_blocks not in checkpoints:
        return dict(action="continue", next_checkpoint=next(n for n in checkpoints if n > completed_blocks))
    require(set(reports) == set(policy["cells"]), "missing/extra required cell at statistical checkpoint")
    reasons = {}
    for cell, report in reports.items():
        require(report["policy_sha256"] == policy["policy_sha256"], "checkpoint used another policy")
        if (not complete_population(report, completed_blocks, policy["samples_per_block"])
                or (policy["schema"].endswith(".v3") and not descriptive_p95_present(report))
                or policy["pilot_id"] in report["source_run_ids"]):
            reasons[cell] = "coverage, sample count, failures or source population invalid"
    if not reasons:
        return dict(action="stop-valid", scientific_qualification="separate dependency gates still required")
    next_checkpoint = next((n for n in checkpoints if n > completed_blocks), None)
    return dict(action="extend-fixed-batch" if next_checkpoint else "stop-diagnostic",
                next_checkpoint=next_checkpoint, reasons=reasons)
