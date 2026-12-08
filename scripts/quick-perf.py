#!/usr/bin/env python3
"""Benchmark real MMU transactions and render cold/warm latency and throughput.
From the repository root:
    python3 -B scripts/quick-perf.py --memory-backend host-mmu
    python3 -B scripts/quick-perf.py --memory-backend both --cpu 10
    python3 -B scripts/quick-perf.py --memory-backend both --no-build
    python3 -B scripts/quick-perf.py --memory-backend both --case business-coin-transfer-1
    python3 -B scripts/quick-perf.py --report target/quick-perf-pair/RUN
Timing uses verified PGO binaries by default. --no-vm-pgo selects the reference; --pgo-build DIR specifies training inputs for one backend. Both backends run sequentially with separate timing and diagnostic binaries and share verified Guest artifacts. A missing cache fails --no-build. Each run collects fresh samples across the selected scenarios and rounds.
Detailed preparation output is in preparation.log; use --verbose to stream it. --list shows the 20 original scenarios, four Coin workloads and two shared counters. See scripts/performance/README.md for build requirements. Business runs also measure the full transaction interval. The survey is for engineering comparison.
Tests: PYTHONPATH=scripts/tests python3 -B -m unittest test_quick_perf test_quick_perf_pair
"""
import argparse
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from copy import deepcopy
import csv
from datetime import datetime, timezone
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT / "experiments/support/runner"
sys.path.insert(0, str(SUPPORT))
sys.path.insert(0, str(Path(__file__).parent))
PANEL_VERSION = "quick-perf-26-v6-shared-counter"
CALLS = 8
COLD_INDEX = 0
WARM_START = 3
# All cells commit successfully. Failure-path throughput requires a separate panel.
PANEL = [
    ("sensitive", "minimal", "Baseline", "Minimal return", "Minimal return without logging"),
    ("normal", "fib-10", "Baseline", "Original Fib(10) · no hook", "Original Fib baseline: txplane_fib_entry::fib_boot_v1"),
    ("sensitive", "compute-10000", "Compute", "Integer / branch · 10k", "Long loop with integer arithmetic, multiplication, division and branches"),
    ("shape", "shape-muldiv-1000", "Compute", "Multiply / divide · 1k", "Multiply/divide-intensive loop"),
    ("sensitive", "memory-4-sequential-read", "Memory", "Private sequential read · 16 KiB", "Sequential private slot reads including Guest initialization"),
    ("sensitive", "memory-4-permuted-increment", "Memory", "Private random R/W · 16 KiB", "Permuted private slot reads and writes including Guest initialization"),
    ("shape", "imported-4-sequential-read", "Objects", "Object RW, no store · 16 KiB", "Writable grant exercised only by reads"),
    ("shape", "imported-4-same-store", "Objects", "Object same-value store · 16 KiB", "Same-value writes to a shared object with dirty tracking"),
    ("shape", "imported-16-sparse-increment", "Objects", "Object sparse write · 64 KiB", "One write per page of a 16-page object"),
    ("sensitive", "updates-4", "Objects", "Persistent full update · 16 KiB", "Repeated full updates of a persistent object with advancing versions"),
    ("sensitive", "create-8", "Objects", "Create + transfer · 8 objects", "Create and transfer eight objects per transaction, 4 KiB total"),
    ("sensitive", "events-4-128", "Effects", "Events · 4 × 128 B", "Commit four events and their effects"),
    ("t6", "d1-separate-c8-b4", "Calls", "Cross-domain · 8 calls", "Cross-domain calls with a four-byte object"),
    ("t6", "d2-partial-c8-b4", "Calls", "Same-domain partial · 8 calls", "Partial same-domain loading"),
    ("t6", "d2-full-c8-b4", "Calls", "Same-domain full · 8 calls", "Full same-domain loading"),
    ("t6", "d3-static-c8-b4", "Calls", "Static internal · 8 calls", "Static calls within a member"),
    ("normal", "security-call-enter-checked-allow", "Security", "Fib(10) · CALL_ENTER", "Original Fib(10) with entry security checks"),
    ("normal", "security-tx-effect-check-checked-allow", "Security", "Fib(10) · TX_EFFECT_CHECK", "Original Fib(10) with effect security checks"),
    ("normal", "function-known-pair", "Host service", "FUNCTION → Host SHA256", "Dynamic KCALL, FUNCTION dispatch and Host hashing"),
    ("application", "market-swap-series-8", "Application", "Market swap · persistent state", "Successive swaps updating wallet, pool, fees and events"),
    ("business", "business-coin-transfer-1", "Business transaction", "Coin payment · 1 coin", "Whole native Coin payment with Gas settlement and fee pool conservation"),
    ("business", "business-coin-transfer-3", "Business transaction", "Coin batch payment · 3 coins", "One transaction transfers three Coins and checks the batch payment and native fee"),
    ("business", "business-coin-pay-change", "Business transaction", "Coin payment with change", "Split a Coin for payment, retain change and charge successive fees"),
    ("business", "business-coin-merge-pay", "Business transaction", "Consolidate coins and pay", "Merge change before payment and verify consumed inputs, new Coins and remaining balance"),
    ("counter", "shared-counter-increment", "Shared counter", "Shared counter · increment", "Accounts 42/43 alternately increment one bound counter and verify its total and version"),
    ("counter", "shared-counter-read", "Shared counter", "Shared counter · read", "Accounts 42/43 read one nonzero counter, verify its value and absence of UPDATE, and pay their own Gas"),
]

BUSINESS_METRICS = ("cold_transaction_ms", "warm_transaction_ms", "warm_transaction_tps",
                    "warm_prepare_ms", "warm_fee", "warm_effects", "warm_events")
BUSINESS_TIMING = BUSINESS_METRICS[:4]
COIN_METRICS = ("warm_business_effects", "warm_system_effects", "warm_coin_payment",
                "warm_coin_change", "warm_fee_pool_delta")


def is_coin_case(case):
    return case.get("id", "").startswith("business-coin-")


def cases(*, include_scaling=False):
    rows = list(PANEL)
    if include_scaling:
        from steady_workloads import REBALANCE_CASES
        rows.extend(("steady", identifier, "Vault rebalance screening",
                     f"Rebalance: {assets} assets, {candidates} candidates",
                     f"{assets} active assets, {candidates} candidate portfolios and one shared simulated market feed")
                    for identifier, assets, candidates in REBALANCE_CASES)
    return [dict(zip(("batch", "id", "group", "label", "description"), row)) for row in rows]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def write_json(path, value):
    from t6_scan import encoded
    # The producer hashes the file bytes; protocol validation uses this exact
    # canonical representation, including recursively sorted object keys.
    path.write_bytes(encoded(value))


def repeat_cell(cell):
    result = deepcopy(cell)
    result["transactions"] = CALLS
    if "sequence" in result:
        result["sequence"] = {"warmup_transactions": 0, "measured_transactions": CALLS}
    if "modes" in result:
        require(len(result["modes"]) == 1, "survey only repeats a single object access mode")
        result["modes"] *= CALLS
    return result


def sequence_statistics(value):
    rows = value["transactions"]
    require(len(rows) == CALLS + 1 and rows[0]["role"] == "deploy", "incomplete survey sequence")
    previous = 0
    for row in rows:
        start, end = row["service_start_ns"], row["service_end_ns"]
        require(type(start) is int and type(end) is int and previous <= start < end,
                "invalid/nonmonotonic service timing")
        require(row["receipt"]["status"] == "Committed", "rejected transaction in successful-throughput panel")
        previous = end
    calls = rows[1:]
    require(all(row["role"] == "measure" for row in calls), "unexpected role in eight-call survey")
    cold = calls[COLD_INDEX]
    warm = calls[WARM_START:]
    durations = [(r["service_end_ns"] - r["service_start_ns"]) / 1e6 for r in warm]
    window = warm[-1]["service_end_ns"] - warm[0]["service_start_ns"]
    result = {"cold_ms": (cold["service_end_ns"] - cold["service_start_ns"]) / 1e6,
            "warm_ms": statistics.mean(durations), "warm_tps": len(warm) * 1e9 / window,
            "warm_transactions": len(warm), "warm_window_ms": window / 1e6,
            "warm_instructions": statistics.mean(r["receipt"]["native_instructions"] for r in warm),
            "warm_gas": statistics.mean(r["receipt"]["gas_consumed"] for r in warm)}
    if value.get("workload_id") == "business":
        previous = rows[0]["service_end_ns"]
        for row in calls:
            start, end = row["transaction_start_ns"], row["transaction_end_ns"]
            require(type(start) is int and type(end) is int
                    and previous <= start <= row["service_start_ns"] < row["service_end_ns"] <= end,
                    "invalid whole-transaction timing")
            previous = end
        result.update({
            "cold_transaction_ms": (cold["transaction_end_ns"] - cold["transaction_start_ns"]) / 1e6,
            "warm_transaction_ms": statistics.mean(
                (r["transaction_end_ns"] - r["transaction_start_ns"]) / 1e6 for r in warm),
            "warm_transaction_tps": len(warm) * 1e9 / (warm[-1]["transaction_end_ns"] - warm[0]["transaction_start_ns"]),
            "warm_prepare_ms": statistics.mean((r["service_start_ns"] - r["transaction_start_ns"]) / 1e6 for r in warm),
            "warm_fee": statistics.mean(r["fee_settlement"]["fee_amount"] for r in warm),
            "warm_effects": statistics.mean(len(set(r["receipt"]["changed_objects"])
                | set(r["receipt"]["created_objects"]) | set(r["receipt"]["deleted_objects"])) for r in warm),
            "warm_events": statistics.mean(len(r["receipt"]["events"]) for r in warm),
        })
        if value.get("cell_id", "").startswith("business-coin-"):
            require(value.get("business_model") == "native-coin-v2", "missing native Coin business identity")
            result.update({
                "warm_business_effects": statistics.mean(len(r["business_effect_ids"]) for r in warm),
                "warm_system_effects": statistics.mean(len(r["system_effect_ids"]) for r in warm),
                "warm_coin_payment": statistics.mean(r["coin_payment"] for r in warm),
                "warm_coin_change": statistics.mean(r["coin_change"] for r in warm),
                "warm_fee_pool_delta": statistics.mean(r["fee_pool_after"] - r["fee_pool_before"] for r in warm),
            })
    return result


def summarize_case(case, samples, errors, repetitions):
    valid = not errors and len(samples) == repetitions and len({s["repetition"] for s in samples}) == repetitions
    row = {**case, "status": "PASS" if valid else "FAILED", "errors": errors,
           "completed_repetitions": len(samples), "requested_repetitions": repetitions}
    metrics = ("cold_ms", "warm_ms", "warm_tps", "warm_instructions", "warm_gas")
    if samples and all("process_ms" in sample for sample in samples):
        metrics += ("process_ms",)
    if case.get("batch") == "business":
        metrics += BUSINESS_METRICS
    if is_coin_case(case):
        metrics += COIN_METRICS
        row["business_model"] = "native-coin-v2"
    for key in metrics:
        row[key] = statistics.median(s[key] for s in samples) if valid else None
        if key in ("cold_ms", "warm_ms", "warm_tps", *BUSINESS_TIMING):
            row[key + "_min"] = min(s[key] for s in samples) if valid else None
            row[key + "_max"] = max(s[key] for s in samples) if valid else None
    return row


def write_tables(output, report, transactions, sequences):
    def table(name, rows, fields):
        with (output / name).open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
    table("summary.csv", report["cases"], ["id", "batch", "group", "label", "description", "status",
          "cold_ms", "warm_ms", "warm_tps", "cold_ms_min", "cold_ms_max", "warm_ms_min", "warm_ms_max",
          "warm_tps_min", "warm_tps_max", "warm_instructions", "warm_gas", "process_ms", "completed_repetitions",
          "requested_repetitions", "errors", "business_model", *BUSINESS_METRICS, *COIN_METRICS,
          *[key + suffix for key in BUSINESS_TIMING for suffix in ("_min", "_max")]])
    table("transactions.csv", transactions, ["case_id", "repetition", "phase", "call_index", "ms",
          "service_start_ns", "service_end_ns", "status", "instructions", "gas", "sample",
          "transaction_start_ns", "transaction_end_ns", "transaction_ms", "prepare_ms", "fee", "effects", "events",
          "business_effects", "system_effects", "coin_payment", "coin_change", "fee_pool_delta"])
    table("sequences.csv", sequences, ["case_id", "repetition", "cold_ms", "warm_ms", "warm_tps",
          "warm_transactions", "warm_window_ms", "warm_instructions", "warm_gas", "process_ms", "sample", *BUSINESS_METRICS, *COIN_METRICS])
    write_json(output / "summary.json", report)


def build_sources():
    from performance.quick_perf_build import build_sources as inputs
    return inputs(ROOT)


def find_build_base(identity, selected, *, cache_root=None, rebuild=False, external_timing=False):
    cache_root = cache_root or ROOT / "target/quick-perf-builds"
    base = cache_root / identity[:20]
    if rebuild:
        return base.with_name(base.name + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f"))
    batches = {c["batch"] for c in selected}
    fib = any(c["id"] == "fib-10" or c["group"] == "Security" for c in selected)
    for candidate in [*sorted(cache_root.glob(base.name + "-*"), reverse=True), base]:
        complete = all((candidate / batch / "build.json").is_file()
                       or any(candidate.glob(batch + "-*/build.json")) for batch in batches)
        timing = (candidate / "production-driver/build.json").is_file() or any(candidate.glob("production-driver-*/build.json"))
        if complete and (timing or external_timing) and (external_timing or not fib or (candidate / "original-fib/build.json").is_file()):
            return candidate
    return base


class _PreparationStream:
    """Log preparation details. Forward only warnings unless verbose output is enabled."""
    def __init__(self, log, console, verbose):
        self.log, self.console, self.verbose = log, console, verbose
        self.pending = ""

    def write(self, text):
        self.log.write(text)
        if self.verbose:
            self.console.write(text)
        else:
            self.pending += text
            while "\n" in self.pending:
                line, self.pending = self.pending.split("\n", 1)
                self.notice(line + "\n")
        return len(text)

    def notice(self, line):
        if line.lstrip().startswith(("WARNING:", "WARN:", "ERROR:", "FAILED", "FAIL:")):
            self.console.write(line)

    def flush(self):
        self.log.flush()
        self.console.flush()

    def finish(self):
        self.notice(self.pending)
        self.pending = ""
        self.flush()


@contextmanager
def preparation_output(path, *, verbose=False):
    """Capture build preparation output separately from diagnostics, timing and reporting."""
    console, errors = sys.stdout, sys.stderr
    with path.open("w") as log:
        def progress(message):
            print(message, file=log, flush=True)
            print(message, file=console, flush=True)
        stdout = _PreparationStream(log, console, verbose)
        stderr = _PreparationStream(log, errors, True)
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                yield progress
            except BaseException as error:
                # Keep the original exception/exit status, including Ctrl-C.
                print(f"{type(error).__name__}: {error}", file=log, flush=True)
                print(f"Preparation log: {path}", file=errors, flush=True)
                raise
            finally:
                stdout.finish()
                stderr.finish()


def prepare_builds(selected, rebuild, no_build, memory_backend="software-mmu", *, progress=None,
                   vm_pgo=False, pgo_build=None):
    # Protect mutable checkout outputs and same-key bundle assembly. Release
    # before measurements; retain the existing build/performance lease as well.
    import fcntl
    lock = ROOT / "target/quick-perf-prepare.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    require(not lock.is_symlink(), "prepare lock cannot be a symlink")
    with lock.open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        return _prepare_builds(selected, rebuild, no_build, memory_backend, progress=progress,
                               vm_pgo=vm_pgo, pgo_build=pgo_build)


def find_shared_guest(batch, source, report, backend):
    """Share verified Guest bundles across matching S/H sources. Select the runner by backend."""
    other = "host-mmu" if backend == "software-mmu" else "software-mmu"
    return find_guest_for_backend(batch, source, report, other)


def find_guest_for_backend(batch, source, report, producer_backend):
    from performance.quick_perf_build import bundle_identity
    from build_storage import tool_identity
    from performance.quick_perf_preparation import check_build, current_recipe
    from t6_scan import read
    key = bundle_identity(ROOT, source, report, producer_backend)
    cache = ROOT / "target/quick-perf-builds" / producer_backend
    bases = [cache / key[:20], *sorted(cache.glob(key[:20] + "-*"), reverse=True)]
    for base in bases:
        for bundle in [base / batch, *sorted(base.glob(batch + "-*"), reverse=True)]:
            if not (bundle / "build.json").is_file():
                continue
            if not current_recipe(bundle):
                continue
            record = check_build(bundle)
            old = read(bundle / "source-files.json")
            require({k: old.get(k) for k in source} == source, "shared Guest source identity differs")
            require(tool_identity(read(bundle / "toolchains.json")) == tool_identity(report),
                    "shared Guest toolchain identity differs")
            require(record.get("memory_backend") == producer_backend and record.get("workload", "t6") == batch,
                    "shared Guest bundle identity differs")
            return bundle, record
    return None


def run_build_logged(command, log, batch):
    """Keep full build logs and report cache hits and actual build steps."""
    with log.open("w") as stream:
        with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True) as process:
            for line in process.stdout:
                stream.write(line)
                stream.flush()
                if line.startswith(("Component ", "build ", "LOCAL_BUILD_RECORDED:")):
                    print(f"  [{batch}] {line.rstrip()}", flush=True)
            return process.wait()


def diagnostic_metadata(record, bundle):
    """Record the execution path and component origins, including hits on trimmed bundles."""
    if record.get("diagnostic_driver") is not None:
        return record["diagnostic_driver"]
    provenance = record.get("diagnostic_provenance")
    if provenance is None:
        return None
    return {**provenance, "path": str(bundle / "driver"), "component_path": provenance["path"]}


def _prepare_builds(selected, rebuild, no_build, memory_backend="software-mmu", *, progress=None,
                    vm_pgo=False, pgo_build=None):
    from performance.quick_perf_preparation import check_build, current_recipe, prepare_bundle, recipe_identity
    from t6_scan import encoded, read, sha
    from performance_host import exclusive
    from performance.quick_perf_build import bundle_identity, prepare_timing
    from build_storage import tool_identity
    from txplane_build_cache.components import Components, preflight, validate_environment
    progress = progress or (lambda message: print(message, flush=True))
    validate_environment()
    require(vm_pgo or pgo_build is None, "--pgo-build conflicts with --no-vm-pgo")
    if vm_pgo:
        from build_tools.build_vm import select_profile
        select_profile(pgo_build, memory_backend)  # Reject missing/stale training before Guest builds.
    started = time.monotonic()
    print("Check toolchains and build-cache identities…", flush=True)
    report = preflight(ROOT)
    context = Components(ROOT, report)
    source = build_sources()
    context._quick_preparation_sources = source
    identity = sha(encoded(source))
    bundle_key = bundle_identity(ROOT, source, report, memory_backend)
    base = find_build_base(bundle_key, selected, rebuild=rebuild,
                           cache_root=ROOT / "target/quick-perf-builds" / memory_backend, external_timing=True)
    bundles, records = {}, {}
    shared_diagnostic = None
    prepared_sensitive = None
    for batch in dict.fromkeys(c["batch"] for c in selected):
        batch_started = time.monotonic()
        bundle = base / batch
        completed = [p for p in [bundle, *sorted(base.glob(batch + "-*"), reverse=True)]
                     if (p / "build.json").is_file() and current_recipe(p)]
        if completed:
            bundle = completed[0]
        bundle_hit = bool(completed)
        shared = None if bundle_hit or rebuild else find_shared_guest(batch, source, report, memory_backend)
        if bundle_hit:
            progress(f"Reuse checked build: {batch}")
            record = check_build(bundle)
            old = read(bundle / "source-files.json")
            require({k: old.get(k) for k in source} == source, "cached source identity differs")
        elif shared is not None:
            bundle, record = shared
            progress(f"Reuse checked Guest: {batch}")
            print(f"Guest backend: {record['memory_backend']} → {memory_backend}", flush=True)
            if shared_diagnostic is None:
                from performance.quick_perf_diagnostic import prepare_diagnostic
                diagnostics = getattr(context, "_quick_diagnostics", {})
                shared_diagnostic = diagnostics.get((memory_backend, False))
                if shared_diagnostic is None:
                    shared_diagnostic = prepare_diagnostic(context, memory_backend, no_build=no_build)
                    diagnostics[(memory_backend, False)] = shared_diagnostic
                    context._quick_diagnostics = diagnostics
            # This is a runtime composition, not a rewrite of the sealed build.
            # Keep the Guest producer and actual diagnostic driver separately.
            record = dict(record)
            record["guest_bundle"] = {"path": str(bundle), "memory_backend": record["memory_backend"],
                "source_commit": record["source_commit"], "source_files_sha256": record["source_files_sha256"]}
            record.update(memory_backend=memory_backend, diagnostic_driver=shared_diagnostic,
                          driver_sha256=shared_diagnostic["driver_sha256"], host_build=shared_diagnostic["host_build"])
        else:
            require(not no_build, f"no current build for {batch}; rerun without --no-build")
            progress(f"Build {batch} (outside all timing windows)…")
            from main import profile_config
            profile = profile_config("quick")
            def destination(kind):
                path = base / (kind + "-qprep-" + recipe_identity(kind)[:12])
                return path.with_name(path.name + "-" + str(time.time_ns())) if path.exists() else path
            producer = None
            if batch in ("shape", "application"):
                if prepared_sensitive is not None:
                    producer = prepared_sensitive
                elif "sensitive" in bundles:
                    producer = bundles["sensitive"], records["sensitive"]
                elif not rebuild:
                    producer = (find_guest_for_backend("sensitive", source, report, memory_backend)
                                or find_shared_guest("sensitive", source, report, memory_backend))
                if producer is None:
                    producer_path = destination("sensitive")
                    print("Prepare shared sensitive Guest base (outside timing)…", flush=True)
                    producer_record = prepare_bundle(context, producer_path, "sensitive", memory_backend,
                                                     profile, rebuild=rebuild)
                    producer = producer_path, producer_record
                prepared_sensitive = producer
            bundle = destination(batch)
            detail = "four survey cases" if batch == "normal" else "checked Guest/component caches"
            print(f"Prepare {batch}: {detail} (outside timing)…", flush=True)
            record = prepare_bundle(context, bundle, batch, memory_backend, profile,
                source_bundle=None if producer is None else producer[0], rebuild=rebuild)
        require(record.get("memory_backend") == memory_backend, "cached build has another memory backend")
        record["bundle_hit"] = bundle_hit
        record["guest_reused"] = shared is not None
        record["batch_prepare_seconds"] = time.monotonic() - batch_started
        print(f"Prepared {batch}: {record['batch_prepare_seconds']:.2f}s", flush=True)
        bundles[batch], records[batch] = bundle, record
    require(source == build_sources(), "source changed while preparing builds")
    require(len({r["kernel_sha256"] for r in records.values()}) == 1, "mixed Kernel builds")
    require(len({r["driver_sha256"] for r in records.values()}) == 1, "mixed Host builds")
    if any(c["id"] == "fib-10" or c["group"] == "Security" for c in selected):
        progress("Prepare original Fib(10) (outside all timing windows)…")
        fib_base = bundles["normal"].parent if records["normal"]["guest_reused"] else base
        records["normal"]["survey_fib"] = prepare_original_fib(fib_base, args_no_build=no_build, context=context, rebuild=rebuild)
    progress(f"Prepare {memory_backend}-only timing driver (outside all timing windows)…")
    timing_started = time.monotonic()
    if vm_pgo:
        from performance.quick_perf_build import prepare_pgo_timing
        progress("Rebuild PGO timing driver…" if rebuild else "Reuse validated PGO timing driver…")
        timing = prepare_pgo_timing(memory_backend, build=pgo_build, rebuild=rebuild)
    else:
        timing = prepare_timing(context, no_build=no_build, rebuild=rebuild, backend=memory_backend)
    timing_prepare_seconds = time.monotonic() - timing_started
    for record in records.values():
        record["timing_driver"] = timing
        record["build_cache"] = {"bundle_key": bundle_key, "bundle_hit": record["bundle_hit"],
                                 "guest_reused": record["guest_reused"], "guest_bundle": record.get("guest_bundle"),
                                 "preparation_schema": record.get("schema"), "derived_from": record.get("derived_from"),
                                 "guest_cache": record.get("guest_cache"),
                                 "guest_cache_invoked": not (record["bundle_hit"] or record["guest_reused"]),
                                 "batch_prepare_seconds": record["batch_prepare_seconds"],
                                 "diagnostic": record.get("diagnostic_driver", record.get("diagnostic_provenance", {})).get("component_cache"),
                                 "components": [] if record["bundle_hit"] or record["guest_reused"] else record.get("component_artifacts", []), "timing": timing.get("component_cache"),
                                 "timing_prepare_seconds": timing_prepare_seconds,
                                 "timing_scope": "one shared driver preparation per backend; repeated here, do not sum across batches",
                                 "prepare_seconds": time.monotonic() - started}
    require(source == build_sources(), "source changed while building the timing driver")
    return bundles, records, identity


def prepare_original_fib(base, *, args_no_build, context=None, rebuild=False, tool_id=None):
    """Cache the original Fib separately from normal bundles and host backend revisions."""
    from performance.quick_perf_original import prepare_original
    if context is None:
        from txplane_build_cache.components import Components, preflight
        context = Components(ROOT, preflight(ROOT))
    return prepare_original(context, base, no_build=args_no_build, rebuild=rebuild)


def make_request(case, bundle, build, repetition, run_id, diagnostic):
    from t6_scan import read
    from t6_experiment import sequence_request
    from execution_protocol import configuration, select_loop
    selected = deepcopy(read(bundle / "handoff/plan.json"))
    source_id = "security-call-enter-unbound" if case["id"] == "fib-10" else case["id"]
    cell = repeat_cell(next(c for c in selected["cells"] if c["id"] == source_id))
    original_fib = case["batch"] == "normal" and cell.get("workload") == "security"
    if original_fib:
        cell.update(function="fib_boot_v1", payload_hex="", parameters=[], returns=[])
        selected["definitions"]["security"]["argument"] = 10
    selected["cells"] = [cell]
    if case["batch"] == "t6":
        selected["sampling"].update(warmup_transactions=0, measured_transactions=CALLS)
    identity = {"cell_id": cell["id"], "seed": 0, "repetition": repetition}
    if case["batch"] != "t6":
        identity["diagnostic"] = diagnostic
    request = sequence_request(bundle, build, selected, identity, run_id, case["id"] + f":{repetition}:{diagnostic}", 1)
    request["cell_id"] = case["id"]
    if original_fib:
        fib = build["survey_fib"]
        request.update(bpa=fib["bpa"], bpa_sha256=fib["bpa_sha256"])
        for step in request["steps"]:
            step["entry_id"] = fib["entry_id"]
    backend = build.get("memory_backend", "software-mmu")
    caller = request["execution"]["configuration"]["caller"]
    request["execution"]["configuration"] = configuration(caller, request.get("diagnostic", False),
        instrumented=diagnostic, memory_backend=backend)
    default_loop = "host-bounded-segment" if backend == "host-mmu" else "reference-with-step-quiet"
    select_loop(request["execution"]["configuration"], build.get("survey_loop", default_loop))
    if not diagnostic:
        require(request["execution"]["configuration"]["engine"]["vm_logging"] == "quiet",
                "production timing requires a quiet loop; use reference-with-step-quiet")
    return request, selected, cell


def verify_diagnostic(case, selected, cell, value, manifest):
    from workload_protocol import check_business, exact
    if case["batch"] == "sensitive" and cell["family"] == "create":
        from sensitive_workloads import state_type
        type_id = state_type(value)
        # Formal v1 CREATE is one-shot. This survey explicitly measures growing
        # persistent state; verify every new object and preservation of old ones.
        previous = {}
        for row in value["transactions"][1:]:
            exact({o["id"]: o for o in row["objects_before"]}, previous, "CREATE history reset")
            current = {o["id"]: o for o in row["objects_after"]}
            new = set(current) - set(previous)
            require(len(new) == 8 and set(previous) <= set(current), "CREATE lost/duplicated objects")
            exact({i: current[i] for i in previous}, previous, "CREATE modified earlier objects")
            for i in new:
                exact(current[i], {"id": i, "version": 0, "type_id": type_id, "length": 512,
                    "owner": {"kind": "Address", "hex": (bytes([42]) + bytes(31)).hex()},
                    "data_hex": bytes(512).hex(), "data_sha256": hashlib.sha256(bytes(512)).hexdigest()},
                    "wrong created object bytes/ownership")
            receipt = row["receipt"]
            exact(receipt["returned_hex"], "08000000", "wrong CREATE return")
            exact(sorted(receipt["created_objects"]), sorted(new), "wrong CREATE effects")
            exact(sorted(receipt["changed_objects"]), sorted(new), "unexpected CREATE changed set")
            exact(receipt["deleted_objects"], [], "unexpected deletion")
            exact(receipt["events"], [], "unexpected CREATE event")
            previous = current
        exact(value["objects_after"], value["transactions"][-1]["objects_after"], "wrong CREATE endpoint")
        return
    if case["batch"] == "sensitive" and cell["family"] != "updates":
        # V1 event expectations are one-shot. Check every actual invocation
        # independently; no guest state is reset and raw records stay untouched.
        for row in value["transactions"][1:]:
            one = {**value, "transactions": [value["transactions"][0], row],
                   "objects_before": row["objects_before"], "objects_after": row["objects_after"]}
            gaps = check_business(selected, {**cell, "transactions": 1}, one, manifest)
            require(not gaps, f"missing workload evidence: {gaps}")
    else:
        gaps = check_business(selected, cell, value, manifest)
        require(not gaps, f"missing workload evidence: {gaps}")


def verify_t6(cell, value, expected, *, observed=True):
    # W-T6-SCAN returns the last scan's sum (7), not the sum of N results.
    # Keep the frozen definition's business and topology checks for every call.
    require(value["object_before"] == value["object_after"], "T6 scan changed object")
    before = value["object_before"]
    require(before["version"] == 0 and before["sha256"] == cell["object_sha256"]
            and before["length"] == cell["object_bytes"], "wrong T6 object input")
    for row in value["transactions"][1:]:
        receipt = row["receipt"]
        require(all(row[k] == cell[k] for k in ("module", "function", "payload_hex")), "wrong T6 invocation")
        require(receipt["returned_hex"] == expected["returned_le_hex"], "T6 scan result differs")
        require((receipt["loaded_members"] == cell["loaded_members"] if observed else receipt["loaded_members"] is None)
                and receipt["package_member_count"] == cell["member_count"]
                and receipt["dependency_count"] == cell["dependency_count"], "T6 load set differs")
        cross_calls = cell["calls"] if cell["cross_domain_calls"] == "calls" else 0
        require(receipt["cross_domain_calls"] == cross_calls, "T6 cross-domain work differs")
        require(receipt["object_effect_count"] == 0 and receipt["native_instructions"] > 0, "T6 execution/effects differ")


def comparable_business(case, value):
    from workload_protocol import comparable
    if case["batch"] != "t6":
        return comparable(value)
    return {"before": value["object_before"], "after": value["object_after"],
            "receipts": [{k: row["receipt"][k] for k in ("transaction_id", "status", "returned_hex", "gas_consumed",
                "native_instructions", "cross_domain_calls", "object_effect_count", "events", "failure",
                "package_member_count", "dependency_count")} for row in value["transactions"][1:]]}


def driver_layout(path, record, *, explicit_override=False):
    """Recheck the executed bytes; an override cannot inherit archived policy claims."""
    from build_tools.native_link_layout import validate_record
    if explicit_override:
        record = {"driver_sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()}
    return validate_record(path, record, allow_legacy=True)


def prepare_survey_layout(builds, bundles):
    """Observe timing and diagnostic ELF layout outside every native timing window."""
    layouts, checked = {}, {}
    for batch, build in builds.items():
        diagnostic = diagnostic_metadata(build, bundles[batch])
        require(diagnostic is not None, "missing diagnostic driver layout provenance")
        layouts[batch] = {}
        for kind, record in (("timing", build["timing_driver"]), ("diagnostic", diagnostic)):
            path = Path(record["path"])
            key = (str(path.resolve()), record["driver_sha256"],
                   json.dumps({field: record[field] for field in
                       ("native_build_policy", "native_link_layout") if field in record}, sort_keys=True))
            if key not in checked:
                checked[key] = driver_layout(path, record)
            layouts[batch][kind] = checked[key]
    return layouts


def prepare_survey_runtime(builds, bundles, manifest_path):
    from runtime_manifest import bind_manifest, select_runtime
    binding = bind_manifest(manifest_path)
    for batch, build in builds.items():
        diagnostic = diagnostic_metadata(build, bundles[batch])
        require(diagnostic is not None, "missing diagnostic driver runtime provenance")
        mode = "t6" if batch == "t6" else "workload"
        build["runtime_bindings"] = {
            kind: select_runtime(binding, driver["capabilities"][mode])
            for kind, driver in (("timing", build["timing_driver"]), ("diagnostic", diagnostic))}
    return binding


def run_sequence(case, bundle, build, repetition, output, cpu, timeout, diagnostic=False, cpu_prime_ms=0):
    from runtime_manifest import runtime_environment, validate_runtime, process_record
    from process_timing import run_process
    preparation_started_ns = time.monotonic_ns()
    binding = build["runtime_bindings"]["diagnostic" if diagnostic else "timing"]
    from performance.quick_perf_cpu import primed_command
    from performance.quick_perf_driver import check_unobserved_sequence, check_diagnostic_loop, check_quiet_timing_output
    from t6_scan import read
    request, selected, cell = make_request(case, bundle, build, repetition, output.name, diagnostic)
    from txplane_config.integration import require_clean_kernel
    require_clean_kernel(request["kernel"])
    sample = output / "raw" / case["id"] / ("diagnostic" if diagnostic else f"repeat-{repetition + 1:02}")
    sample.mkdir(parents=True)
    write_json(sample / "request.json", request)
    mode = "t6" if case["batch"] == "t6" else "workload"
    driver = build.get("diagnostic_driver", {}).get("path", str(bundle / "driver")) if diagnostic else build["timing_driver"]["path"]
    driver_hash = build["driver_sha256"] if diagnostic else build["timing_driver"]["driver_sha256"]
    argv = ["taskset", "--cpu-list", str(cpu), driver, f"--{mode}-sequence",
            str(sample / "request.json"), str(sample / "sequence.json")]
    prime_ms = cpu_prime_ms
    argv = primed_command(argv, sample / "cpu-priming.json", prime_ms)
    write_json(sample / "command.json", {"argv": argv, "driver_sha256": driver_hash, "diagnostic": diagnostic,
               "cpu_prime_ms": prime_ms,
               "priming_script_sha256": hashlib.sha256((ROOT / "scripts/performance/quick_perf_cpu.py").read_bytes()).hexdigest(),
               "runtime_configuration": binding})
    with (sample / "stdout.log").open("w") as stdout, (sample / "stderr.log").open("w") as stderr:
        result = run_process(argv, cwd=ROOT, env=runtime_environment(binding), stdout=stdout, stderr=stderr, timeout=timeout)
    require(result.returncode == 0, f"driver failed ({result.returncode}); see {sample}")
    if not diagnostic:
        check_quiet_timing_output(sample)
    write_json(sample / "process.json", process_record(result, preparation_started_ns=preparation_started_ns))
    value = read(sample / "sequence.json")
    validate_runtime(value, binding)
    require(value["configuration"]["engine"]["memory_backend"] == build["memory_backend"], "wrong memory backend")
    if not diagnostic:
        check_unobserved_sequence(value)
    else:
        check_diagnostic_loop(value, request["execution"]["configuration"]["engine"]["interpreter_loop"])
    if case["batch"] == "t6":
        from measurement import validate_sequence
        validate_sequence(value, roles=["deploy"] + ["measure"] * CALLS,
                          driver_sha256=driver_hash, entry_id=request["entry_id"], request=request)
        verify_t6(cell, value, selected["expected"], observed=diagnostic)
    else:
        from workload_protocol import validate_sequence
        validate_sequence(value, request, driver_hash)
        if diagnostic:
            verify_diagnostic(case, selected, cell, value, read(bundle / "handoff/manifest.json"))
    return value, str(sample.relative_to(output))


def run_survey(args, selected, output):
    from t6_scan import encoded, sha
    from performance_host import exclusive, snapshot, topology
    from workload_protocol import exact
    from performance.quick_perf_report import render
    started = time.monotonic()
    with preparation_output(output / "preparation.log", verbose=getattr(args, "verbose", False)) as progress:
        progress("Prepare builds (outside all timing windows)…")
        bundles, builds, source_identity = prepare_builds(
            selected, args.rebuild, args.no_build, args.memory_backend, progress=progress,
            vm_pgo=getattr(args, "vm_pgo", True), pgo_build=getattr(args, "pgo_build", None))
    native_layout = prepare_survey_layout(builds, bundles)
    from txplane_config.integration import project
    runtime_started = time.monotonic()
    configuration = project(ROOT, ["host" if args.memory_backend == "host-mmu" else "software"])
    write_json(output / "resolved-config.json", configuration)
    runtime_binding = prepare_survey_runtime(builds, bundles, output / "resolved-config.json")
    runtime_prepare_seconds = time.monotonic() - runtime_started
    for build in builds.values():
        build["survey_loop"] = args.interpreter_loop
    build_seconds = time.monotonic() - started
    summaries, transactions, sequences = [], [], []
    report = {"schema": "txplane.quick-perf.v1", "panel_version": PANEL_VERSION, "status": "RUNNING",
        "created_at": datetime.now(timezone.utc).isoformat(), "source_commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(), "build_source_identity": source_identity,
        "execution_config_identity": configuration["execution_identity"], "configuration_manifest": "resolved-config.json",
        "runtime_preparation": {"seconds": runtime_prepare_seconds, "resolutions": 1, "binding": runtime_binding,
            "reuse": "one frozen manifest reused by all diagnostic and timed children",
            "included_in_build_seconds": True},
        "build_cache": {batch: record.get("build_cache") for batch, record in builds.items()},
        "source_branch": subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT, text=True).strip(),
        "source_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True),
        "host": {"platform": platform.platform(), "python": platform.python_version(),
                 "cpu_model": next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                                    if line.startswith("model name")), "unknown")},
        "cpu": args.cpu, "cpu_topology": None, "repetitions": args.repetitions,
        "memory_backend": args.memory_backend, "interpreter_loop": args.interpreter_loop,
        "static_validation": "full",
        "timing_build": next(iter(builds.values()))["timing_driver"],
        "vm_pgo": next(iter(builds.values()))["timing_driver"].get("vm_pgo", {"enabled": False}),
        "native_link_layout": native_layout,
        "build_seconds": build_seconds, "preparation_log": "preparation.log", "builds": {k: {"path": str(bundles[k]),
            "guest_bundle": v.get("guest_bundle"), "diagnostic_driver": diagnostic_metadata(v, bundles[k]),
            **{f: v[f] for f in ("source_commit", "source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")}}
            for k, v in builds.items()}, "cases": summaries,
        "cpu_conditioning": {"policy": "fixed-host-cpu-time-per-round", "milliseconds": getattr(args, "cpu_prime_ms", 250),
                             "scope": "first case of diagnostic round and each timed round; outside Guest windows; no frequency guarantee"},
        "sampling": {"calls_per_sequence": CALLS, "cold_call": 1, "warmup_calls": [2, 3], "warm_calls": [4, 5, 6, 7, 8]},
        "definitions": {"cold_ms": "first invocation after deployment in a fresh process/ledger/Factory; OS cache not flushed",
            "warm_ms": "median across repeats of mean service time of calls 4–8; same process/ledger/Factory, new transaction sessions",
            "warm_tps": "median across repeats of 5 successful calls / (call8.service_end - call4.service_start); inter-call gaps included",
            "service": "run_next only; includes prepare/load/VM/commit, excludes build/deploy/JSON serialization",
            "build": f"timed: {args.memory_backend}-only, no compiled observers; independent workload-measurement diagnostics excluded",
            "state": "persistent versions advance, CREATE accumulates objects, market balances change; no reset between calls",
            "business_transaction": "business cases only: version lookup, request encoding, submit and run_next through cleanup/commit/fee; excludes setup/deploy, endpoint readback and final JSON, RPC/consensus/durable storage",
            "warm_transaction_tps": "business cases only: 5 successful calls / (call8.transaction_end - call4.transaction_start); includes inter-call harness gaps, median across repeats",
            "warm_prepare_ms": "business cases only: transaction_start to service_start; not VM internal prepare time",
            "native_coin": "Coin genesis funds business and native Gas; current Deploy is uncharged, eight business calls settle into fee_pool; live Coin + native Gas + fee_pool conserves supply (storage price 0)",
            "coin_observation": "fee_pool and registry version scalars read outside each transaction clock; continuous TPS includes inter-call harness gaps; full object snapshots are diagnostic-only",
            "process_ms": "precise launch-to-observed-exit; includes any recorded CPU priming; excludes parent preparation",
            "runtime_preparation": "resolve and bind once before child launches; measured separately, included in build_seconds",
            "scope": "quick engineering survey, not p95/p99, full experiment, concurrency capacity or resident Kernel claim"}}
    if report["cpu_conditioning"]["milliseconds"]:
        report["definitions"]["cpu_conditioning"] = (
            f"fixed {report['cpu_conditioning']['milliseconds']} ms host CPU time before first driver of diagnostic round and each timed round; "
            "outside all Guest windows; fresh process/ledger/Factory; no frequency guarantee")
    report["survey_script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    if "normal" in builds and "survey_fib" in builds["normal"]:
        report["original_fib"] = builds["normal"]["survey_fib"]
    measurement_start = time.monotonic()
    write_json(output / "summary.json", report)
    with exclusive():
        from performance.quick_perf_cpu import select_cpu
        args.cpu, selection = select_cpu(args.cpu)
        report.update(cpu=args.cpu, cpu_topology=topology(args.cpu), cpu_selection=selection)
        print(f"CPU selection: {selection['mode']} CPU {args.cpu}", flush=True)
        if selection.get("warning"):
            print(f"WARNING: {selection['warning']}", flush=True)
        write_json(output / "summary.json", report)
        report["host_before"] = snapshot(args.cpu)
        # Independent business evidence is never included in measured timing.
        diagnostics, errors, samples = {}, {c["id"]: [] for c in selected}, {c["id"]: [] for c in selected}
        for case_index, case in enumerate(selected):
            print(f"Check {case['id']}", flush=True)
            try:
                value, _ = run_sequence(case, bundles[case["batch"]], builds[case["batch"]], 0, output, args.cpu, args.timeout, True,
                        cpu_prime_ms=getattr(args, "cpu_prime_ms", 250) if case_index == 0 else 0)
                diagnostics[case["id"]] = comparable_business(case, value)
            except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
                errors[case["id"]].append(f"diagnostic: {error}")
                print(f"FAILED {case['id']}: {error}", flush=True)
        timed_start = time.monotonic()
        for repetition in range(args.repetitions):
            order = selected[repetition % len(selected):] + selected[:repetition % len(selected)]
            for case_index, case in enumerate(order):
                if errors[case["id"]]:
                    continue
                print(f"Measure {repetition + 1}/{args.repetitions}: {case['id']}", flush=True)
                try:
                    value, sample = run_sequence(case, bundles[case["batch"]], builds[case["batch"]], repetition, output, args.cpu, args.timeout,
                        cpu_prime_ms=getattr(args, "cpu_prime_ms", 250) if case_index == 0 else 0)
                    exact(comparable_business(case, value), diagnostics[case["id"]], "timed business/state/Gas differs from diagnostic")
                    stats = {"case_id": case["id"], "repetition": repetition, "sample": sample, **sequence_statistics(value)}
                    process_path = output / sample / "process.json"
                    process = json.loads(process_path.read_text())
                    stats["process_ms"] = process["process_elapsed_ns"] / 1e6
                    samples[case["id"]].append(stats)
                    sequences.append(stats)
                    for index, row in enumerate(value["transactions"]):
                        phase = "deploy" if index == 0 else "cold" if index == 1 else "warmup" if index <= WARM_START else "warm"
                        receipt = row["receipt"]
                        transactions.append({"case_id": case["id"], "repetition": repetition, "phase": phase,
                            "call_index": index, "ms": (row["service_end_ns"] - row["service_start_ns"]) / 1e6,
                            "service_start_ns": row["service_start_ns"], "service_end_ns": row["service_end_ns"],
                            "status": receipt["status"], "instructions": receipt["native_instructions"],
                            "gas": receipt["gas_consumed"], "sample": sample})
                        if case["batch"] == "business" and index:
                            transactions[-1].update(transaction_start_ns=row["transaction_start_ns"],
                                transaction_end_ns=row["transaction_end_ns"],
                                transaction_ms=(row["transaction_end_ns"] - row["transaction_start_ns"]) / 1e6,
                                prepare_ms=(row["service_start_ns"] - row["transaction_start_ns"]) / 1e6,
                                fee=row["fee_settlement"]["fee_amount"],
                                effects=len(set(receipt["changed_objects"]) | set(receipt["created_objects"]) | set(receipt["deleted_objects"])),
                                events=len(receipt["events"]))
                            if is_coin_case(case):
                                transactions[-1].update(business_effects=len(row["business_effect_ids"]),
                                    system_effects=len(row["system_effect_ids"]), coin_payment=row["coin_payment"],
                                    coin_change=row["coin_change"], fee_pool_delta=row["fee_pool_after"] - row["fee_pool_before"])
                    print(f"  cold {stats['cold_ms']:.3f} ms · warm {stats['warm_ms']:.3f} ms · {stats['warm_tps']:.1f} TPS", flush=True)
                    if case["batch"] == "business":
                        print(f"  full transaction {stats['warm_transaction_ms']:.3f} ms · {stats['warm_transaction_tps']:.1f} TPS · oracle PASS", flush=True)
                except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
                    errors[case["id"]].append(f"repeat {repetition + 1}: {error}")
                    print(f"FAILED {case['id']}: {error}", flush=True)
        report["timed_processes_seconds"] = time.monotonic() - timed_start
        report["host_after"] = snapshot(args.cpu)
    from runtime_manifest import verify_manifest
    verify_manifest(runtime_binding)
    from performance.quick_perf_build import validate_pgo_timing
    validate_pgo_timing(report["timing_build"])
    require(prepare_survey_layout(builds, bundles) == native_layout, "native driver layout changed during survey")
    report["measurement_seconds"] = time.monotonic() - measurement_start
    report["cases"] = [summarize_case(c, samples[c["id"]], errors[c["id"]], args.repetitions) for c in selected]
    report["source_identity_after_measurement"] = sha(encoded(build_sources()))
    report["source_changed_during_measurement"] = source_identity != report["source_identity_after_measurement"]
    if report["source_changed_during_measurement"]:
        print("WARNING: source changed during measurement; continuing report generation "
              "using the recorded build artifacts and source identity", file=sys.stderr, flush=True)
    report["status"] = "PASS" if all(c["status"] == "PASS" for c in report["cases"]) else "PARTIAL"
    write_tables(output, report, transactions, sequences)
    render(output, report)
    print(f"{report['status']}: {output / 'report.html'}", flush=True)
    return 0 if report["status"] == "PASS" else 1


def pair_module():
    from performance import quick_perf_pair
    return quick_perf_pair


def main(argv=None):
    os.environ.setdefault("MPLCONFIGDIR", str(ROOT / "target/quick-perf-matplotlib"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--memory-backend", choices=("software-mmu", "host-mmu", "both"), default="software-mmu",
                        help="fixed backend, or both to test S/H separately and compare (default software-mmu)")
    parser.add_argument("--interpreter-loop", choices=("reference-with-step-quiet",
                        "host-bounded-segment"), help="default: software reference quiet / Host production bounded loop")
    parser.add_argument("--list", action="store_true", help="list 20 mechanism, 4 Coin and 2 shared-counter cases without building/running")
    parser.add_argument("--rebalance-sweep", action="store_true", help="select the 34 vault rebalance screening cases")
    parser.add_argument("--case", action="append", default=[], help="run selected IDs; repeat for multiple cases")
    parser.add_argument("--cpu-prime-ms", type=int, default=250, help="fixed host CPU priming once per diagnostic/timed round, outside Guest timing (default 250 ms; 0 for legacy)")
    parser.add_argument("--repetitions", type=int, default=3, help="independent new-process repetitions (default 3)")
    parser.add_argument("--cpu", type=int, default=None, help="pin this CPU; default: select a lightly loaded core before sampling")
    parser.add_argument("--timeout", type=int, default=180, help="per-process seconds; timeout stays a failed sample")
    parser.add_argument("--output", type=Path, help="new output directory, relative to the repository root; never overwritten")
    parser.add_argument("--rebuild", action="store_true", help="record fresh builds without deleting older builds")
    parser.add_argument("--no-build", action="store_true", help="require a checked cache matching current sources")
    pgo = parser.add_mutually_exclusive_group()
    pgo.add_argument("--vm-pgo", dest="vm_pgo", action="store_true", help="use validated PGO timing driver (default)")
    pgo.add_argument("--no-vm-pgo", dest="vm_pgo", action="store_false", help="build/use the unprofiled timing driver")
    parser.set_defaults(vm_pgo=True)
    parser.add_argument("--pgo-build", type=Path, help="single-backend PGO build; default target/vm-pgo/panel/<backend>/builds/pgo-self")
    parser.add_argument("--verbose", action="store_true", help="also print preparation details saved in preparation.log")
    parser.add_argument("--report", type=Path, help="regenerate charts/HTML; relative report paths use the repository root")
    args = parser.parse_args(argv)
    require(0 <= args.cpu_prime_ms <= 5000, "--cpu-prime-ms must be 0..5000")
    # All user-supplied performance paths are rooted at this checkout, even
    # when the caller invokes the script from another working directory.
    for name in ("output", "report"):
        value = getattr(args, name)
        if value is not None:
            setattr(args, name, (ROOT / value).resolve())
    if args.rebalance_sweep:
        require(not args.case, "--rebalance-sweep and --case are separate selection modes")
        from steady_workloads import REBALANCE_CASES
        args.case = [identifier for identifier, _, _ in REBALANCE_CASES]
    if args.list:
        for c in cases(include_scaling=args.rebalance_sweep):
            if args.rebalance_sweep and c["id"] not in args.case:
                continue
            print(f"{c['batch']:12} {c['id']:42} {c['description']}")
        return 0
    if args.report:
        require(args.output is None, "--report and --output conflict")
        report = json.loads((args.report / "summary.json").read_text())
        if report.get("schema") == "txplane.quick-perf-pair.v1":
            pair_module().render(args.report, report)
            return 0 if report["status"] == "PASS" else 1
        from performance.quick_perf_report import render
        render(args.report.resolve(), report)
        return 0
    available = cases(include_scaling=bool(args.case))
    selected = [c for c in available if not args.case or c["id"] in args.case]
    require(selected and set(args.case) <= {c["id"] for c in available}, "unknown/empty case selection; use --list")
    require(args.repetitions > 0 and args.timeout > 0, "repetitions and timeout must be positive")
    require(not (args.rebuild and args.no_build), "--rebuild and --no-build conflict")
    require(args.vm_pgo or args.pgo_build is None, "--pgo-build conflicts with --no-vm-pgo")
    require(args.cpu is None or args.cpu in os.sched_getaffinity(0), "requested CPU not available")
    if args.memory_backend == "both":
        require(args.pgo_build is None, "--pgo-build is single-backend; both uses each backend's default profile")
        require(args.interpreter_loop in (None, "reference-with-step-quiet"),
                "both backends require their default loops or the common reference-with-step-quiet loop")
        import matplotlib
        output = (args.output or ROOT / "target/quick-perf-pair" /
                  datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")).resolve()
        output.mkdir(parents=True, exist_ok=False)
        return pair_module().survey(output, args.repetitions, args.cpu, args.case, args.no_build,
            rebuild=args.rebuild, timeout=args.timeout, interpreter_loop=args.interpreter_loop,
            verbose=args.verbose, cpu_prime_ms=args.cpu_prime_ms, vm_pgo=args.vm_pgo)
    from execution_protocol import formal_loops
    args.interpreter_loop = args.interpreter_loop or (
        "host-bounded-segment" if args.memory_backend == "host-mmu" else "reference-with-step-quiet")
    require(args.interpreter_loop in formal_loops(args.memory_backend), "unsupported backend/loop combination")
    try:
        import matplotlib
        import main as experiment_main
    except ImportError as error:
        raise ValueError("install scripts/performance/quick-perf-requirements.txt in your Python environment") from error
    # Make's Python helpers need the same TOML-capable environment as this script.
    os.environ["PATH"] = str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]
    if not shutil.which("llvm-nm") and not shutil.which("riscv32-unknown-elf-nm"):
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        channel = tomllib.loads((ROOT / "kernel/rust-toolchain.toml").read_text())["toolchain"]["channel"]
        sysroot = Path(subprocess.check_output(["rustup", "run", channel, "rustc", "--print", "sysroot"], text=True).strip())
        llvm = next(iter(sysroot.glob("lib/rustlib/*/bin/llvm-nm")), None)
        require(llvm is not None, "Kernel layout check needs llvm-tools-preview for its pinned toolchain")
        os.environ["PATH"] = str(llvm.parent) + os.pathsep + os.environ["PATH"]
    output = (args.output or ROOT / "target/quick-perf" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")).resolve()
    output.mkdir(parents=True, exist_ok=False)
    try:
        return run_survey(args, selected, output)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        write_json(output / "error.json", {"status": "INTERRUPTED" if isinstance(error, KeyboardInterrupt) else "FAILED", "error": str(error)})
        raise


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        print(f"quick-perf: {error}", file=sys.stderr)
        raise SystemExit(1)
