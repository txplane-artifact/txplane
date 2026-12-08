#!/usr/bin/env python3
"""Run OPT-002 isolation checks, independent builds, performance measurements and offline report generation.
Archive new experiments under target/Txplane-perf-record/YYYY-MM-DD/<experiment>/ using the date in Shanghai.
p1 diagnose/preflight/distribution/verify use this directory by default.
For other multi-stage commands, supply the dated directory explicitly. Use the same directory for build, measure, report and runs that resume on a later day.
The short paths below illustrate command sequences. Choose a new dated directory for new runs and retain original paths for historical evidence.
Run from the repository root using target/quick-perf-venv/bin/python in place of python3 where available:
    python3 -B scripts/diagnostics/host_mmu_p.py p0 --baseline <ref> --implementation-start <ref> --out target/p0-new --verify --build
    python3 -B scripts/diagnostics/host_mmu_p.py p1 build --baseline <ref> --directory target/p1-new --guest-root <guest-build-root>
    python3 -B scripts/diagnostics/host_mmu_p.py p1 measure --directory target/p1-new --run baseline --cpu 8
    python3 -B scripts/diagnostics/host_mmu_p.py p1 report target/p1-new/baseline
    python3 -B scripts/diagnostics/host_mmu_p.py p1 verify --directory target/p1-verify-new
    python3 -B scripts/diagnostics/host_mmu_p.py p1 hotspots target/p1-new/baseline
    python3 -B scripts/diagnostics/host_mmu_p.py p1 noise target/p1-new/baseline
    python3 -B scripts/diagnostics/host_mmu_p.py p1 preflight --cpu 10 --controller-cpu 0 --output target/environment-new
    python3 -B scripts/diagnostics/host_mmu_p.py p1 controlled --cpu 8 --frequency-khz 2500000 --record target/frequency-new.json
    python3 -B scripts/diagnostics/host_mmu_p.py p2 build --directory target/p2-new --baseline <ref> --guest-root <guest-build-root>
    python3 -B scripts/diagnostics/host_mmu_p.py p2 measure --directory target/p2-new --run targets --cpu 8
    python3 -B scripts/diagnostics/host_mmu_p.py p2 report target/p2-new/targets
Prepare the d1 contract, build separate diagnostic and uninstrumented drivers, run and report:
    target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 diagnose --case d1-separate-c8-b4 --cpu 10 --directory target/mmu-d1-diagnose-01
Software backend example (--backend S; default H). Use one backend per output directory:
    target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 diagnose --backend S --case fib-10 --cpu 10 --directory target/mmu-soft-fib-diagnose-01
S charts show the software execution loop, translation times and cache counters. H charts show mapping maintenance and publication reuse.
Both backends retain independent uninstrumented timings. Translation timing includes probe overhead and covers only part of Software MMU cost.
Break down write-directory owners, members and bitmaps, temporary bindings, write-leaf initialization/reuse, and reclamation directory, reference and syscall costs:
    python3 -B scripts/diagnostics/host_mmu_p.py p1 hotspots target/host-cost-diagnose-new/before
Requires mmu-flow-profile diagnostics. Missing categories appear as N/A. Use paired runs for formal TPS; page samples cannot estimate total time.
List scenarios: python3 -B scripts/diagnostics/host_mmu_p.py p1 diagnose --list
Offline chart: python3 -B scripts/diagnostics/host_mmu_p.py p1 chart target/mmu-d1-diagnose-01 --cohort steady
Combine summary and hotspot data into overview.png, overview.svg and the metric guide overview.md without rerunning transactions.
Lifecycle distribution (diagnose also writes distribution.json/csv/md/png/svg):
    python3 -B scripts/diagnostics/host_mmu_p.py p1 distribution target/mmu-d1-soft target/mmu-d1-host --case d1-separate-c8-b4 --directory target/mmu-d1-distribution
Compare S/H only with matching source, CPU, business results and actual Guest/Kernel artifacts. Require complete diagnostics with no event overflow.
Analyze any contract sequence recorded with mmu-flow-profile, including sequences with a different call count:
    python3 -B scripts/diagnostics/host_mmu_p.py p1 distribution --sequence target/custom/sequence.json --warmup 3 --cohort steady --directory target/custom-distribution
Custom inputs are RAW_ONLY. They provide diagnostic distributions without business validation or uninstrumented TPS. Exclude deployment. The steady cohort skips the first three calls; --cohort all includes every non-deploy transaction.
For non-T6 cases such as fib-10, pass --kernel-symbols <unstripped-kernel-elf> to attribute instructions and LOAD/STORE counts to Guest startup, Profile, directory, domain entry and return.
The symbol file must match the running Kernel's PT_LOAD contents. Instruction counts do not measure milliseconds.
The T6 request protocol lacks symbol diagnostics. d1/d2 reject --kernel-symbols and show N/A for Guest function and lifecycle instruction attribution.
d1/d2 still report preparation, VM creation, execution, MMU maintenance, cleanup and commit times.
Canonical close includes alias accounting, page selection, release checks and reference removal. Their times are already included in the total.
Same-window alias batching uses p4 bb1 build/diagnose/measure/report. The frozen candidate batches up to 64 pages within a canonical maintenance window.
Example: p4 bb1 measure --directory target/host-mmu-alias-batch-new --run compare-01 --cpu 10.
Build and diagnose both arms first. hotspots.md reports batches, successfully processed pages and lock acquisitions. Missing counters in older evidence show N/A.
The batching candidate showed no confirmed overall gain. Production reverted to per-page processing; replaying the frozen candidate does not enable batching in current source.
On-demand maintenance mapping also uses p4 bb1, e.g. --directory target/host-mmu-maintenance-demand-new.
hotspots.md lists deferred pages, pages actually mapped on demand and syscalls. Deferring a mapping does not necessarily eliminate it.
Execution alias coalescing: p4 bb1 build --directory target/host-mmu-execution-delta-new --arm before --guest-manifest <guests.json>
After editing, build --arm after, diagnose each arm, then measure and report. hotspots.md lists revoked/installed ranges and pages.
Revocation coalesces consecutive changed pages in one window. Installation also requires matching permissions, storage and contiguous backing offsets. Fewer ranges need not mean fewer publications.
H4 material reuse: p1 diagnose --case d2-full-c8-b4 --cpu 10 --directory target/mmu-h4-new.
The H4 table in hotspots.md lists immutable material hits, pages imported and pages returned on close. Hits do not reuse old permissions.
H4 diagnostics also count lookup, directory update and return-check calls, pages, time and locks.
The H4 directory table counts retained, added and deleted entries, whole-directory retention and rebuilds, and page/storage budget operations. Missing fields show N/A.
Market example: p1 diagnose --case market-swap-series-8 --cpu 10 --directory target/mmu-market-new.
The H4 storage table gives the first reuse rejection reason. The mapping table separates maintenance windows, full execution windows and other mapping calls.
Retire lists the cost of releasing the previous directory after acquiring the current lease. Read it with stage to identify costs shifted earlier.
For BB1 KERNEL access, use d1 diagnose. hotspots.md lists KERNEL/USER reads and writes, scoped/guard routes and general scope checks.
Use these counts to verify routing. They measure neither time nor a hit rate. Missing diagnostics show N/A.
BB1 targeted tests: p1 verify --directory target/bb1-verify-new. Runs S/H only, with mmu-flow-profile for H.
Leave test-support disabled because it disables BB1. Verify access widths, Gas, permissions, credentials and write evidence.
Successful BB1 access: p4 bb1 diagnose --directory target/bb1-new --arm after --cpu 7 --cases fib-10,d1-separate-c8-b4,d2-full-c8-b4.
Build and freeze H/S and diagnostic artifacts first. The report covers LOAD/STORE, arithmetic, branches, fetch/decode/write and missed samples.
Sample KERNEL LOAD and STORE separately at 1/512. Time credentials, binding, address resolution, controlled access and write evidence only for successful scoped accesses.
Failures and calls that never reached memory are separate. The enclosing interval includes its children. Do not extrapolate sample timings. For uninstrumented hotspots use p4 bb1 profile (T6 only).
BB1 hotspots and candidate comparison: p4 bb1 --help. Example: p4 bb1 profile --directory target/bb1-new --arm before --cpu 10.
Compare HEAD with the working tree without a prior build (fib-10 and d1, three independent processes per group):
    python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 compare --directory target/host-mmu-next --run compare-01 --cpu 10
Build and test S/HEAD, S/working tree, H/HEAD and H/working tree in order. Keep independent source, contracts, Kernel, dependency images and uninstrumented executables.
To reuse artifacts, add --reuse and change to --run compare-02. This skips compilation and does not test subsequent source edits.
After an interrupted initial build, use --resume with a fresh --run. Retain frozen sources, build caches and failure logs, and collect the entire panel again.
Offline report: p4 bb1 report --directory target/host-mmu-next --run compare-01. A new product revision requires a new --directory.
To screen a local optimization with Fib/d1, freeze the before/after H/S production executables, then run:
    python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 quick --directory target/bb1-new --run quick-fib-d1-01 --cpu 10
    python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 report --directory target/bb1-new --run quick-fib-d1-01
quick uses fib-10 and d1-separate-c8-b4 with three independent process pairs each. It reports each H case immediately, then checks S. It does not build, require diagnostics or expand the panel.
Paired entry after compare has frozen before/after/artifacts/{S,H}; no rebuild:
    python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 paired --directory target/next --run baseline-01 --cpu 28 --baseline-only
    python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 paired --directory target/next --run initial-01 --cpu 28 --experiment guest-work --count-change-reason 'Reuse CALL row lookup; retain plan derivation and permission checks'
    python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 paired --directory target/next --run confirm-01 --cpu 28 --experiment guest-work --count-change-reason 'Reuse CALL row lookup; retain plan derivation and permission checks' --confirm initial-01
baseline-only samples before (three processes by default). Screening defaults to nine pairs; confirmation defaults to eleven and reverses the starting order. Run S then H, alternating AB/BA.
paired fixes the before/S contracts. host-only also fixes Guest artifacts by default; guest-work uses each version's Kernel and requires a reason for changed counts.
For Kernel-only changes, --fixed-host verifies unchanged Host source and uses the before S/H binaries in both arms. Retain the independent after build without timing it.
Judge by median whole-process TPS: at least one combination must gain 1% with no other regression. A host-only gain must come from H and recur in the same combination at confirmation.
Report means and all slow samples, including measured S regressions with identical executables. Run permission, failure and Gas boundary tests separately and record them with --validation-evidence.
Use p4 bb1 report for offline recalculation. Older quick/compare reports retain their own methods and cannot substitute for paired results.
--directory must contain before/builds.json, after/builds.json and guests.json. A new directory alone does not create a baseline.
Stop testing additional scenarios if H shows no gain. A gain is provisional until separate functional validation.
Successful KERNEL access: p4 bb1 measure --directory target/host-mmu-kernel-scalar-new --cpu 10.
Freeze and diagnose both arms first. Scoped shape counts fixed-width checks and rejections, independently of successful reads/writes.
Mapping lookup: p4 bb1 diagnose --directory target/host-mmu-delta-lookup-new --arm after --cpu 10.
Delta planning counts calls, target pages, previous aliases, actual key comparisons and repeated set construction. Its total time includes this work.
Historical, withdrawn candidate-page reuse: p4 bb1 diagnose --directory target/host-mmu-candidate-pages-new --arm after --cpu 7.
Build both arms first. In hotspots.md, candidate resolution counts full resolutions and reuse separately (calls/pages). Rows consumed do not measure resolutions.
measure accepts --cases fib-10,d1-separate-c8-b4,d2-full-c8-b4. Reuse stays within one candidate; permissions are never reused for the next transaction.
Build before, edit and build after. diagnose records BB1 details, measure compares independent uninstrumented S/H runs, and report recalculates offline.
P1–P4 builds and measurements use only S/H (default --groups S,H). They neither compile D nor run D-S/D-H.
Retain P0 contracts and historical group identities for verifying archived evidence.
Default: one diagnostic run and three uninstrumented timing runs. Repeat --case for more scenarios. --rebuild requires a fresh Guest build record.
Use a new output directory for summary.md, hotspots.md/json, report.json, raw/ and both executables.
Use diagnostics for cost attribution and uninstrumented timings for elapsed time. This workflow neither runs A/A nor changes CPU settings.
p0 retains its check options. p1 provides diagnose/chart/distribution/build/measure/report/verify/hotspots/noise/controlled/preflight.
preflight reads frequency, Boost and physical-core load. Exit 2 indicates a blocker. Passing permits A/A calibration only.
Use measure --host-observations to record the environment alongside measurements.
controlled previews by default. Pass --apply -- <command> to change frequency/Boost and attempt restoration on exit.
verify builds and runs targeted tests. hotspots/noise analyze existing results and cannot establish performance acceptance.
p3/p4 provide build/measure/report. See --help for donor/HostLoop target scenarios and build instructions.
p2 measure/report use the
create-8 and d1-separate-c8-b4 panel. Use p1 measure for the original three controls.
P1–P4 build B0 from the revision passed to --baseline and B1 from the current working tree.
Use fresh directories for new builds/runs. measure does not rebuild the working tree. See manifest.json
or summary.md/report.json. INCONCLUSIVE can exit 0; check the recorded decision.
Unimplemented stages such as p5 are rejected until registered in STAGE_HANDLERS.
Historical evidence pins the complete tool hash. Recalculate it using the matching tool version and retain original records.
Test: python3 -B scripts/tests/test_host_mmu_p.py p0 (also supports p1, p2, p3, p4, all and -v).
"""
import argparse
from datetime import datetime
from collections import defaultdict
from contextlib import contextmanager
from copy import deepcopy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import importlib.util
import math
import resource
import signal
import statistics

ROOT = Path(__file__).resolve().parents[2]
SUPPORT = ROOT / "experiments/support/runner"
sys.path[:0] = [str(ROOT / "scripts"), str(SUPPORT)]

from configured_build import environment as configured_environment
from e06_cost import cluster_ci, tail
from t6_build import inventory, source_files
from performance.quick_perf_driver import check_features as fixed_features
from execution_protocol import execution_environment, validate_capabilities
from performance_host import exclusive, snapshot, topology
from performance.quick_perf_driver import check_diagnostic_loop, check_unobserved_sequence
from performance.perf_record_paths import performance_output
from t6_scan import encoded, read, require, sha

FEATURES = {"S": "software-mmu-only", "D": "host-mmu", "H": "host-mmu-only"}


GROUPS = {"S": ("S", "software-mmu"), "D-S": ("D", "software-mmu"),
          "D-H": ("D", "host-mmu"), "H": ("H", "host-mmu")}


# Evaluate new optimizations for Host-only gains and Software-only regressions. Older combinations are supported for
# reading historical evidence.
ACTIVE_CONFIGS = ("S", "H")


def fixed_backend_groups(value):
    groups = value.split(',')
    if len(set(groups)) != len(groups) or not set(groups) <= set(ACTIVE_CONFIGS):
        raise argparse.ArgumentTypeError('New measurements accept S and H once each; for example, --groups S,H.')
    return value


def build_survey_module():
    spec = importlib.util.spec_from_file_location("p1_survey", ROOT / "scripts/quick-perf.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_json(path, value):
    path.write_bytes(encoded(value))


def build_check_features(features, build, diagnostic=False):
    require(set(features) == {"txplane_chain", "riscv32_vm", "txplane_abi"}, "missing build features")
    if not diagnostic and build != "D":
        return fixed_features(features, memory_backend="software-mmu" if build == "S" else "host-mmu")
    vm = {"host-mmu"} if build == "D" else {FEATURES[build], "software-mmu" if build == "S" else "host-mmu"}
    chain = vm | {"riscv32-vm"}
    if diagnostic:
        vm |= {"workload-measurement", "mmu-flow-profile"}
        chain |= {"workload-measurement", "mmu-flow-profile"}
        if build != "S":
            vm.add("host-mmu-diagnostics")
            chain.add("host-mmu-diagnostics")
    require(set(features["riscv32_vm"]) == vm, "unexpected VM features")
    require(set(features["txplane_chain"]) == chain, "unexpected Chain features")
    require(("host-cost-observation" in features["txplane_abi"]) == diagnostic, "wrong ABI observation policy")


def build_driver(out, source, build, diagnostic=False, *, cargo_target=None):
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                "RUSTUP_TOOLCHAIN", "RUSTC", "CARGO_TARGET_DIR"):
        require(not os.environ.get(key), f"unset {key} for a recorded P1 build")
    require(not any(k.startswith(("CARGO_PROFILE_", "CARGO_TARGET_")) or
                    (k.startswith("CARGO_BUILD_") and k != "CARGO_BUILD_JOBS") for k in os.environ),
            "unset Cargo profile/target/build overrides")
    folder = out / (build + ("-diagnostic" if diagnostic else ""))
    folder.mkdir(parents=True)
    selected = [FEATURES[build]]
    if diagnostic:
        selected += ["workload-measurement", "mmu-flow-profile"]
        if build != "S":
            selected += ["host-mmu-diagnostics"]
    target = Path(cargo_target).resolve() if cargo_target else folder / "target"
    command = ["cargo", "build", "--offline", "--locked", "--release", "--no-default-features",
               "--features", ",".join(selected), "-p", "txplane-chain", "--bin", "txplane-contract-runner",
               "--target-dir", str(target), "--message-format=json-render-diagnostics"]
    env = execution_environment() | {"CARGO_PROFILE_RELEASE_LTO": "true", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1"}
    env = configured_environment(Path(source["path"]), command, env)
    with (folder / "cargo.jsonl").open("w") as messages, (folder / "build.log").open("w") as log:
        result = subprocess.run(command, cwd=source["path"], env=env, stdout=messages, stderr=log)
    require(result.returncode == 0, f"build failed: {folder / 'build.log'}")
    features, executable = {}, None
    for line in (folder / "cargo.jsonl").read_text().splitlines():
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact":
            name = item["target"]["name"]
            if name in ("txplane_chain", "riscv32_vm", "txplane_abi"):
                features[name] = item["features"]
            if name == "txplane-contract-runner" and item.get("executable"):
                executable = Path(item["executable"])
    build_check_features(features, build, diagnostic)
    require(executable and executable.is_relative_to(target), "wrong build executable")
    shutil.copy2(executable, folder / "driver")
    record = {"path": str(folder / "driver"), "driver_sha256": sha((folder / "driver").read_bytes()),
              "source_sha256": source["source_sha256"], "command": command, "features": features,
              "diagnostic": diagnostic, "profile": "release", "capabilities": {},
              "cargo_messages_sha256": sha((folder / "cargo.jsonl").read_bytes()),
              "build_environment": {"CARGO_PROFILE_RELEASE_LTO": "true", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1"}}
    for group, (config, backend) in GROUPS.items():
        if config != build:
            continue
        for mode in ("t6", "workload"):
            value = subprocess.check_output([record["path"], f"--{mode}-sequence", "--capabilities"],
                env=execution_environment() | {"TXPLANE_MEMORY_BACKEND": backend}, text=True)
            value = json.loads(value)
            validate_capabilities(value, mode, instrumented=diagnostic, memory_backend=backend)
            record["capabilities"][group + ":" + mode] = value
    if build in ("S", "H"):
        rejected = "host-mmu" if build == "S" else "software-mmu"
        result = subprocess.run([record["path"], "--workload-sequence", "--capabilities"],
            env=execution_environment() | {"TXPLANE_MEMORY_BACKEND": rejected}, capture_output=True, text=True)
        require(result.returncode != 0, "fixed artifact admitted the other backend")
        record["rejected_backend"] = {"backend": rejected, "exit_code": result.returncode, "stderr": result.stderr}
    write_json(folder / "build.json", record)
    return record


def build_freeze_guests(root, out):
    """Admit an existing recorded bundle as frozen Guest input, never as current Host code."""
    records = {}
    for batch in ("t6", "normal", "sensitive", "shape", "application"):
        candidates = [root / batch] + sorted(root.glob(batch + "-*"), reverse=True)
        folder = next((p for p in candidates if (p / "build.json").is_file()), None)
        require(folder is not None, f"missing recorded Guest bundle: {batch}")
        # A historical Host capability schema cannot attest today's executable.
        # Validate the entire frozen bundle, then admit only its Guest handoff.
        # Every Host executable is rebuilt separately below.
        build = read(folder / "build.json")
        require(build.get("schema") == "txplane.local-build.v1"
                and build.get("status") == "LOCAL_BUILD_RECORDED", "unrecorded frozen Guest bundle")
        require(build["files"] == inventory(folder), "frozen bundle checksum/inventory changed")
        require(build.get("commands") and all(c.get("exit_code") == 0 for c in build["commands"]),
                "incomplete historical build recipe")
        require(read(folder / "toolchains.json")["status"] == "PASS", "historical toolchain check failed")
        require(build["source_files_sha256"] == sha(encoded(read(folder / "source-files.json"))),
                "historical source inventory changed")
        if batch == "t6":
            from t6_scan import check_snapshot
        else:
            from importlib import import_module
            check_snapshot = import_module(batch + "_workloads").check_snapshot
        manifest = check_snapshot(folder / "handoff")
        require(manifest["files"]["kernel.elf"]["sha256"] == build["kernel_sha256"], "Guest Kernel changed")
        require(manifest["plan_sha256"] == build["plan_sha256"], "Guest plan changed")
        records[batch] = {"path": str(folder.resolve()), "record": build,
                          "frozen_guest_files": {name: digest for name, digest in build["files"].items()
                              if name.startswith("handoff/")}}
    require(len({r["record"]["kernel_sha256"] for r in records.values()}) == 1, "mixed frozen Kernel")
    fib = read(root / "original-fib/build.json")
    require(sha(Path(fib["bpa"]).read_bytes()) == fib["bpa_sha256"], "original Fib input changed")
    write_json(out / "guests.json", {"bundles": records, "fib": fib})
    return {"bundles": records, "fib": fib}


# P1 environment observations cover frequency, sibling threads and process-wide resources. They cannot establish
# exclusive CPU use or per-transaction attribution.
def environment_read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def environment_cpu_list(value):
    result = set()
    for part in (value or '').split(','):
        if not part:
            continue
        ends = part.split('-')
        result.update(range(int(ends[0]), int(ends[-1]) + 1))
    return sorted(result)


def environment_frequency_policy(cpu):
    root = Path(f'/sys/devices/system/cpu/cpu{cpu}/cpufreq')
    result = {name: environment_read(root / name) for name in (
        'scaling_driver', 'scaling_governor', 'scaling_min_freq',
        'scaling_max_freq', 'scaling_cur_freq', 'related_cpus')}
    result['boost'] = environment_read('/sys/devices/system/cpu/cpufreq/boost')
    result['intel_no_turbo'] = environment_read('/sys/devices/system/cpu/intel_pstate/no_turbo')
    return result


def environment_controlled_frequency(policy):
    """Configuration check only; no claim about achieved frequency or isolation."""
    low, high = policy.get('scaling_min_freq'), policy.get('scaling_max_freq')
    controls = [(policy[k], expected) for k, expected in (('boost', '0'), ('intel_no_turbo', '1'))
                if policy.get(k) is not None]
    boost_off = bool(controls) and all(actual == expected for actual, expected in controls)
    return bool(low and low.isdecimal() and int(low) > 0 and low == high and boost_off)


def environment_snapshot(cpu):
    siblings = environment_cpu_list(environment_read(f'/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list'))
    selected = {f'cpu{n}' for n in [cpu, *siblings]}
    stats = {}
    for line in (environment_read('/proc/stat') or '').splitlines():
        fields = line.split()
        if fields and fields[0] in selected:
            stats[fields[0]] = [int(x) for x in fields[1:]]
    return {'frequency_policy': environment_frequency_policy(cpu), 'cpu_ticks': stats,
            'sibling_policies': {str(n): environment_frequency_policy(n) for n in siblings},
            'siblings': siblings, 'load_average': list(os.getloadavg())}


def environment_child_usage():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {k: getattr(r, k) for k in ('ru_utime', 'ru_stime', 'ru_minflt',
            'ru_majflt', 'ru_nvcsw', 'ru_nivcsw')}


def environment_observation(before, after, usage_before, usage_after):
    return {'scope': 'whole child process including deployment/startup/serialization; '
                     'not transaction-window attribution; no samples excluded',
            'before': before, 'after': after,
            'child_usage_delta': {k: usage_after[k] - v for k, v in usage_before.items()}}


# Environment screening is an additional prerequisite. The frozen A/A statistical thresholds below still apply.
ENVIRONMENT_POLICY = {'schema': 'txplane.mmu.environment-policy.v1',
                      'maximum_idle_cpu_busy_percent': 1.0,
                      'fixed_frequency_and_boost_off': True,
                      'separate_controller_core': True}


def environment_assess(before, after, cpu, controller_cpu, *, measuring=False, reference=None):
    """Screen two raw snapshots only. CPU utilization alone does not establish transaction-level attribution or isolation."""
    reasons, busy = [], {}
    siblings = before.get('siblings', [])
    topology_ok = (cpu in siblings and siblings == after.get('siblings') and
                   len(siblings) == len(set(siblings)))
    if not topology_ok:
        reasons.append('missing_or_changed_smt_topology')
    if controller_cpu is None or controller_cpu in {cpu, *siblings}:
        reasons.append('controller_not_on_separate_physical_core')
    fields = ('scaling_driver', 'scaling_governor', 'scaling_min_freq',
              'scaling_max_freq', 'boost', 'intel_no_turbo', 'related_cpus')
    for selected in sorted({cpu, *siblings}):
        label = str(selected)
        policies = [point.get('sibling_policies', {}).get(label, {}) for point in (before, after)]
        if not all(environment_controlled_frequency(p) and p.get('scaling_governor') and
                   p.get('scaling_driver') for p in policies):
            reasons.append(f'cpu{selected}:frequency_not_fixed_or_boost_not_disabled')
        if any(policies[0].get(k) != policies[1].get(k) for k in fields):
            reasons.append(f'cpu{selected}:frequency_policy_changed')
        if reference is not None and any(
                policy.get(k) != reference.get('sibling_policies', {}).get(label, {}).get(k)
                for policy in policies for k in fields):
            reasons.append(f'cpu{selected}:frequency_differs_from_preflight')
        if selected == cpu and any(point.get('frequency_policy', {}).get(k) != policy.get(k)
                                   for point, policy in zip((before, after), policies) for k in fields):
            reasons.append(f'cpu{selected}:inconsistent_frequency_evidence')
        ticks = [point.get('cpu_ticks', {}).get(f'cpu{selected}', []) for point in (before, after)]
        valid = all(len(t) >= 8 and all(type(v) is int and v >= 0 for v in t) for t in ticks)
        delta = [b-a for a, b in zip(ticks[0][:8], ticks[1][:8])] if valid else []
        # user/nice already includes guest/guest_nice. Do not count it twice or treat a decrease in iowait as a
        # quiet interval.
        total = sum(delta)
        if not delta or min(delta) < 0 or total <= 0:
            busy[label] = None
            reasons.append(f'cpu{selected}:missing_or_invalid_cpu_ticks')
        else:
            busy[label] = 100 * (total - delta[3] - delta[4]) / total
            if (not measuring or selected != cpu) and busy[label] > ENVIRONMENT_POLICY['maximum_idle_cpu_busy_percent']:
                reasons.append(f'cpu{selected}:unexpected_cpu_activity')
    return {'status': 'ENV_BLOCKED' if reasons else 'READY_FOR_AA_CHECK',
            'reasons': reasons, 'busy_percent': busy, 'policy': ENVIRONMENT_POLICY,
            'scope': 'prerequisites only; no CPU/cache/IRQ isolation or A/A precision guarantee; '
                     'process frequency snapshots are not transaction-average frequency'}


def environment_preflight(cpu, controller_cpu, seconds=3.0):
    require(math.isfinite(seconds) and 0.1 <= seconds <= 30, 'preflight seconds must be 0.1..30')
    allowed = os.sched_getaffinity(0)
    require(cpu in allowed and controller_cpu in allowed, 'preflight CPUs outside allowed affinity')
    initial = environment_snapshot(cpu)
    separate = controller_cpu not in {cpu, *initial['siblings']}
    try:
        if separate:
            os.sched_setaffinity(0, {controller_cpu})
        before = environment_snapshot(cpu)
        started = time.monotonic()
        time.sleep(seconds)
        after = environment_snapshot(cpu)
        elapsed = time.monotonic() - started
    finally:
        os.sched_setaffinity(0, allowed)
    return {'cpu': cpu, 'controller_cpu': controller_cpu, 'seconds': seconds,
            'elapsed_seconds': elapsed, 'allowed_cpus': sorted(allowed),
            'before': before, 'after': after,
            'assessment': environment_assess(before, after, cpu, controller_cpu)}


def preflight_main(argv=None):
    parser = argparse.ArgumentParser(prog='host_mmu_p.py p1 preflight', description=
        'Check frequency, Boost and load on the selected core and its SMT sibling without changing settings. Exit 2 indicates a blocker. Passing does not certify acceptable noise.')
    parser.add_argument('--cpu', type=int, required=True)
    parser.add_argument('--controller-cpu', type=int, required=True)
    parser.add_argument('--seconds', type=float, default=3)
    parser.add_argument('--output', type=Path, help='New output directory; by default archive by Shanghai date under target/Txplane-perf-record/')
    args = parser.parse_args(argv)
    args.output = args.output or performance_output(ROOT, 'mmu-preflight')
    args.output.mkdir(parents=True, exist_ok=False)
    record = environment_preflight(args.cpu, args.controller_cpu, args.seconds)
    write_json(args.output / 'environment.json', record)
    result = record['assessment']
    (args.output / 'summary.md').write_text('# Measurement environment preflight\n\n' + result['status'] +
        '\n\n' + result['scope'] + '\n\n' +
        '\n'.join('- ' + reason for reason in result['reasons']) + '\n')
    print(result['status'], args.output / 'environment.json', flush=True)
    return 2 if result['status'] == 'ENV_BLOCKED' else 0


# P1 statistics: retain the frozen thresholds and process-wide paired bootstrap. Include failed samples and enforce
# the original admission criteria.
POLICY = {
    "schema": "txplane.host-mmu.p1-policy.v1",
    "minimum_independent_sequences": 7,
    "aa_maximum_noise_percent": 0.5,
    "software_equivalence_percent": 1.0,
    "host_regression_percent": 1.0,
    "bootstrap_resamples": 2000,
    "confidence": 0.95,
    "p95_minimum_samples": 1000,
    "p99_minimum_samples": 10000,
    "p95_minimum_samples_per_sequence": 200,
    "p99_minimum_samples_per_sequence": 2000,
    "tail_sequence_relative_spread_limit": 0.2,
    "bootstrap_unit": "whole paired independent process sequences; no transaction resampling",
    "exclusions": "none; any missing/failed capture invalidates its planned comparison",
    "cohorts": ["cold", "second", "steady"],
}


def cohorts(value):
    rows = value["transactions"]
    require(len(rows) >= 5 and rows[0]["role"] == "deploy", "missing deployment/call population")
    require(all(row["receipt"]["status"] == "Committed" for row in rows),
            "rejection cannot enter successful-throughput population")
    previous = -1
    for row in rows:
        start, end = row["service_start_ns"], row["service_end_ns"]
        require(type(start) is int and type(end) is int and previous <= start < end, "invalid service times")
        previous = end
    populations = {"cold": rows[1:2], "second": rows[2:3], "steady": rows[4:]}
    return {name: {"service_ns": [row["service_end_ns"] - row["service_start_ns"] for row in items],
                   "tps": len(items) * 1e9 / (items[-1]["service_end_ns"] - items[0]["service_start_ns"])}
            for name, items in populations.items()}


def validate_pairs(pairs, expected_pairs, comparison):
    require(comparison in ("aa", "ab"), "unknown comparison")
    require(len(pairs) == expected_pairs and {p["pair"] for p in pairs} == set(range(expected_pairs)),
            "missing/duplicate planned pairs")
    identities = set()
    signature = None
    for pair in pairs:
        require(pair["order"] == (["A", "B"] if pair["pair"] % 2 == 0 else ["B", "A"]),
                "pair schedule is not balanced AB/BA")
        for arm in ("A", "B"):
            item = pair[arm]
            require(item["status"] == "PASS", "failed pair; do not analyze surviving captures")
            identity = item["process_instance_id"]
            require(identity and identity not in identities, "reused/missing independent process")
            identities.add(identity)
        a, b = pair["A"], pair["B"]
        current = (a["group"], a["loop"], a["input_sha256"], a["semantic_sha256"], a["driver_sha256"], b["driver_sha256"])
        require(signature is None or current == signature, "mixed workload/artifact across pairs")
        signature = current
        require(a["semantic_sha256"] == b["semantic_sha256"], "semantic/Gas/effect divergence")
        require(a["input_sha256"] == b["input_sha256"], "different frozen workload inputs")
        require(a["group"] == b["group"], "cannot mix build/backend groups")
        require(a["loop"] == b["loop"], "different execution loops")
        if comparison == "aa":
            require(a["driver_sha256"] == b["driver_sha256"], "A/A requires the same binary")


def analyze(pairs, expected_pairs, comparison, *, aa=None, policy=POLICY):
    require(policy == POLICY, "changed or relaxed frozen P1 policy")
    validate_pairs(pairs, expected_pairs, comparison)
    enough = expected_pairs >= policy["minimum_independent_sequences"]
    if comparison == "ab":
        require(aa is not None and aa["comparison"] == "aa" and aa.get("policy") == POLICY,
                "missing independent A/A calibration")
        require(aa.get("group") == pairs[0]["A"]["group"]
                and aa.get("driver_sha256") == pairs[0]["B"]["driver_sha256"]
                and aa.get("input_sha256") == pairs[0]["A"]["input_sha256"], "unrelated A/A calibration")
    result = {"comparison": comparison, "independent_pairs": expected_pairs, "strata": [],
              "policy": policy, "status": "INCONCLUSIVE",
              "group": pairs[0]["A"]["group"], "driver_sha256": pairs[0]["B"]["driver_sha256"],
              "input_sha256": pairs[0]["A"]["input_sha256"]}
    for cohort in policy["cohorts"]:
        for metric in ("service_ns", "tps"):
            deltas, symmetric = {}, []
            for pair in pairs:
                values = []
                for arm in ("A", "B"):
                    data = pair[arm]["cohorts"][cohort][metric]
                    v = statistics.mean(data) if metric == "service_ns" else data
                    require(type(v) in (int, float) and math.isfinite(v) and v > 0, "invalid metric")
                    values.append(v)
                a, b = values
                deltas[str(pair["pair"])] = [(b / a - 1) * 100]
                symmetric.append(abs((b - a) / ((a + b) / 2) * 100))
            ci = cluster_ci(deltas, policy, [comparison, cohort, metric])
            row = {"cohort": cohort, "metric": metric,
                   "mean_delta_percent": statistics.mean(v[0] for v in deltas.values()),
                   "ci95_percent": ci, "noise_envelope_percent": max(symmetric), "status": "INCONCLUSIVE"}
            if comparison == "aa":
                if enough and row["noise_envelope_percent"] <= policy["aa_maximum_noise_percent"]:
                    row["status"] = "PASS"
            else:
                reference = next(r for r in aa["strata"] if r["cohort"] == cohort and r["metric"] == metric)
                row["aa_noise_envelope_percent"] = reference["noise_envelope_percent"]
                if enough and ci and reference["status"] == "PASS":
                    low, high = ci
                    if pairs[0]["A"]["group"] in ("S", "D-S"):
                        limit = policy["software_equivalence_percent"]
                        row["status"] = "PASS" if -limit <= low <= high <= limit else "INCONCLUSIVE"
                    else:
                        limit = policy["host_regression_percent"]
                        row["status"] = "PASS" if (high <= limit if metric == "service_ns" else low >= -limit) else "INCONCLUSIVE"
                        improvement = max(1.0, 2 * reference["noise_envelope_percent"])
                        row["improvement_proven"] = high < -improvement if metric == "service_ns" else low > improvement
                    if (low > limit if metric == "service_ns" else high < -limit):
                        row["status"] = "FAIL"
            result["strata"].append(row)
    result["tails"] = {}
    for arm in ("A", "B"):
        clusters = {p[arm]["process_instance_id"]: p[arm]["cohorts"]["steady"]["service_ns"] for p in pairs}
        result["tails"][arm] = {str(q): tail(clusters, policy, q) for q in (95, 99)}
    statuses = {row["status"] for row in result["strata"]}
    result["status"] = "FAIL" if "FAIL" in statuses else "PASS" if statuses == {"PASS"} else "INCONCLUSIVE"
    return result


CONTROLLED_HELP = """Temporarily pin the measurement core and its SMT siblings to a fixed frequency and disable system Boost to limit frequency variation.
Preview from the repository root:
    python3 -B scripts/diagnostics/host_mmu_p.py p1 controlled --cpu 8 --frequency-khz 2500000 --record target/frequency-new.json
To execute, append --apply -- <measurement command and arguments>. Requires non-interactive sudo (sudo -n).
Without --apply, print the plan only. The record file must not already exist.
On exit, check status=RESTORED and an empty restore_errors list.
SIGKILL or power loss prevents restoration. Boost affects the entire system. This tool does not isolate tasks or interrupts,
disable SMT or guarantee A/A acceptance. Use the project Python environment for the measurement command.
Tests with simulated system operations: python3 -B scripts/tests/test_host_mmu_p.py p1
"""


# P1 frequency controls: preview by default. On explicit application, record previous values and restore them in
# reverse order.
def controlled_write_sysfs(path, value):
    subprocess.run(['sudo', '-n', 'tee', str(path)], input=value + '\n',
                   text=True, stdout=subprocess.DEVNULL, check=True)
    if environment_read(path) != value:
        raise RuntimeError(f'CPU setting did not take effect: {path}')


def controlled_main(argv=None):
    parser = argparse.ArgumentParser(prog="host_mmu_p.py p1 controlled", description=CONTROLLED_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--cpu', required=True, type=int)
    parser.add_argument('--frequency-khz', required=True, type=int)
    parser.add_argument('--record', required=True, type=Path)
    parser.add_argument('--apply', action='store_true', help='apply controls and always attempt restoration')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.cpu not in os.sched_getaffinity(0):
        parser.error('CPU is outside current affinity')
    siblings = environment_cpu_list(environment_read(f'/sys/devices/system/cpu/cpu{args.cpu}/topology/thread_siblings_list'))
    policies = sorted({Path(f'/sys/devices/system/cpu/cpu{cpu}/cpufreq').resolve()
                       for cpu in [args.cpu, *siblings]})
    settings = []
    # Order supports reverse-order rollback: minimum is restored before maximum.
    for policy in policies:
        low, high = environment_read(policy / 'scaling_min_freq'), environment_read(policy / 'scaling_max_freq')
        if not low or not high or not int(low) <= args.frequency_khz <= int(high):
            parser.error(f'requested frequency must lie inside current limits: {policy}')
        available = environment_read(policy / 'scaling_available_frequencies')
        if available and str(args.frequency_khz) not in available.split():
            parser.error(f'unsupported frequency: {policy}')
        if 'performance' not in (environment_read(policy / 'scaling_available_governors') or '').split():
            parser.error(f'performance governor unavailable: {policy}')
        for name, value in [('scaling_governor', 'performance'),
                            ('scaling_max_freq', str(args.frequency_khz)),
                            ('scaling_min_freq', str(args.frequency_khz))]:
            path = policy / name
            settings.append({'path': str(path), 'before': environment_read(path), 'during': value})
    for path, value in [('/sys/devices/system/cpu/cpufreq/boost', '0'),
                        ('/sys/devices/system/cpu/intel_pstate/no_turbo', '1')]:
        if environment_read(path) is not None:
            settings.append({'path': path, 'before': environment_read(path), 'during': value})
    if not any(x['path'].endswith(('/boost', '/no_turbo')) for x in settings):
        parser.error('no supported boost control; cannot assert controlled frequency')
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    record = {'cpu': args.cpu, 'siblings': siblings, 'settings': settings, 'command': command,
              'scope': 'CPU/sibling frequency policies and global boost; external tasks not isolated',
              'status': 'PLANNED'}
    print(json.dumps(record, indent=2), flush=True)
    if not args.apply:
        return 0
    if not command:
        parser.error('missing measurement command')
    return controlled_apply_and_run(record, args.record)


def controlled_apply_and_run(record, record_path):
    settings, command = record['settings'], record['command']
    # Check privilege availability before changing anything; never prompt mid-run.
    subprocess.run(['sudo', '-n', 'true'], check=True)
    record_path.parent.mkdir(parents=True, exist_ok=True)
    with record_path.open('x') as f:
        json.dump(record, f, indent=2)
    def save():
        record_path.write_text(json.dumps(record, indent=2) + '\n')
    changed = []
    def interrupted(signum, frame):
        raise KeyboardInterrupt(f'signal {signum}')
    previous_handler = signal.signal(signal.SIGTERM, interrupted)
    try:
        for item in settings:
            if item['before'] != item['during']:
                changed.append(item)
                controlled_write_sysfs(item['path'], item['during'])
        record['status'] = 'CONTROLLED'
        save()
        result = subprocess.run(command)
        record['command_exit'] = result.returncode
        return result.returncode
    finally:
        signal.signal(signal.SIGTERM, previous_handler)
        errors = []
        for item in reversed(changed):
            try:
                controlled_write_sysfs(item['path'], item['before'])
            except Exception as error:
                errors.append(str(error))
        record['restore_errors'] = errors
        record['status'] = 'RESTORE_FAILED' if errors else 'RESTORED'
        save()
        if errors:
            raise RuntimeError(f'CPU settings need manual recovery; see {record_path}: {errors}')


HOTSPOTS_HELP = """Analyze the full diagnostic event tree. Subtract child time to identify exclusive S/H hotspots and backend workload.
Usage from the repository root:
    python3 -B scripts/diagnostics/host_mmu_p.py p1 hotspots <p1-or-p2-measurement-directory>
The directory must contain a validated report.json and raw diagnostic sequence.json. Writes
hotspots.md and hotspots.json with exclusive times and work counts for cold, second and steady cohorts.
Analyze existing data only. Missing or overflowing evidence yields N/A; remaining samples cannot fill the gap.
Diagnostic times include instrumentation overhead. Use separate production runs to measure TPS and assess gains.
Tests: PYTHONPATH=scripts python3 -B scripts/tests/test_host_mmu_p.py p1
"""


# P1 hotspots: verify the complete event tree before calculating exclusive times. These are diagnostic only.
# Overflow invalidates the ranking.
PUBLICATION_COUNTERS = (
    'host_publications_prepared', 'host_publication_views_scanned',
    'host_publication_pages_scanned', 'host_write_directories_allocated',
    'host_write_leaves_allocated', 'host_evidence_bindings',
    'host_publication_snapshots', 'host_projection_plans',
    'host_projection_pages_scanned', 'host_candidate_resident_pages',
    'host_candidate_written_pages', 'host_candidate_new_pages')


SOFTWARE_COUNTER_LABELS = {
    'software_retired_steps': 'Instructions executed by the software backend',
    'software_translations': 'Single-page software translation entries',
    'translation_cache_hits': 'Translation cache hits',
    'translation_cache_misses': 'Translation cache misses',
    'range_slow_paths': 'Range translation slow paths',
}
SOFTWARE_COST_LABELS = {
    'translate_kernel_one.inclusive_ns': 'KERNEL single data page translation',
    'translate_kernel_code_one.inclusive_ns': 'KERNEL single code page translation',
    'translate_user_one.inclusive_ns': 'USER single-page translation',
    'translate_kernel.inclusive_ns': 'KERNEL range translation',
    'translate_kernel_code.inclusive_ns': 'KERNEL code range translation',
    'translate_kernel_only.inclusive_ns': 'Kernel-exclusive range translation',
    'translate_user.inclusive_ns': 'USER range translation',
    'view.map_publish.inclusive_ns': 'Memory mapping transaction commit',
    'copy.materialize.inclusive_ns': 'Memory material preparation',
    'zero.secure_inclusive_ns': 'Secure zeroing',
}
SOFTWARE_NOTES = (
    'software_loop includes the entire software interpreter loop, not just MMU lookups.',
    'Panel C shows inclusive host_cost function timings. They overlap panel B and can nest. Do not add them or extrapolate uninstrumented gains.',
    'Panel C omits some translation-cache checks, access wrappers and hardware TLB activity. It covers only part of Software MMU time.',
    'ms/tx and calls/tx are cohort means. ns/call = total nanoseconds / total calls. Zero calls yield N/A.',
    'In a valid host_cost capture, uncalled functions show zero. A missing group or overflow shows N/A; partial transactions cannot fill the gap.',
    'Cache hit rate = hits/(hits+misses) for this translation cache only. Missing counts or a zero denominator yield N/A.',
    'software_translations counts single-page translation entries. It does not count every LOAD/STORE, instruction fetch or hardware page walk.',
    'S does not perform Host publication or canonical close. Zero Host-only counts do not measure software maintenance costs.',
)


def hotspots_software_observations(rows, transactions):
    """Aggregate counters and timings over complete cohorts. Missing data or overflow cannot establish zero cost."""
    valid = not any(row['overflowed'] for row in rows)
    counters = {}
    for key in SOFTWARE_COUNTER_LABELS:
        values = [row.get('counters', {}).get(key) for row in rows]
        counters[key] = statistics.mean(values) if valid and all(type(v) is int and v >= 0 for v in values) else None
    costs = None
    records = [tx.get('host_cost') for tx in transactions]
    if valid and all(isinstance(r, dict) and r.get('schema') == 'txplane.host-cost.v1'
                     and isinstance(r.get('rows'), dict) for r in records):
        costs = {}
        for key in SOFTWARE_COST_LABELS:
            # Sparse host_cost rows contain only operations that ran. A missing key means zero calls only in a valid
            # capture.
            values = [r['rows'].get(key, [0, 0, 0]) for r in records]
            require(all(isinstance(v, list) and len(v) == 3 and
                        all(type(n) is int and n >= 0 for n in v) for v in values), 'invalid software cost row')
            costs[key] = {field: statistics.mean(v[i] for v in values)
                          for i, field in enumerate(('calls', 'bytes', 'ns'))}
    hits, misses = counters['translation_cache_hits'], counters['translation_cache_misses']
    rate = hits / (hits + misses) if hits is not None and misses is not None and hits + misses else None
    return {'software_counter_mean': counters, 'software_cost_mean': costs, 'software_cache_hit_ratio': rate}


def software_cost_table(row):
    costs = row.get('software_cost_mean')
    result = []
    for key, label in SOFTWARE_COST_LABELS.items():
        item = None if costs is None else costs[key]
        values = ['N/A'] * 3 if item is None else [f'{item["ns"]/1e6:.6f}', f'{item["calls"]:,.1f}',
                  f'{item["ns"]/item["calls"]:.1f}' if item['calls'] else 'N/A']
        result.append([key + '\n' + label, *values])
    return result


def software_counter_table(row):
    counters = row.get('software_counter_mean') or {}
    result = [[key + '\n' + label, 'N/A' if counters.get(key) is None else f'{counters[key]:,.1f}']
              for key, label in SOFTWARE_COUNTER_LABELS.items()]
    rate = row.get('software_cache_hit_ratio')
    result.append(['Cache hit rate\nhits / (hits + misses)', 'N/A' if rate is None else f'{rate:.2%}'])
    return result


# Sum pages covered by each operation. A full-window restore/reserve counts virtual page span rather than resident
# pages.
MAPPING_COST_KINDS = ('revoke_walk', 'canonical_close_walk', 'prepare_walk',
    'prepare_allocate_copy', 'restore_syscall', 'map_syscall', 'reserve_syscall',
    'unmap_syscall', 'protect_syscall', 'release_syscall', 'materialize_copy')
MAPPING_REUSE_COUNTERS = ('host_prepare_reservation_reuse_hits', 'execution_windows_recycled',
    'mapping_delta_exact', 'mapping_delta_permission_only', 'mapping_delta_fresh',
    'host_donor_candidates_examined', 'host_donor_selections', 'host_donor_exact_selections',
    'host_write_leaves_reused', 'aliases_detached')
MAPPING_COST_COUNTERS = tuple('host_cost_' + kind + '_' + suffix
    for kind in MAPPING_COST_KINDS for suffix in ('calls', 'pages', 'ns')) + MAPPING_REUSE_COUNTERS



# Subcategories share the original canonical_close_walk total. Adding them to their parent would double-count.
CANONICAL_DETAIL_LABELS = {
    'alias_detach': 'Alias removal and ownership accounting',
    'lease_scan': 'Exclusive page selection and grouping',
    'lease_release': 'Exclusive page release checks',
    'lease_retire': 'Remove page references and container records',
}
CANONICAL_DETAIL_COUNTERS = tuple('host_canonical_' + kind + '_' + suffix
    for kind in CANONICAL_DETAIL_LABELS for suffix in ('calls', 'pages', 'ns')) + ('host_canonical_alias_lock_acquisitions',)
CANONICAL_BATCH_LABELS = {
    'host_canonical_alias_detach_batches': 'Unmap batches on the same window/store (up to 64 items)',
    'host_canonical_alias_detach_batched_pages': 'Alias pages successfully unmapped in batches',
}
MAINTENANCE_DEMAND_LABELS = {
    'host_maintenance_deferred_pages': 'Maintenance mapping deferred during candidate preparation (pages)',
    'host_maintenance_demand_pages': 'Maintenance pages mapped on demand after internal access',
    'host_maintenance_demand_map_calls': 'Successful on-demand maintenance mapping syscalls (contiguous pages may coalesce)',
}


def hotspots_maintenance_demand_observations(rows):
    """Retain missing fields in old evidence. Deferral and actual access can cross boundaries; subtracting them does not measure savings."""
    if not rows or any(row['overflowed'] or any(key not in row.get('counters', {})
                      for key in MAINTENANCE_DEMAND_LABELS) for row in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in MAINTENANCE_DEMAND_LABELS),
                'invalid maintenance demand counter')
        require(c['host_maintenance_demand_map_calls'] <= c['host_maintenance_demand_pages'],
                'maintenance demand map/page bounds')
    return {k: statistics.mean(row['counters'][k] for row in rows) for k in MAINTENANCE_DEMAND_LABELS}


EXECUTION_DELTA_LABELS = {
    'host_execution_delta_restore_runs': 'Contiguous runs restored to PROT_NONE by execution delta',
    'host_execution_delta_restore_pages': 'Pages restored to PROT_NONE by execution delta',
    'host_execution_delta_map_runs': 'Contiguous new mappings installed by execution delta',
    'host_execution_delta_map_pages': 'Newly mapped pages installed by execution delta',
}


def hotspots_execution_delta_observations(rows):
    """Count successful syscalls only. Runs cannot exceed pages. Missing or overflowing records show N/A."""
    if not rows or any(row['overflowed'] or any(key not in row.get('counters', {})
                      for key in EXECUTION_DELTA_LABELS) for row in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in EXECUTION_DELTA_LABELS),
                'invalid execution delta counter')
        for kind in ('restore', 'map'):
            runs, pages = (c[f'host_execution_delta_{kind}_{suffix}'] for suffix in ('runs', 'pages'))
            require(runs <= pages and (runs == 0) == (pages == 0), 'execution delta run/page bounds')
    return {k: statistics.mean(row['counters'][k] for row in rows) for k in EXECUTION_DELTA_LABELS}


# HostLoop uses the same 1/512 segment-boundary sampling. Report ns/sample separately from ms/transaction.
HOST_BOUNDARY_LABELS = {
    'segment_accounting': 'Deferred instruction accounting at segment boundaries',
    'scope_context': 'Segment entry context validation',
    'scope_binding': 'Prepare permissions and window bindings at segment entry',
    'scope_install': 'Check segment entry range and signal state and install lease',
    'scope_signal_prepare': 'Prepare thread signal identity and idle state',
    'scope_lease_acquire': 'Acquire mapping read lease',
    'scope_binding_clear': 'Clear binding and execution PC marker',
    'scope_signal_clear': 'Clear static access and fault TLS',
    'scope_lease_depth_clear': 'Clear thread read-lease depth and identity',
    'scope_lease_release': 'Release mapping barrier reader count and notify waiters',
}
HOST_BOUNDARY_COUNTERS = tuple('host_loop_' + kind + '_' + suffix
    for kind in HOST_BOUNDARY_LABELS for suffix in ('samples', 'sample_ns'))


BB1_SAMPLE_LABELS = {
    'lookup': 'Outer cache lookups', 'block_proof': 'Block entry liveness credential',
    'cold_fill': 'Miss fetch and cold fill (SYSTEM counts fetch only)',
    'guard': 'Set up instruction memory access guard', 'charge': 'Charge Gas per instruction',
    'classify': 'Get static execution class', 'preflight': 'Dynamic execution precheck',
    'body': 'Instruction execution body', 'execute': 'Cached instruction envelope (includes guard release)',
}
BB1_SAMPLE_COUNTERS = tuple('host_bb_' + name + '_' + suffix
    for name in BB1_SAMPLE_LABELS for suffix in ('samples', 'sample_ns'))
BB1_WORK_LABELS = {
    'host_bb_lookup_calls': 'All cache lookups (including in-block)',
    'host_bb_lookup_empty': 'Empty cache slots', 'host_bb_lookup_pc_conflict': 'PC conflicts (checked first)',
    'host_bb_lookup_identity_conflict': 'Identity conflicts with the same PC',
    'host_bb_static_classifications': 'Actual static execution classifications',
}

# Group the newer BB1 timings separately. Mark absent measurements N/A and retain the original base table.
BB1_DETAIL_SAMPLE_LABELS = {
    'scope_open': 'Open execution scope (includes identity binding)',
    'scope_close': 'Close execution scope (includes deferred accounting)',
    'fetch_prepare': 'Prepare instruction fetch in execution scope',
    'cache_lookup': 'Outer and selected in-block cache lookups (mixed sample)',
    'charge_proof': 'Block entry Gas configuration credential',
    'cold_fetch': 'Fetch current instruction after a miss',
    'cold_lookahead_fetch': 'Cold-fill prefetch',
    'cold_decode': 'Cold-fill decode',
    'cold_insert': 'Cold-fill cache write',
    'execution_guard': 'Inner guard setup (includes non-memory check)',
    'load_body': 'LOAD body (KERNEL and USER combined)',
    'store_body': 'STORE body (KERNEL and USER combined)',
    'alu_body': 'Arithmetic body', 'control_body': 'Branch and jump body',
    'unsupported_body': 'Illegal or unsupported instruction body',
    'retire': 'Check step count, PC continuity and block end',
    'system': 'Release scope and execute SYSTEM (may include publication)',
}
BB1_DETAIL_WORK_LABELS = {
    'host_bb_profile_runs': 'BB1 loop entries',
    'host_bb_sample_targets': 'Planned instruction sample positions',
    'host_bb_sample_misses': 'Sample positions missed in short blocks',
    'host_bb_instruction_samples': 'Instructions actually sampled',
    'host_bb_cache_lookup_outer_attempts': 'Outer cache lookup attempts',
    'host_bb_cache_lookup_inner_attempts': 'In-block cache lookup attempts',
    'host_bb_cache_lookup_lookahead_attempts': 'Prefetch position probes (distinct from get calls)',
    'host_bb_lookahead_existing_refetches': 'Prefetches of instructions already cached',
    'host_segments': 'Execution scopes',
    'host_segment_rollover': 'Scope rebuilds at the instruction limit',
    'host_segment_system_drops': 'Scope releases triggered by SYSTEM',
    'host_segment_fetch_faults': 'Scope releases triggered by fetch failure',
}
BB1_DETAIL_COUNTERS = tuple('host_bb_' + name + '_' + suffix
    for name in BB1_DETAIL_SAMPLE_LABELS for suffix in ('samples', 'sample_ns')) + tuple(BB1_DETAIL_WORK_LABELS)

KERNEL_ACCESS_STAGE_LABELS = {
    'envelope': 'Scoped scalar access envelope (includes probes and unlisted work)',
    'identity': 'VM and current PC credential checks',
    'binding': 'Borrow and read current binding',
    'shape': 'Width, alignment and RV32 bounds checks',
    'address': 'Bind D-window address and translate to host address',
    'access': 'Controlled access shim and status/byte conversion',
    'write_target': 'Write-directory target lookup (STORE only)',
    'evidence': 'Commit evidence after a successful write (STORE only)',
    'result': 'Convert return value or process success status',
}
KERNEL_ACCESS_WORK_LABELS = {
    'attempts': 'KERNEL instruction bodies eligible for independent sampling',
    'sample_targets': 'Selected instruction bodies',
    'success_samples': 'Samples completing scoped access successfully',
    'failed_samples': 'Samples failing after scoped entry (timing excluded)',
    'missed_samples': 'Selected samples outside scoped access (timing excluded)',
}
KERNEL_ACCESS_COUNTERS = tuple('host_kernel_' + kind + '_' + suffix for kind in ('load', 'store')
    for suffix in (*KERNEL_ACCESS_WORK_LABELS, *(stage + '_sample_ns' for stage in KERNEL_ACCESS_STAGE_LABELS)))


def hotspots_bb1_details(rows):
    keys = (*BB1_DETAIL_COUNTERS, 'host_bb_body_samples', 'host_bb_body_sample_ns', 'host_bb_blocks')
    if not rows or any(r['overflowed'] or any(k not in r['counters'] for k in keys) for r in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in keys), 'invalid BB1 detail counter')
        for stage in BB1_DETAIL_SAMPLE_LABELS:
            require(c[f'host_bb_{stage}_samples'] or not c[f'host_bb_{stage}_sample_ns'], 'BB1 detail time without samples')
        require(c['host_bb_sample_targets'] == c['host_bb_instruction_samples'] + c['host_bb_sample_misses'], 'BB1 target/sample/miss mismatch')
        require(c['host_bb_sample_targets'] <= c['host_bb_blocks'], 'BB1 targets exceed blocks')
        for suffix in ('samples', 'sample_ns'):
            require(sum(c[f'host_bb_{kind}_body_{suffix}'] for kind in ('load', 'store', 'alu', 'control', 'unsupported'))
                    == c[f'host_bb_body_{suffix}'], 'BB1 body categories do not reconcile')
        require(c['host_bb_body_samples'] <= c['host_bb_instruction_samples'], 'BB1 bodies exceed instruction samples')
    return {k: statistics.mean(r['counters'][k] for r in rows) for k in keys}


def hotspots_kernel_access(rows):
    """Divide by successful accesses only. Do not impute or extrapolate failures, missed samples, absent fields or overflow."""
    if not rows or any(r['overflowed'] or any(k not in r['counters'] for k in KERNEL_ACCESS_COUNTERS) for r in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in KERNEL_ACCESS_COUNTERS), 'invalid KERNEL access counter')
        for kind in ('load', 'store'):
            p = 'host_kernel_' + kind + '_'
            require(c[p+'sample_targets'] == sum(c[p+s] for s in ('success_samples', 'failed_samples', 'missed_samples')),
                    'KERNEL success/failure/miss mismatch')
            require(c[p+'sample_targets'] <= c[p+'attempts'], 'KERNEL targets exceed attempts')
            times = {stage:c[p+stage+'_sample_ns'] for stage in KERNEL_ACCESS_STAGE_LABELS}
            require(c[p+'success_samples'] or not any(times.values()), 'KERNEL time without successful samples')
            require(sum(t for stage,t in times.items() if stage != 'envelope') <= times['envelope'], 'KERNEL child times exceed envelope')
            if kind == 'load':
                require(times['write_target'] == times['evidence'] == 0, 'LOAD has STORE-only timing')
    return {k: statistics.mean(r['counters'][k] for r in rows) for k in KERNEL_ACCESS_COUNTERS}


def hotspots_bb1_detail_lines(results):
    lines = ['', '## BB1 breakdown and sampling coverage', '',
        'Parent/child intervals, mixed samples and SYSTEM publication may overlap. Do not sum or extrapolate to total transaction time.',
        'Planned positions = instructions sampled + positions missed in short blocks. LOAD/STORE bodies combine KERNEL and USER.',
        'Missing or overflowing records show N/A. Zero samples have no mean duration.', '',
        '| Group/cell | Cohort | Component / meaning | samples/tx | ns/sample |',
        '| --- | --- | --- | ---: | ---: |']
    for identity, cohorts in results.items():
        for name in ('cold', 'second', 'steady'):
            c = cohorts[name].get('bb1_detail_mean')
            for stage,label in BB1_DETAIL_SAMPLE_LABELS.items():
                count = c[f'host_bb_{stage}_samples'] if c is not None else None
                ns = f'{c[f"host_bb_{stage}_sample_ns"] / count:.2f}' if count else 'N/A'
                lines.append(f'| {identity} | {name} | {stage} / {label} | {count if count is not None else "N/A"} | {ns} |')
    lines += ['', '| Group/cell | Cohort | Coverage and workload | mean/tx |', '| --- | --- | --- | ---: |']
    for identity, cohorts in results.items():
        for name in ('cold', 'second', 'steady'):
            c = cohorts[name].get('bb1_detail_mean')
            for key,label in BB1_DETAIL_WORK_LABELS.items():
                lines.append(f'| {identity} | {name} | {key} / {label} | {c[key] if c is not None else "N/A"} |')
    return lines


def hotspots_kernel_access_lines(results):
    lines = ['', '## Successful KERNEL LOAD/STORE access', '',
        'Sample eligible BB1 KERNEL bodies only after Gas and dynamic preflight, excluding bodies in the other instruction sample group. Sample LOAD and STORE separately once every 512 occurrences.',
        'Only successful scoped accesses contribute time. Failed and unreached accesses are listed separately. Periodic sampling does not estimate total time.',
        'The envelope covers scalar scoped entry to return. For guard setup/release, Guest effective address calculation and register writeback, see BB1 bodies and release assembly.',
        'Components do not overlap one another. The envelope already includes them, probes and unlisted work. Access measures the controlled wrapper, not a single mov.',
        'The signal handler does not read the clock. Failed calls have no successful time. Missing data and overflow yield N/A.', '',
        '| Group/cell | Cohort | Type | Metric / meaning | mean/tx |', '| --- | --- | --- | --- | ---: |']
    for identity, cohorts in results.items():
        for name in ('cold', 'second', 'steady'):
            c = cohorts[name].get('kernel_access_mean')
            for kind in ('load', 'store'):
                for suffix,label in KERNEL_ACCESS_WORK_LABELS.items():
                    value = c[f'host_kernel_{kind}_{suffix}'] if c is not None else 'N/A'
                    lines.append(f'| {identity} | {name} | {kind.upper()} | {suffix} / {label} | {value} |')
    lines += ['', '| Group/cell | Cohort | Type | Component / meaning | Successful samples/tx | ns/successful sample |',
              '| --- | --- | --- | --- | ---: | ---: |']
    for identity, cohorts in results.items():
        for name in ('cold', 'second', 'steady'):
            c = cohorts[name].get('kernel_access_mean')
            for kind in ('load', 'store'):
                count = c[f'host_kernel_{kind}_success_samples'] if c is not None else None
                for stage,label in KERNEL_ACCESS_STAGE_LABELS.items():
                    if kind == 'load' and stage in ('write_target', 'evidence'): continue
                    ns = f'{c[f"host_kernel_{kind}_{stage}_sample_ns"] / count:.2f}' if count else 'N/A'
                    lines.append(f'| {identity} | {name} | {kind.upper()} | {stage} / {label} | {count if count is not None else "N/A"} | {ns} |')
    return lines


SCOPED_SHAPE_LABELS = {
    'host_scoped_shape_checks': 'Scoped fixed-width shape checks',
    'host_scoped_shape_faults': 'Width, alignment or RV32 bounds rejections',
}


DELTA_PLAN_LABELS = {
    'host_delta_plan_calls': 'Equal-length window delta plans',
    'host_delta_plan_pages': 'Target page lookups',
    'host_delta_plan_aliases': 'Previous aliases checked (summed per plan)',
    'host_delta_plan_lookup_comparisons': 'Key comparisons during previous-alias lookup',
    'host_delta_plan_offset_set_builds': 'Target offset set rebuilds',
    'host_delta_plan_ns': 'Complete delta planning time (ns, including lookups and update generation)',
}


CANDIDATE_PAGE_LABELS = {
    'host_candidate_kernel_resolutions': 'Full KERNEL page resolutions',
    'host_candidate_kernel_resolved_pages': 'Pages returned by successful full KERNEL resolution',
    'host_candidate_user_resolutions': 'Full USER page resolutions',
    'host_candidate_user_resolved_pages': 'Pages returned by successful full USER resolution',
    'host_candidate_page_reuse_hits': 'Resolution reuses within the same candidate',
    'host_candidate_page_reuse_pages': 'Pages served by reuse (may be consumed repeatedly)',
}


def hotspots_candidate_page_observations(rows):
    """Count resolution attempts, successfully resolved pages and cached consumption separately. Missing or overflowing data do not imply zero work."""
    if not rows or any(r['overflowed'] or any(k not in r.get('counters', {})
                      for k in CANDIDATE_PAGE_LABELS) for r in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in CANDIDATE_PAGE_LABELS),
                'invalid candidate page counter')
        for kind in ('kernel', 'user'):
            require(c[f'host_candidate_{kind}_resolutions'] or not c[f'host_candidate_{kind}_resolved_pages'],
                    'candidate resolved pages without resolution')
        require(c['host_candidate_page_reuse_hits'] or not c['host_candidate_page_reuse_pages'],
                'candidate reused pages without hits')
    return {k: statistics.mean(r['counters'][k] for r in rows) for k in CANDIDATE_PAGE_LABELS}


def hotspots_delta_plan_observations(rows):
    """Count only complete plans for equal-length windows. Missing or overflowing data do not imply zero cost."""
    if not rows or any(r['overflowed'] or any(k not in r.get('counters', {})
                      for k in DELTA_PLAN_LABELS) for r in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in DELTA_PLAN_LABELS),
                'invalid delta plan counter')
        require(c['host_delta_plan_offset_set_builds'] <= c['host_delta_plan_calls'],
                'delta plan set builds exceed calls')
        require(c['host_delta_plan_calls'] or not any(c[k] for k in DELTA_PLAN_LABELS),
                'delta plan work without calls')
    return {k: statistics.mean(r['counters'][k] for r in rows) for k in DELTA_PLAN_LABELS}


def hotspots_scoped_shape_observations(rows):
    """A successful shape check must still be followed by controlled access. Counts do not establish authorization or a successful write."""
    if not rows or any(r['overflowed'] or any(k not in r.get('counters', {})
                      for k in SCOPED_SHAPE_LABELS) for r in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in SCOPED_SHAPE_LABELS),
                'invalid scoped shape counter')
        require(c['host_scoped_shape_faults'] <= c['host_scoped_shape_checks'],
                'scoped shape faults exceed checks')
    return {k: statistics.mean(r['counters'][k] for r in rows) for k in SCOPED_SHAPE_LABELS}


def hotspots_bb1_samples(rows):
    keys = (*BB1_SAMPLE_COUNTERS, *BB1_WORK_LABELS)
    if not rows or any(r['overflowed'] or any(k not in r['counters'] for k in keys) for r in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in keys), 'invalid BB1 sample counter')
        for name in BB1_SAMPLE_LABELS:
            require(c['host_bb_' + name + '_samples'] or not c['host_bb_' + name + '_sample_ns'],
                    'BB1 time without samples')
        require(sum(c[k] for k in ('host_bb_lookup_empty', 'host_bb_lookup_pc_conflict',
                                   'host_bb_lookup_identity_conflict')) <= c['host_bb_lookup_calls'],
                'BB1 lookup classification exceeds attempts')
    return {k: statistics.mean(r['counters'][k] for r in rows) for k in keys}


# Report BB1 mode and data-path counts. Mark missing diagnostics N/A without inferring a hit rate from
# hits/(hits+misses).
BB1_COUNTER_LABELS = {
    'host_bb_cache_hits': 'Cached instruction execution attempts (including after cold fill)',
    'host_bb_cache_misses': 'Outer cache misses (may prefill multiple instructions, including SYSTEM)',
    'host_bb_blocks': 'Cached block entries',
    'host_bb_straight_fast_ops': 'Ordinary arithmetic fast paths',
    'host_bb_kernel_loads': 'BB1 KERNEL read attempts after Gas charging',
    'host_bb_kernel_stores': 'BB1 KERNEL write attempts after Gas charging',
    'host_bb_user_loads': 'BB1 USER read attempts after Gas charging',
    'host_bb_user_stores': 'BB1 USER write attempts after Gas charging',
    'host_scoped_load_attempts': 'Scoped read attempts (including credential rejections)',
    'host_scoped_store_attempts': 'Scoped write attempts (including credential rejections)',
    'host_scoped_guard_reads': 'Reads initiated directly through the guard',
    'host_scoped_guard_writes': 'Writes initiated directly through the guard',
    'host_static_scope_read_checks': 'TLS/scope checks on the generic read path',
    'host_static_scope_write_checks': 'TLS/scope checks on the generic write path',
}


def hotspots_bb1_observations(rows):
    """Check BB1/guard workload. Counts measure frequency, not time. Missing or overflowing evidence cannot be filled with zeros."""
    if not rows or any(row['overflowed'] or any(k not in row.get('counters', {})
                      for k in BB1_COUNTER_LABELS) for row in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in BB1_COUNTER_LABELS), 'invalid BB1 counter')
        memory = sum(c['host_bb_' + mode + '_' + op] for mode in ('kernel', 'user') for op in ('loads', 'stores'))
        require(memory + c['host_bb_straight_fast_ops'] <= c['host_bb_cache_hits'], 'BB1 classes exceed attempts')
        require(c['host_scoped_guard_reads'] <= c['host_scoped_load_attempts'] and
                c['host_scoped_guard_writes'] <= c['host_scoped_store_attempts'], 'guard accesses exceed scoped attempts')
    return {k: statistics.mean(row['counters'][k] for row in rows) for k in BB1_COUNTER_LABELS}


H4_COUNTER_LABELS = {
    'host_material_cache_hits': 'Immutable fd-backed material pages reused',
    'host_material_cache_misses': 'Material pages with identity misses',
    'host_material_cache_staged_pages': 'Material pages staged this transaction',
    'host_material_cache_returned_pages': 'Material pages returned after all revocations',
    'host_material_cache_replaced_pages': 'Previous directory entries (including retained entries)',
    'host_material_cache_budget_skips': 'Admissions rejected or stopped for lack of budget',
    'host_material_store_reuses': 'Storage reuses after revocation with free write offsets',
    'factory_canonical_pages_imported': 'Pages actually initialized by writing',
}


def hotspots_h4_observations(rows):
    """Missing H4 data or overflow in any transaction yields N/A. Do not derive a hit average from remaining transactions."""
    if not rows or any(row['overflowed'] or any(key not in row.get('counters', {})
                      for key in H4_COUNTER_LABELS) for row in rows):
        return None
    require(all(type(row['counters'][key]) is int and row['counters'][key] >= 0
                for row in rows for key in H4_COUNTER_LABELS), 'invalid H4 material counter')
    return {key: statistics.mean(row['counters'][key] for row in rows) for key in H4_COUNTER_LABELS}


H4_DETAIL_LABELS = {'lookup': 'Cache identity lookup', 'stage': 'Cache directory update', 'close': 'Post-revocation return checks'}
H4_DETAIL_COUNTERS = tuple('host_material_cache_' + kind + '_' + suffix
    for kind in H4_DETAIL_LABELS for suffix in ('calls', 'pages', 'ns')) + (
    'host_material_cache_close_lock_acquisitions', 'host_material_cache_close_checked_pages')
H4_RETIRE_COUNTERS = tuple('host_material_cache_retire_' + suffix for suffix in ('calls', 'pages', 'ns'))


def hotspots_h4_retire_observations(rows):
    """Early release is a separate breakdown. Older evidence may lack it while retaining valid maintenance totals."""
    if not rows or any(row['overflowed'] or any(key not in row.get('counters', {})
                      for key in H4_RETIRE_COUNTERS) for row in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in H4_RETIRE_COUNTERS), 'invalid H4 retire counter')
        require(c['host_material_cache_retire_calls'] > 0 or
                (c['host_material_cache_retire_pages'] == 0 and c['host_material_cache_retire_ns'] == 0),
                'H4 retire work without calls')
    return {k: statistics.mean(row['counters'][k] for row in rows) for k in H4_RETIRE_COUNTERS}

H4_DIRECTORY_LABELS = {
    'host_material_directory_retained_entries': 'Entries retaining the original node and budget',
    'host_material_directory_inserted_entries': 'Directory entries created',
    'host_material_directory_removed_entries': 'Directory entries removed',
    'host_material_directory_fast_paths': 'Entire unchanged directories retained',
    'host_material_directory_rebuilds': 'Full rebuild fallbacks (including first build)',
    'host_material_directory_checked_entries': 'Entries checked when attempting whole-directory retention',
    'host_material_page_budget_claim_attempts': 'Page-budget allocation attempts',
    'host_material_page_budget_releases': 'Page-budget releases',
    'host_material_store_budget_claim_attempts': 'Storage-budget allocation attempts',
    'host_material_store_budget_releases': 'Storage-budget releases',
}
H4_DIRECTORY_COUNTERS = tuple(H4_DIRECTORY_LABELS) + (
    'host_material_cache_staged_pages', 'host_material_cache_replaced_pages', 'host_material_cache_stage_calls')

H4_STORE_REJECT_LABELS = {
    'host_material_store_reject_active': 'Existing canonical owner or generation (normal non-bootstrap case)',
    'host_material_store_reject_empty': 'No reusable material (including cold start)',
    'host_material_store_reject_length': 'Storage capacity differs from current address space',
    'host_material_store_reject_mixed': 'Matching material spans multiple stores',
    'host_material_store_reject_offset': 'Physical page locations differ from the current layout',
    'host_material_store_reject_missing': 'Missing page state for the material lease',
    'host_material_store_reject_invalid': 'Invalid, quarantined or stale lease, or aliases remain',
    'host_material_store_reject_occupied': 'Target physical write location leased or quarantined',
    'host_material_store_check_errors': 'Storage check error (poisoned page-table lock)',
}
H4_STORAGE_LABELS = {
    'host_material_store_checks': 'Storage reuse checks (all phases)',
    'host_material_store_reuses': 'Successful storage reuses',
    **H4_STORE_REJECT_LABELS,
    'host_maintenance_map_runs': 'Maintenance window runs mapped successfully',
    'host_maintenance_map_pages': 'Maintenance window pages mapped successfully',
    'host_maintenance_map_batches': 'Nonempty maintenance mapping batches',
    'host_maintenance_gap_splits': 'Additional runs due to noncontiguous virtual pages',
    'host_maintenance_store_splits': 'Additional runs across stores with contiguous virtual pages',
    'host_maintenance_offset_splits': 'Additional runs due to noncontiguous physical offsets in one store',
    'host_execution_plan_map_runs': 'Full execution window runs mapped successfully',
    'host_execution_plan_map_pages': 'Full execution window pages mapped successfully',
    'host_cost_map_syscall_calls': 'All fd mapping syscall attempts',
}


def hotspots_h4_storage_observations(rows):
    """Check reasons and conservation of maintenance runs per transaction. Preserve missing data and overflow as N/A."""
    if not rows or any(row['overflowed'] or any(key not in row.get('counters', {})
                      for key in H4_STORAGE_LABELS) for row in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[k]) is int and c[k] >= 0 for k in H4_STORAGE_LABELS), 'invalid H4 storage counter')
        require(c['host_material_store_checks'] == c['host_material_store_reuses'] +
                sum(c[k] for k in H4_STORE_REJECT_LABELS), 'H4 storage decision mismatch')
        require(c['host_maintenance_map_runs'] == sum(c[k] for k in (
            'host_maintenance_map_batches', 'host_maintenance_gap_splits',
            'host_maintenance_store_splits', 'host_maintenance_offset_splits')), 'H4 maintenance split mismatch')
        require(c['host_maintenance_map_runs'] <= c['host_maintenance_map_pages'] and
                c['host_execution_plan_map_runs'] <= c['host_execution_plan_map_pages'], 'H4 mapped page bounds')
        require(c['host_maintenance_map_runs'] + c['host_execution_plan_map_runs'] <=
                c['host_cost_map_syscall_calls'], 'H4 map syscall bounds')
    result = {k: statistics.mean(row['counters'][k] for row in rows) for k in H4_STORAGE_LABELS}
    result['other_map_syscall_calls'] = result['host_cost_map_syscall_calls'] - result['host_maintenance_map_runs'] - result['host_execution_plan_map_runs']
    return result


def hotspots_h4_directory_observations(rows):
    """Preserve N/A on missing data or overflow. Verify directory entry and path accounting per transaction without inferring successful budget operations."""
    if not rows or any(row['overflowed'] or any(key not in row.get('counters', {})
                      for key in H4_DIRECTORY_COUNTERS) for row in rows):
        return None
    for row in rows:
        counters = row['counters']
        require(all(type(counters[key]) is int and counters[key] >= 0 for key in H4_DIRECTORY_COUNTERS),
                'invalid H4 directory counter')
        retained = counters['host_material_directory_retained_entries']
        require(retained + counters['host_material_directory_inserted_entries']
                == counters['host_material_cache_staged_pages'], 'H4 staged directory mismatch')
        require(retained + counters['host_material_directory_removed_entries']
                == counters['host_material_cache_replaced_pages'], 'H4 previous directory mismatch')
        require(counters['host_material_directory_fast_paths'] + counters['host_material_directory_rebuilds']
                == counters['host_material_cache_stage_calls'], 'H4 directory path mismatch')
    return {key: statistics.mean(row['counters'][key] for row in rows) for key in H4_DIRECTORY_LABELS}


def hotspots_h4_detail_observations(rows):
    """Missing historical fields or overflow yield N/A. Failure can leave fewer pages checked than planned."""
    if not rows or any(row['overflowed'] or any(key not in row.get('counters', {})
                      for key in H4_DETAIL_COUNTERS) for row in rows):
        return None
    for row in rows:
        counters = row['counters']
        require(all(type(counters[key]) is int and counters[key] >= 0 for key in H4_DETAIL_COUNTERS),
                'invalid H4 detail counter')
        for kind in H4_DETAIL_LABELS:
            prefix = 'host_material_cache_' + kind
            require(counters[prefix + '_calls'] > 0 or
                    (counters[prefix + '_pages'] == 0 and counters[prefix + '_ns'] == 0),
                    'H4 detail work without calls')
        checked = counters['host_material_cache_close_checked_pages']
        require(counters['host_material_cache_close_lock_acquisitions'] <= checked
                <= counters['host_material_cache_close_pages'], 'invalid H4 close work bounds')
    return {key: statistics.mean(row['counters'][key] for row in rows) for key in H4_DETAIL_COUNTERS}


def hotspots_host_boundary_observations(rows):
    """Missing data and overflow yield N/A. A zero sample count requires zero accumulated time and yields no estimate of cost."""
    if not rows or any(row['overflowed'] or any(key not in row.get('counters', {})
                      for key in HOST_BOUNDARY_COUNTERS) for row in rows):
        return None
    require(all(type(row['counters'][key]) is int and row['counters'][key] >= 0
                for row in rows for key in HOST_BOUNDARY_COUNTERS), 'invalid Host boundary counter')
    for row in rows:
        for kind in HOST_BOUNDARY_LABELS:
            prefix = 'host_loop_' + kind
            require(row['counters'][prefix + '_samples'] > 0 or row['counters'][prefix + '_sample_ns'] == 0,
                    'Host boundary time without samples')
    return {key: statistics.mean(row['counters'][key] for row in rows) for key in HOST_BOUNDARY_COUNTERS}


def hotspots_canonical_observations(rows):
    """Use N/A for old evidence or incomplete breakdowns. Missing data do not imply zero."""
    if not rows or any(row['overflowed'] or not all(key in row.get('counters', {})
                      for key in CANONICAL_DETAIL_COUNTERS) for row in rows):
        return None
    require(all(type(row['counters'][key]) is int and row['counters'][key] >= 0
                for row in rows for key in CANONICAL_DETAIL_COUNTERS), 'invalid canonical detail counter')
    for row in rows:
        counters = row['counters']
        if 'host_cost_canonical_close_walk_ns' in counters:
            require(sum(counters['host_canonical_' + kind + '_ns'] for kind in CANONICAL_DETAIL_LABELS)
                    <= counters['host_cost_canonical_close_walk_ns'], 'canonical detail exceeds parent cost')
    return {key: statistics.mean(row['counters'][key] for row in rows) for key in CANONICAL_DETAIL_COUNTERS}


def hotspots_canonical_batches(rows):
    """For new diagnostics, batches count attempts and pages count successes. Older evidence remains N/A."""
    if not rows or any(row['overflowed'] or not all(key in row.get('counters', {})
                      for key in CANONICAL_BATCH_LABELS) for row in rows):
        return None
    for row in rows:
        c = row['counters']
        require(all(type(c[key]) is int and c[key] >= 0 for key in CANONICAL_BATCH_LABELS), 'invalid alias batch counter')
        require(c['host_canonical_alias_detach_batched_pages'] <= 64 * c['host_canonical_alias_detach_batches'],
                'alias batch exceeds page bound')
    return {key: statistics.mean(row['counters'][key] for row in rows) for key in CANONICAL_BATCH_LABELS}


CANONICAL_PREPARE_PREFIX = 'host_canonical_prepare_'
CANONICAL_PREPARE_SCOPES = {
    'factory': 'VM creation', 'loop': 'Inside execution loop', 'other': 'Other calling context',
}
CANONICAL_PREPARE_PARTS = {
    'total': 'Full candidate construction', 'assembly': 'Source acquisition and final directory assembly',
    'run_plan': 'Contiguous write-run planning', 'run_validate': 'Write-run identity and alias validation',
    'backing_write': 'Backing storage write and return check',
}
CANONICAL_PREPARE_SOURCES = {
    'material': 'Move material reference', 'update': 'New lease (lock, budget, Arc allocation)',
    'retained': 'Clone old lease Arc and advance cursor',
}
CANONICAL_PREPARE_COUNTERS = tuple(
    CANONICAL_PREPARE_PREFIX + scope + '_' + part + '_' + suffix
    for scope in CANONICAL_PREPARE_SCOPES for part in CANONICAL_PREPARE_PARTS
    for suffix in ('calls', 'failures', 'pages', 'ns')
) + tuple(
    CANONICAL_PREPARE_PREFIX + scope + '_' + source + '_' + suffix
    for scope in CANONICAL_PREPARE_SCOPES for source in CANONICAL_PREPARE_SOURCES
    for suffix in ('pages', 'acquire_samples', 'acquire_failures', 'acquire_ns',
                   'insert_samples', 'insert_failures', 'insert_ns')
)
CANONICAL_PREPARE_NOTES = (
    'factory = VM creation; loop = inside execution loop; other = another calling context. Classify at call time. Other is a measured category.',
    'calls/pages/failures count attempts, planned or processed pages and incomplete calls per transaction. Retain failed call time. Pages may include repeats.',
    'Times are inclusive. total covers the timed preparation interval, excluding cleanup outside that interval. Partial-failure cleanup follows destructor order and argument material may drop later. Do not sum parents and children.',
    'assembly includes source selection, cursor, acquisition and directory construction. Material acquire starts after selection and times the reference handoff only.',
    'run_plan includes preparing the write-run reference Vec. run_validate checks lease/store/generation/aliases. backing_write includes the pwritev wrapper and return check.',
    'Moving a material reference does not copy pages. retained clones only the Arc, without copying 4 KiB. update includes new lease locking, budgeting and allocation.',
    'Sample pages 1, 65, 129… independently per candidate and source. acquire measures source acquisition; insert measures final BTreeMap insertion including node allocation, not malloc alone.',
    'Bulk directory construction may omit per-entry insert or Vec push samples. Zero insert samples yield N/A for ns/sample and do not imply zero construction cost. Vec allocation, sorting and full tree construction remain in assembly.',
    'samples/tx counts samples. Coverage = total samples / pages attempted for the source. ns/sample = total sample ns / total samples. Aggregate before dividing.',
    'Failed acquisitions may have no matching insert sample. Sample time includes probe overhead. Do not multiply by 64, extrapolate or add it to assembly. Zero samples yield N/A for ns/sample.',
    'An entirely absent group in older evidence yields N/A. Reject partial fields, negatives and inconsistent counts. Overflow invalidates the group.',
)


def hotspots_canonical_prepare_observations(rows):
    """Allow older evidence to omit the whole group, but reject incomplete groups. Report sparse samples without extrapolating."""
    if not rows:
        return None
    require(all(isinstance(row.get('counters', {}), dict) for row in rows),
            'invalid canonical prepare counters')
    if not any(any(key.startswith(CANONICAL_PREPARE_PREFIX) for key in row.get('counters', {}))
               for row in rows):
        return None
    for row in rows:
        c = row.get('counters', {})
        require(all(key in c for key in CANONICAL_PREPARE_COUNTERS),
                'incomplete canonical prepare counters')
        require(all(type(c[key]) is int and c[key] >= 0 for key in CANONICAL_PREPARE_COUNTERS),
                'invalid canonical prepare counter')
        for scope in CANONICAL_PREPARE_SCOPES:
            prefix = CANONICAL_PREPARE_PREFIX + scope + '_'
            for part in CANONICAL_PREPARE_PARTS:
                p = prefix + part + '_'
                require(c[p + 'failures'] <= c[p + 'calls'], 'canonical prepare failures exceed calls')
                require(c[p + 'calls'] > 0 or (c[p + 'pages'] == 0 and c[p + 'ns'] == 0),
                        'canonical prepare work without calls')
            require(sum(c[prefix + source + '_pages'] for source in CANONICAL_PREPARE_SOURCES)
                    <= c[prefix + 'assembly_pages'], 'canonical prepare source pages exceed assembly')
            for source in CANONICAL_PREPARE_SOURCES:
                p = prefix + source + '_'
                for operation in ('acquire', 'insert'):
                    q = p + operation + '_'
                    require(c[q + 'failures'] <= c[q + 'samples'] <= c[p + 'pages'],
                            'invalid canonical prepare sample bounds')
                    require(c[q + 'samples'] > 0 or c[q + 'ns'] == 0,
                            'canonical prepare time without samples')
                require(c[p + 'insert_samples'] <= c[p + 'acquire_samples'] - c[p + 'acquire_failures'],
                        'canonical prepare insert samples exceed successful acquisitions')
    if any(row['overflowed'] for row in rows):
        return None
    return {key: statistics.mean(row['counters'][key] for row in rows)
            for key in CANONICAL_PREPARE_COUNTERS}


def hotspots_canonical_prepare_lines(results, cohort_names=('cold', 'second', 'steady')):
    """Hotspots and charts share validated values. Compute sample ratios from totals rather than averaging per-transaction percentages."""
    lines = ['', '## Host candidate lease directory construction', '', *CANONICAL_PREPARE_NOTES, '',
             'Field prefix: `host_canonical_prepare_<scope>_<part/source>_`. The _ns suffix denotes nanoseconds; totals are converted to ms/tx.', '',
             '| Group/cell | Cohort | Context | Component | calls/tx | pages/tx | failures/tx | inclusive ms/tx |',
             '| --- | --- | --- | --- | ---: | ---: | ---: | ---: |']
    for identity, cohorts in results.items():
        for name in cohort_names:
            c = cohorts[name].get('canonical_prepare_mean')
            for scope, scope_label in CANONICAL_PREPARE_SCOPES.items():
                if c is None:
                    lines.append(f'| {identity} | {name} | {scope} / {scope_label} | N/A | N/A | N/A | N/A | N/A |')
                    continue
                for part, label in CANONICAL_PREPARE_PARTS.items():
                    p = CANONICAL_PREPARE_PREFIX + scope + '_' + part + '_'
                    lines.append(f'| {identity} | {name} | {scope} / {scope_label} | {part} / {label} | '
                                 f'{c[p + "calls"]:.2f} | {c[p + "pages"]:.2f} | '
                                 f'{c[p + "failures"]:.2f} | {c[p + "ns"]/1e6:.6f} |')
    lines += ['', '### Sparse samples of acquisition and final insertion', '',
              '| Group/cell | Cohort | Context | Source | Operation | attempted pages/tx | samples/tx | Sample failures/tx | Coverage | ns/sample |',
              '| --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |']
    for identity, cohorts in results.items():
        for name in cohort_names:
            c = cohorts[name].get('canonical_prepare_mean')
            for scope, scope_label in CANONICAL_PREPARE_SCOPES.items():
                if c is None:
                    lines.append(f'| {identity} | {name} | {scope} / {scope_label} | N/A | N/A | N/A | N/A | N/A | N/A | N/A |')
                    continue
                for source, label in CANONICAL_PREPARE_SOURCES.items():
                    p = CANONICAL_PREPARE_PREFIX + scope + '_' + source + '_'
                    for operation in ('acquire', 'insert'):
                        q = p + operation + '_'
                        pages, samples = c[p + 'pages'], c[q + 'samples']
                        coverage = 'N/A' if not pages else f'{100 * samples / pages:.2f}%'
                        ns = 'N/A' if not samples else f'{c[q + "ns"] / samples:.2f}'
                        lines.append(f'| {identity} | {name} | {scope} / {scope_label} | {source} / {label} | '
                                     f'{operation} | {pages:.2f} | {samples:.2f} | '
                                     f'{c[q + "failures"]:.2f} | {coverage} | {ns} |')
    return lines


# Write-directory, reclamation and jump breakdowns require independent diagnostics. Older records may omit all of
# them. Reject a partial set.
WRITE_PREPARE_PARTS = {'host_write_prepare_binding': ('Whole single-page binding (includes components)', False),
 'host_write_prepare_owner': ('Owner slot lookup by backing identity', False),
 'host_write_prepare_backing': ('Slot backing lookup', False),
 'host_write_prepare_member': ('Private member lookup', False),
 'host_write_prepare_bitmap': ('Evidence bitmap lookup', False),
 'host_write_prepare_binary_search': ('Binary search for bitmap page', False),
 'host_write_prepare_view': ('USER view liveness check', False),
 'host_write_prepare_permit': ('Full permit fallback for non-private USER pages', False),
 'host_write_prepare_arc_clone': ('Clone evidence Arc', False),
 'host_write_prepare_push': ('Push temporary binding', False),
 'host_write_prepare_directory_allocate': ('Allocate and initialize directory root', True),
 'host_write_prepare_reuse_check': ('Check whole-leaf reuse', True),
 'host_write_prepare_leaf_initialize': ('Initialize 1,024 Denied slots in new leaf', True),
 'host_write_prepare_leaf_fill': ('Populate new leaf bindings', True),
 'host_write_prepare_leaf_install': ('Allocate leaf Arc / install in directory', True),
 'host_write_prepare_temporary_drop': ('Drop temporary bindings', True),
 'host_write_prepare_directory_total': ('Whole directory preparation (includes components)', True)}
WRITE_PREPARE_LABELS = {'host_write_prepare_bindings': 'All binding attempts',
 'host_write_prepare_kernel_bindings': 'KERNEL binding attempts',
 'host_write_prepare_user_bindings': 'USER binding attempts',
 'host_write_prepare_unique_backend_pages': 'Unique backend pages per publication',
 'host_write_prepare_repeated_backend_pages': 'Repeated backend page attempts per publication',
 'host_write_prepare_cross_directory_bindings': 'Binding attempts for pages already seen in another directory',
 'host_write_prepare_kernel_private_bindings': 'KERNEL private page bindings',
 'host_write_prepare_kernel_object_bindings': 'KERNEL object page bindings',
 'host_write_prepare_kernel_untracked_bindings': 'KERNEL untracked page bindings',
 'host_write_prepare_user_private_bindings': 'USER private page bindings',
 'host_write_prepare_user_object_bindings': 'USER object page bindings',
 'host_write_prepare_user_untracked_bindings': 'USER untracked page bindings',
 'host_write_prepare_tracked_results': 'Successful tracked bindings',
 'host_write_prepare_untracked_results': 'Successful untracked bindings',
 'host_write_prepare_failures': 'Rejected bindings / early exits',
 'host_write_prepare_owner_scan_rows': 'Rows visited during reverse owner lookup',
 'host_write_prepare_binary_comparisons': 'Actual bitmap binary-search comparisons',
 'host_write_prepare_evidence_arc_clones': 'Evidence Arc clones',
 'host_write_prepare_temporary_vectors': 'Temporary bindings Vecs (empty Vecs have no heap allocation)',
 'host_write_prepare_capacity_growths': 'Bindings Vec capacity increases',
 'host_write_prepare_growth_live_entries': 'Live entries at capacity growth (potential moves, not measured copies)',
 'host_write_prepare_pushed_entries': 'Entries pushed into temporary bindings',
 'host_write_prepare_reused_binding_entries': 'Prepared binding entries for reused leaves',
 'host_write_prepare_filled_binding_entries': 'Bindings inserted into new leaves',
 'host_write_prepare_discarded_binding_entries': 'Temporary entries discarded when reusing leaves',
 'host_write_prepare_denied_entries_initialized': 'Denied slots initialized in new leaves',
 'host_write_prepare_reuse_checks': 'Candidate leaf reuse checks',
 'host_write_prepare_reuse_binding_checks': 'Binding identity comparisons on reuse'}
RECLAIM_PARTS = {'group': 'Group releasable pages',
 'sort': 'Sort pages in the same store',
 'run_find': 'Find contiguous runs',
 'run_lock': 'Acquire storage lock',
 'run_validate': 'Validate run identity and liveness',
 'state_remove': 'Remove storage page state (including unlock)',
 'budget_return': 'Return page budget (including lease lookup and released flag)'}
RECLAIM_SAMPLES = {'lease_lookup': 'Final lease lookup',
 'lease_unique_check': 'Exclusivity check and conditional release',
 'lease_remove': 'Remove lease directory entry',
 'lease_drop': 'Drop lease/Arc reference',
 'immutable_remove': 'Remove immutable page marker'}
RECLAIM_LABELS = {'host_reclaim_already_released_leases': 'Already released lease entries',
 'host_reclaim_unique_leases': 'Exclusive leases not released in advance',
 'host_reclaim_shared_leases': 'Shared leases not released in advance',
 'host_reclaim_immutable_removed': 'Immutable page markers actually removed'}
JUMP_CONTROL_LABELS = {'host_bb_jal_prepared_control_bodies': 'JAL body entries with control result ready',
 'host_bb_jal_fallback_control_bodies': 'JAL body entries requiring fallback calculation',
 'host_bb_jalr_prepared_control_bodies': 'JALR body entries with control result ready',
 'host_bb_jalr_fallback_control_bodies': 'JALR body entries requiring fallback calculation'}

WRITE_PREPARE_COUNTERS = tuple(WRITE_PREPARE_LABELS) + tuple(
    p + '_' + suffix for p in WRITE_PREPARE_PARTS for suffix in ('calls', 'samples', 'sample_ns'))
RECLAIM_COUNTERS = tuple(RECLAIM_LABELS) + tuple(
    'host_reclaim_' + p + '_' + suffix for p in RECLAIM_PARTS for suffix in ('calls', 'pages', 'ns')) + tuple(
    'host_reclaim_' + p + '_' + suffix for p in RECLAIM_SAMPLES for suffix in ('calls', 'samples', 'sample_ns'))
COST_SPLIT_GROUPS = {'write_prepare': WRITE_PREPARE_COUNTERS, 'reclaim': RECLAIM_COUNTERS,
                     'jump_control': tuple(JUMP_CONTROL_LABELS)}
COST_SPLIT_NOTES = (
    'Write-directory timings include their children. Sample binding and lookup independently every 64 calls for KERNEL and USER. Time every directory and whole-leaf operation. Do not sum parent and child times.',
    'Samples show coverage and total ns / total samples. Do not multiply by 64 or extrapolate transaction latency. Even complete ms/tx timings include diagnostic overhead.',
    'Unique/repeated counts reset on every publication. Summed unique pages are not deduplicated across the transaction. Repeated pages do not imply permission reuse across candidates.',
    'bindings counts all attempts including rejections. host_evidence_bindings counts only entries populated in new leaves, excluding bindings prepared before leaf reuse. USER untracked pages are classified too.',
    'LeafInstall counts Arc allocation and directory assignment operations (usually two for a new leaf and one for reuse). Directory time includes diagnostic bookkeeping, preventing direct comparison with older diagnostics or timed runs.',
    'Live entries at Vec growth measure potential movement rather than copies or malloc calls. Empty Vecs have no heap allocation.',
    'Full reclamation components use exclusive cost_detail times, subtracting nested details and existing cost syscalls. Local lease samples are inclusive and overlap their parents.',
    'release_syscall wraps fallocate. release_if_unique also handles locking, identity and budgets. Only the syscall component measures the system interface.',
    'StateRemove includes unlock. BudgetReturn includes lease lookup, released marking and Charge destruction. LeaseDrop can include lease destruction as well as Arc operations.',
    'Reclaim pages count attempts or requested pages. Failure can prevent completion. Remove/drop counts track successful removals.',
    'With the new breakdown, canonical lease_scan/lease_release report residual costs after subtracting their children. Older fields of the same name included different work.',
    'Jump counts record attempts entering cached execution after Gas and preflight, including later encoding/alignment failures. They measure neither retirement nor time.',
    'Show N/A when a whole group is absent or evidence overflows. Reject partial fields, invalid values and inconsistent subtotals.',
)


def hotspots_cost_split_observations(rows, group):
    """Include failed attempts. Check each transaction for completeness before pooling sample ratios."""
    keys = COST_SPLIT_GROUPS[group]
    if not rows or not any(any(k in r.get('counters', {}) for k in keys) for r in rows):
        return None
    for row in rows:
        c = row.get('counters', {})
        require(all(k in c for k in keys), 'incomplete ' + group + ' counters')
        require(all(type(c[k]) is int and c[k] >= 0 for k in keys), 'invalid ' + group + ' counter')
        samples = list(WRITE_PREPARE_PARTS) if group == 'write_prepare' else [
            'host_reclaim_' + p for p in RECLAIM_SAMPLES] if group == 'reclaim' else []
        for p in samples:
            calls, n, ns = (c[p + '_' + suffix] for suffix in ('calls', 'samples', 'sample_ns'))
            require(n <= calls and (n > 0 or ns == 0), 'invalid ' + group + ' sample bounds')
            if group == 'write_prepare' and WRITE_PREPARE_PARTS[p][1]:
                require(n == calls, 'missing full-call write_prepare sample')
        if group == 'write_prepare':
            v = lambda k: c['host_write_prepare_' + k]
            require(v('bindings') == v('kernel_bindings') + v('user_bindings')
                    == v('tracked_results') + v('untracked_results') + v('failures')
                    == v('unique_backend_pages') + v('repeated_backend_pages'), 'write_prepare totals do not reconcile')
            for domain in ('kernel', 'user'):
                require(v(domain + '_bindings') == sum(v(domain + '_' + kind + '_bindings')
                    for kind in ('private', 'object', 'untracked')), 'write_prepare domain totals do not reconcile')
            # Sampling reads transaction-wide KERNEL/USER attempt counters;
            # only the unique-page map resets per publication. Each nonempty
            # domain therefore selects ordinal 0, 64, ... across all directories.
            require(v('binding_samples') == (v('kernel_bindings') + 63) // 64
                    + (v('user_bindings') + 63) // 64,
                    'write_prepare binding sample cadence does not reconcile')
            require(v('binding_calls') == v('bindings') and
                    v('push_calls') == v('pushed_entries')
                    == v('tracked_results') + v('untracked_results'),
                    'write_prepare binding/push totals do not reconcile')
            # A successful target clone is followed by no fallible operation
            # before success is recorded. Vec allocation failure aborts rather
            # than producing a completed transaction profile.
            require(v('arc_clone_calls') == v('evidence_arc_clones') == v('tracked_results'),
                    'write_prepare evidence clone totals do not reconcile')
            require(v('cross_directory_bindings') <= v('repeated_backend_pages'), 'invalid cross-directory repeat count')
            require(v('discarded_binding_entries') == v('reused_binding_entries'), 'invalid reused binding count')
            if not v('failures'):
                require(v('pushed_entries') == v('filled_binding_entries') + v('reused_binding_entries'),
                        'write_prepare successful entries do not reconcile')
            if 'host_write_leaves_allocated' in c:
                require(v('denied_entries_initialized') == c['host_write_leaves_allocated'] * 1024,
                        'write_prepare leaf initialization mismatch')
        if group == 'reclaim':
            v = lambda k: c['host_reclaim_' + k]
            require(v('group_pages') == v('already_released_leases') + v('unique_leases') + v('shared_leases'),
                    'reclaim group totals do not reconcile')
            require(v('lease_remove_calls') == v('lease_drop_calls') == v('immutable_remove_calls')
                    and v('immutable_removed') <= v('immutable_remove_calls'), 'reclaim removal totals do not reconcile')
            require(v('state_remove_pages') == v('budget_return_pages') <= v('run_validate_pages')
                    <= v('run_find_pages') <= v('sort_pages') <= v('unique_leases'),
                    'reclaim release progress does not reconcile')
            for p in RECLAIM_PARTS:
                q = 'host_reclaim_' + p + '_'
                require(c[q+'calls'] > 0 or (c[q+'pages'] == 0 and c[q+'ns'] == 0),
                        'reclaim work without calls')
    if any(r['overflowed'] for r in rows):
        return None
    return {k: statistics.mean(r['counters'][k] for r in rows) for k in keys}


def hotspots_cost_split_lines(results, cohort_names=('cold', 'second', 'steady')):
    """Use the same breakdown as overview. Sparse samples do not estimate total phase time."""
    lines = ['', '## Write-directory preparation, reclamation and HostLoop jumps', '', *COST_SPLIT_NOTES]
    for group, labels, title in [('write_prepare', WRITE_PREPARE_LABELS, 'Write-directory workload'),
                                ('reclaim', RECLAIM_LABELS, 'Canonical close and reclamation workload'),
                                ('jump_control', JUMP_CONTROL_LABELS, 'HostLoop jump attempts')]:
        lines += ['', '### ' + title, '', '| Group/cell | Cohort | Metric / meaning | mean/tx |',
                  '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in cohort_names:
                c = cohorts[name].get(group + '_mean')
                if c is None:
                    lines.append(f'| {identity} | {name} | N/A | N/A |'); continue
                for key, label in labels.items():
                    lines.append(f'| {identity} | {name} | {key} / {label} | {c[key]:,.2f} |')
    lines += ['', '### Write-directory timings and reclamation samples', '',
              '| Group/cell | Cohort | Component | calls/tx | samples/tx | Coverage | ns/sample | Full inclusive ms/tx |',
              '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |']
    for identity, cohorts in results.items():
        for name in cohort_names:
            for group, parts in [('write_prepare', WRITE_PREPARE_PARTS), ('reclaim', {
                    'host_reclaim_' + p: (label, False) for p, label in RECLAIM_SAMPLES.items()})]:
                c = cohorts[name].get(group + '_mean')
                if c is None:
                    lines.append(f'| {identity} | {name} | {group} / N/A | N/A | N/A | N/A | N/A | N/A |'); continue
                for p, (label, full) in parts.items():
                    calls, n, ns = (c[p + '_' + suffix] for suffix in ('calls', 'samples', 'sample_ns'))
                    coverage = f'{n / calls * 100:.2f}%' if calls else 'N/A'
                    average = f'{ns / n:.2f}' if n else 'N/A'
                    total = f'{ns / 1e6:.6f}' if full else 'N/A (sparse samples)'
                    lines.append(f'| {identity} | {name} | {label} | {calls:.2f} | {n:.2f} | {coverage} | {average} | {total} |')
    lines += ['', '### Exclusive reclamation components', '',
              '| Group/cell | Cohort | Component | calls/tx | pages/tx | exclusive ms/tx |',
              '| --- | --- | --- | ---: | ---: | ---: |']
    for identity, cohorts in results.items():
        for name in cohort_names:
            c = cohorts[name].get('reclaim_mean')
            if c is None:
                lines.append(f'| {identity} | {name} | N/A | N/A | N/A | N/A |'); continue
            for part, label in RECLAIM_PARTS.items():
                p = 'host_reclaim_' + part + '_'
                lines.append(f'| {identity} | {name} | {label} | {c[p+"calls"]:.2f} | {c[p+"pages"]:.2f} | {c[p+"ns"]/1e6:.6f} |')
    lines += ['', 'For actual syscall count/time, see release_syscall in the mapping table. The enclosing wrapper already includes this work.']
    return lines


def hotspots_mapping_observations(rows):
    """Missing old counters or any overflow invalidates this detail, never substitute zero."""
    if not rows or any(row['overflowed'] or any(key not in row.get('counters', {})
                        for key in MAPPING_COST_COUNTERS) for row in rows):
        return None
    for row in rows:
        require(all(type(row['counters'][key]) is int and row['counters'][key] >= 0
                    for key in MAPPING_COST_COUNTERS), 'invalid mapping cost counter')
    return {key: sum(row['counters'][key] for row in rows) / len(rows)
            for key in MAPPING_COST_COUNTERS}


def hotspots_publication_observations(rows):
    """Missing/overflowed evidence is N/A, never zero or surviving-row means."""
    if any(row['overflowed'] or any(key not in row.get('counters', {})
                                   for key in PUBLICATION_COUNTERS) for row in rows):
        return None
    return {key: sum(row['counters'][key] for row in rows) / len(rows)
            for key in PUBLICATION_COUNTERS}


def hotspots_exclusive(row, service_ns):
    if row['overflowed']:
        return {'status': 'N/A_OVERFLOW', 'exclusive_ns': None}
    events = {event['id']: event for event in row['events']}
    require(len(events) == len(row['events']) and events, 'missing/duplicate span identity')
    roots, children = [], defaultdict(list)
    for event in events.values():
        require(type(event['start_ns']) is int and event['start_ns'] >= 0
                and type(event['elapsed_ns']) is int and event['elapsed_ns'] >= 0, 'invalid clock')
        parent = event['parent_id']
        if parent is None:
            roots.append(event)
        else:
            require(parent in events and parent != event['id'], 'missing/recursive parent')
            children[parent].append(event)
            seen = {event['id']}
            while parent is not None:
                require(parent in events and parent not in seen, 'cyclic/orphan span tree')
                seen.add(parent)
                parent = events[parent]['parent_id']
    require(len(roots) == 1 and roots[0]['phase'] == 'run_next', 'unexpected diagnostic root')
    root = roots[0]
    require(root['elapsed_ns'] <= service_ns, 'span exceeds native service window')
    totals = defaultdict(int)
    for event in events.values():
        end = event['start_ns'] + event['elapsed_ns']
        previous = event['start_ns']
        nested = sorted(children[event['id']], key=lambda child: child['start_ns'])
        for child in nested:
            child_end = child['start_ns'] + child['elapsed_ns']
            require(previous <= child['start_ns'] <= child_end <= end, 'overlapping/out-of-parent spans')
            previous = child_end
        amount = event['elapsed_ns'] - sum(child['elapsed_ns'] for child in nested)
        require(amount >= 0, 'negative exclusive time')
        totals[event['phase']] += amount
    require(sum(totals.values()) == root['elapsed_ns'], 'diagnostic tree does not reconcile')
    return {'status': 'RECORDED', 'exclusive_ns': dict(totals),
            'wrapper_residual_ns': service_ns - root['elapsed_ns'], 'service_ns': service_ns}


def hotspots_analyze_sequence(value):
    profile = value['mmu_profile']['transactions']
    native = value['transactions']
    require([p['transaction_id'] for p in profile] == [r['receipt']['transaction_id'] for r in native],
            'transaction identity mismatch')
    canonical_prepare_present = any(any(key.startswith(CANONICAL_PREPARE_PREFIX)
        for key in row.get('counters', {})) for row in profile)
    if canonical_prepare_present:
        require(all(all(key in row.get('counters', {}) for key in CANONICAL_PREPARE_COUNTERS)
                    for row in profile), 'incomplete canonical prepare counters across transactions')
    for group, keys in COST_SPLIT_GROUPS.items():
        if any(any(k in row.get('counters', {}) for k in keys) for row in profile):
            require(all(all(k in row.get('counters', {}) for k in keys) for row in profile),
                    'incomplete ' + group + ' counters across transactions')
    cohorts, raw_cohorts, transactions = defaultdict(list), defaultdict(list), defaultdict(list)
    for index, (row, tx) in enumerate(zip(profile, native)):
        name = 'deploy' if index == 0 else 'cold' if index == 1 else 'second' if index == 2 else 'warmup' if index == 3 else 'steady'
        cohorts[name].append(hotspots_exclusive(row, tx['service_end_ns'] - tx['service_start_ns']))
        raw_cohorts[name].append(row)
        transactions[name].append(tx)
    result = {}
    for name, rows in cohorts.items():
        if any(row['status'] != 'RECORDED' for row in rows):
            result[name] = {'status': 'N/A_OVERFLOW', 'planned_transactions': len(rows),
                            'exclusive_mean_ns': None}
            continue
        totals = defaultdict(int)
        for row in rows:
            for phase, ns in row['exclusive_ns'].items():
                totals[phase] += ns
        result[name] = {'status': 'RECORDED', 'planned_transactions': len(rows),
                        'exclusive_mean_ns': {phase: ns / len(rows) for phase, ns in totals.items()},
                        'wrapper_residual_mean_ns': sum(r['wrapper_residual_ns'] for r in rows) / len(rows)}
    for name, rows in raw_cohorts.items():
        for group, keys in COST_SPLIT_GROUPS.items():
            if any(any(k in row.get('counters', {}) for k in keys) for row in rows):
                result[name][group + '_mean'] = hotspots_cost_split_observations(rows, group)
        if value.get('configuration', {}).get('engine', {}).get('memory_backend') == 'software-mmu':
            result[name].update(hotspots_software_observations(rows, transactions[name]))
        result[name]['publication_counter_mean'] = hotspots_publication_observations(rows)
        if any('host_bb_kernel_loads' in row.get('counters', {}) for row in rows):
            result[name]['bb1_counter_mean'] = hotspots_bb1_observations(rows)
        if any('host_bb_lookup_samples' in row.get('counters', {}) for row in rows):
            result[name]['bb1_sample_mean'] = hotspots_bb1_samples(rows)
            result[name]['bb1_detail_mean'] = hotspots_bb1_details(rows)
            result[name]['kernel_access_mean'] = hotspots_kernel_access(rows)
        if any('host_scoped_shape_checks' in row.get('counters', {}) for row in rows):
            result[name]['scoped_shape_mean'] = hotspots_scoped_shape_observations(rows)
        if any('host_delta_plan_calls' in row.get('counters', {}) for row in rows):
            result[name]['delta_plan_mean'] = hotspots_delta_plan_observations(rows)
        if any(any(key in row.get('counters', {}) for key in CANDIDATE_PAGE_LABELS) for row in rows):
            result[name]['candidate_page_mean'] = hotspots_candidate_page_observations(rows)
        result[name]['mapping_cost_counter_mean'] = hotspots_mapping_observations(rows)
        if canonical_prepare_present:
            result[name]['canonical_prepare_mean'] = hotspots_canonical_prepare_observations(rows)
        if any(any(key in row.get('counters', {}) for key in MAINTENANCE_DEMAND_LABELS) for row in rows):
            result[name]['maintenance_demand_mean'] = hotspots_maintenance_demand_observations(rows)
        if any(any(key in row.get('counters', {}) for key in EXECUTION_DELTA_LABELS) for row in rows):
            result[name]['execution_delta_mean'] = hotspots_execution_delta_observations(rows)
        # Omit unmeasured breakdowns so historical hotspot reports remain reproducible offline.
        if any(any(key in row.get('counters', {}) for key in CANONICAL_DETAIL_COUNTERS) for row in rows):
            result[name]['canonical_close_detail_mean'] = hotspots_canonical_observations(rows)
        if any(any(key in row.get('counters', {}) for key in CANONICAL_BATCH_LABELS) for row in rows):
            result[name]['canonical_alias_batch_mean'] = hotspots_canonical_batches(rows)
        if any(any(key in row.get('counters', {}) for key in HOST_BOUNDARY_COUNTERS) for row in rows):
            result[name]['host_boundary_counter_mean'] = hotspots_host_boundary_observations(rows)
        if any('host_material_cache_hits' in row.get('counters', {}) for row in rows):
            result[name]['h4_material_counter_mean'] = hotspots_h4_observations(rows)
        if any(any(key in row.get('counters', {}) for key in H4_DETAIL_COUNTERS) for row in rows):
            result[name]['h4_cache_detail_mean'] = hotspots_h4_detail_observations(rows)
        if any(any(key in row.get('counters', {}) for key in H4_RETIRE_COUNTERS) for row in rows):
            result[name]['h4_cache_retire_mean'] = hotspots_h4_retire_observations(rows)
        if any(any(key in row.get('counters', {}) for key in H4_DIRECTORY_LABELS) for row in rows):
            result[name]['h4_directory_counter_mean'] = hotspots_h4_directory_observations(rows)
        if any('host_material_store_checks' in row.get('counters', {}) for row in rows):
            result[name]['h4_storage_counter_mean'] = hotspots_h4_storage_observations(rows)
        result[name]['maximum_recorded_events'] = max(len(row['events']) for row in rows)
        result[name]['event_capacities'] = sorted({row['event_capacity'] for row in rows
                                                  if 'event_capacity' in row})
    return result


def hotspots_main(argv=None):
    parser = argparse.ArgumentParser(prog="host_mmu_p.py p1 hotspots", description=HOTSPOTS_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args(argv)
    folder = args.directory.resolve()
    report = read(folder / 'report.json')
    require(report['semantic_gate'] == 'PASS', 'diagnostics require validated business/route evidence')
    results, hashes = {}, {}
    for identity, capture in report['diagnostics'].items():
        path = Path(capture['sample']) / 'sequence.json'
        digest = sha(path.read_bytes())
        require(digest == capture['files']['sequence.json'], 'raw diagnostic changed')
        results[identity] = hotspots_analyze_sequence(read(path))
        hashes[identity] = digest
    output = {'schema': 'txplane.host-mmu.p1-diagnostic-exclusive.v1',
              'scope': 'diagnostic only; instrumented service spans; no performance admission or release TPS inference',
              'analysis_sha256': sha(Path(__file__).read_bytes()), 'raw_sha256': hashes, 'cases': results}
    write_json(folder / 'hotspots.json', output)
    lines = ['# P1 diagnostic exclusive spans', '', output['scope'], '',
             'Direct child intervals are subtracted only after checking the complete tree and clock containment.',
             'An overflow makes the entire affected cohort N/A; surviving transactions are not substituted.', '',
             '| Group/cell | Cohort | Status | Largest exclusive mean spans (ms per transaction) |',
             '| --- | --- | --- | --- |']
    for identity, cohorts in results.items():
        for name in ('cold', 'second', 'steady'):
            row = cohorts[name]
            largest = ('N/A' if row['exclusive_mean_ns'] is None else ', '.join(
                f'{phase}={ns / 1e6:.4f}' for phase, ns in sorted(row['exclusive_mean_ns'].items(), key=lambda x: -x[1])[:5]))
            lines.append(f"| {identity} | {name} | {row['status']} | {largest} |")
    software = {key: value for key, value in results.items() if key.split(':')[0] in ('S', 'D-S')}
    if software:
        lines += ['', '## Software backend translation and maintenance time', '', *SOFTWARE_NOTES, '',
                  '| Group/cell | Cohort | Function / meaning | ms/tx | calls/tx | ns/call |',
                  '| --- | --- | --- | ---: | ---: | ---: |']
        for identity, cohorts in software.items():
            for name in ('cold', 'second', 'steady'):
                for row in software_cost_table(cohorts[name]):
                    lines.append('| ' + ' | '.join([identity, name, *[v.replace('\n', ' / ') for v in row]]) + ' |')
        lines += ['', '## Software translation cache and workload', '',
                  '| Group/cell | Cohort | Metric / meaning | Mean/tx or hit rate |', '| --- | --- | --- | ---: |']
        for identity, cohorts in software.items():
            for name in ('cold', 'second', 'steady'):
                for row in software_counter_table(cohorts[name]):
                    lines.append('| ' + ' | '.join([identity, name, *[v.replace('\n', ' / ') for v in row]]) + ' |')
    # Show Host-specific tables only for applicable backends. Zero Host counts do not measure software maintenance
    # cost.
    results = {key: value for key, value in results.items() if key not in software}
    if not results:
        (folder / 'hotspots.md').write_text('\n'.join(lines) + '\n')
        print(folder / 'hotspots.md')
        return
    lines += hotspots_canonical_prepare_lines(results)
    lines += hotspots_cost_split_lines(results)
    if any('bb1_counter_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## BB1 KERNEL memory access and guard paths', '',
                  'Counts per transaction include failed attempts. BB1 classifies after Gas charging; scoped records before credential checks.',
                  'Guard counts cover direct non-prepared entries. USER prepared and F-window scope access bypass the guard row.',
                  'TLS/scope checks cover all generic scalar paths. They cannot be attributed entirely to KERNEL and do not measure time.',
                  'A miss can prefill several instructions that then hit. hits/(hits+misses) does not measure a conventional cache hit rate here.', '',
                  '| Group/cell | Cohort | Metric / meaning | mean/tx |', '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                counters = cohorts[name].get('bb1_counter_mean')
                for key, label in BB1_COUNTER_LABELS.items():
                    value = 'N/A' if counters is None else f'{counters[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} | {value} |')
    if any('bb1_sample_mean' in r for cohorts in results.values() for r in cohorts.values()):
        lines += ['', '## Sparse samples of the BB1 loop', '',
            'Older builds sampled outer lookups, block credentials and cold fill every 512 calls, and cached instructions every 4,096 calls.',
            'Builds with host_bb_profile_runs rotate the selected instruction position every 512 blocks and stagger block-entry credential samples. Short blocks missing that position count as missed samples.',
            'In newer builds, lookup samples outer queries and cold_fill samples cold fills. These populations cannot be compared directly by ns/sample.',
            'Segment boundaries are sampled separately once every 512 transitions (see segment open/close). Some SYSTEM, fault and final exits are outside this sample.',
            'ns/sample includes instrumentation. Parent and child intervals overlap. Zero samples yield N/A. Do not extrapolate total time.', '',
            '| Group/cell | Cohort | Sampled component | samples/tx | ns/sample |',
            '| --- | --- | --- | ---: | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                c = cohorts[name].get('bb1_sample_mean')
                for kind, label in BB1_SAMPLE_LABELS.items():
                    count = None if c is None else c['host_bb_' + kind + '_samples']
                    ns = 'N/A' if not count else f'{c["host_bb_" + kind + "_sample_ns"] / count:.2f}'
                    lines.append(f'| {identity} | {name} | {kind} / {label} | {count if count is not None else "N/A"} | {ns} |')
        lines += ['', '| Group/cell | Cohort | Workload | mean/tx |', '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                c = cohorts[name].get('bb1_sample_mean')
                for key, label in BB1_WORK_LABELS.items():
                    lines.append(f'| {identity} | {name} | {key} / {label} | {c[key] if c is not None else "N/A"} |')
    if any('bb1_detail_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += hotspots_bb1_detail_lines(results)
        lines += hotspots_kernel_access_lines(results)
    if any('scoped_shape_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## Scoped access: fixed-width checks', '',
                  'Logical checks per transaction. Passing a shape check does not establish permission or a successful read/write.',
                  'VM/PC credentials, mapping leases, controlled access and post-write evidence still apply. Missing data or overflow yields N/A.', '',
                  '| Group/cell | Cohort | Metric / meaning | mean/tx |', '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                counters = cohorts[name].get('scoped_shape_mean')
                for key, label in SCOPED_SHAPE_LABELS.items():
                    value = 'N/A' if counters is None else f'{counters[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} | {value} |')
    if any('delta_plan_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## Mapping delta-plan lookups', '',
                  'Means per transaction for complete equal-length window plans only. Timing includes lookups, update generation and sorting within preparation.',
                  'Comparisons count actual key comparisons, not syscalls. Missing fields/overflow show N/A. Measure release performance separately without instrumentation.', '',
                  '| Group/cell | Cohort | Metric / meaning | mean/tx |', '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                counters = cohorts[name].get('delta_plan_mean')
                for key, label in DELTA_PLAN_LABELS.items():
                    value = 'N/A' if counters is None else f'{counters[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} | {value} |')
    if any('candidate_page_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## Page resolution and reuse within one candidate', '',
                  'Means per transaction. Full resolution verifies page relationships and permissions. Reuse requires exclusive access to the same candidate table.',
                  'Mappings and write directories still consume all required pages. The original projection/publication pages-scanned counters do not decrease as a result.',
                  'These counts are separate from publication or syscall counts. Lease, evidence binding and publication generation checks still apply.',
                  'Missing fields or overflow yield N/A. Measure gains in separate, uninstrumented release comparisons.', '',
                  '| Group/cell | Cohort | Metric / meaning | mean/tx |', '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                counters = cohorts[name].get('candidate_page_mean')
                for key, label in CANDIDATE_PAGE_LABELS.items():
                    value = 'N/A' if counters is None else f'{counters[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} | {value} |')
    lines += ['', '## Host publication detail', '',
              'Per-transaction means from detached diagnostics. Preparation excludes its snapshot child here; '
              'these are exclusive spans, not production timing. Missing/overflowed evidence remains N/A.', '',
              '| Group/cell | Cohort | Prepare / snapshot / projection ms | Publications | Pages scanned | Directories / leaves / bindings | Candidate resident / written / new | Max events / capacity |',
              '| --- | --- | --- | --- | --- | --- | --- | --- |']
    for identity, cohorts in results.items():
        for name in ('cold', 'second', 'steady'):
            row = cohorts[name]
            counters, spans = row['publication_counter_mean'], row['exclusive_mean_ns']
            capacity = ','.join(map(str, row['event_capacities'])) or 'unknown'
            events = f"{row['maximum_recorded_events']} / {capacity}"
            if counters is None or spans is None:
                values = 'N/A | N/A | N/A | N/A | N/A'
            else:
                times = ' / '.join(f'{spans.get(phase, 0) / 1e6:.4f}' for phase in (
                    'host_publication_prepare', 'host_publication_snapshot', 'host_projection_prepare'))
                allocations = ' / '.join(f'{counters[key]:.1f}' for key in (
                    'host_write_directories_allocated', 'host_write_leaves_allocated', 'host_evidence_bindings'))
                pages = ' / '.join(f'{counters[key]:.1f}' for key in (
                    'host_candidate_resident_pages', 'host_candidate_written_pages', 'host_candidate_new_pages'))
                values = (f"{times} | {counters['host_publications_prepared']:.1f} | "
                          f"{counters['host_publication_pages_scanned']:.1f} | {allocations} | {pages}")
            lines.append(f'| {identity} | {name} | {values} | {events} |')
    lines += ['', '## Window revocation, close and mapping preparation', '',
              'Diagnostic means per transaction. cost subtracts nested cost components but overlaps the Phase timeline. Do not add them.',
              'walk includes traversal, checks, locks, ownership accounting and unlisted overhead. allocate_copy includes container allocation, reference copying and accounting.',
              'materialize_copy counts only iovec metadata allocation. Page payloads use the existing pwritev path without an extra full-page copy.',
              'syscall includes system calls and their return checks. It does not isolate kernel time. Counts and page totals include failed attempts and retries.',
              'reserve/restore/unmap count virtual page spans. revoke_walk counts actual aliases to revoke. Overlapping operations cannot be summed as unique physical pages.',
              'Missing historical counters and overflow yield N/A. Diagnostic times include instrumentation.', '',
              '| Group/cell | Cohort | Operation | ms/tx | calls/tx | pages/tx |',
              '| --- | --- | --- | --- | --- | --- |']
    for identity, cohorts in results.items():
        for name in ('cold', 'second', 'steady'):
            costs = cohorts[name]['mapping_cost_counter_mean']
            if costs is None:
                lines.append(f'| {identity} | {name} | N/A | N/A | N/A | N/A |')
                continue
            for kind in MAPPING_COST_KINDS:
                prefix = 'host_cost_' + kind
                lines.append(f"| {identity} | {name} | {kind} | {costs[prefix + '_ns']/1e6:.4f} | "
                             f"{costs[prefix + '_calls']:.1f} | {costs[prefix + '_pages']:.1f} |")
    lines += ['', '| Group/cell | Cohort | Reuse/work counter | mean/tx |', '| --- | --- | --- | --- |']
    for identity, cohorts in results.items():
        for name in ('cold', 'second', 'steady'):
            costs = cohorts[name]['mapping_cost_counter_mean']
            if costs is not None:
                for key in MAPPING_REUSE_COUNTERS:
                    lines.append(f'| {identity} | {name} | {key} | {costs[key]:.1f} |')
    if any('canonical_close_detail_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## Canonical close breakdown', '',
                  'Components subtract nested detail and system interface time but are included in canonical_close_walk. Do not add parent and child times.',
                  'Older lease_scan includes selection, grouping and sorting. lease_release excludes separate syscalls. With host_reclaim_* present, both report residual cost. Lease state reuse removes the former released-set bookkeeping.',
                  'alias_detach includes lookup, locking, identity checks, alias/budget accounting and record deletion without per-page timestamps.',
                  'Lock attempts cover alias removal only. They exclude internal page release and budget locks. Pages count cumulative work.', '',
                  '| Group/cell | Cohort | Component | ms/tx | calls/tx | pages/tx |', '| --- | --- | --- | --- | --- | --- |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                detail = cohorts[name].get('canonical_close_detail_mean')
                for kind, label in CANONICAL_DETAIL_LABELS.items():
                    prefix = 'host_canonical_' + kind
                    values = 'N/A | N/A | N/A' if detail is None else (
                        f"{detail[prefix + '_ns']/1e6:.4f} | {detail[prefix + '_calls']:.1f} | {detail[prefix + '_pages']:.1f}")
                    lines.append(f'| {identity} | {name} | {kind} / {label} | {values} |')
                locks = 'N/A' if detail is None else f"{detail['host_canonical_alias_lock_acquisitions']:.1f}"
                lines.append(f'| {identity} | {name} | Alias lock attempts/tx | — | {locks} | — |')
                batch = cohorts[name].get('canonical_alias_batch_mean')
                for key, label in CANONICAL_BATCH_LABELS.items():
                    value = 'N/A' if batch is None else f'{batch[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} (/tx) | — | {value} | — |')
    if any('host_boundary_counter_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## HostLoop segment open/close samples', '',
                  'Sample one in every 512 transitions. samples/tx counts samples; host_segments counts actual segments.',
                  'ns/sample = total sampled ns / sample count. Zero samples yield N/A. Failed attempts are included. Do not multiply by all segments.',
                  'Components overlap scope_open/segment_close. Installation also includes signal preparation and lease acquisition. Probe overhead prevents additive attribution.',
                  'segment_accounting isolates deferred instruction accounting previously outside segment_close. It covers sampled transitions only.',
                  'lease_release covers the read-barrier Drop body. Later Arc destruction is outside it. segment_close provides the enclosing release sample.', '',
                  '| Group/cell | Cohort | Sampled component / meaning | samples/tx | ns/sample |',
                  '| --- | --- | --- | --- | --- |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                detail = cohorts[name].get('host_boundary_counter_mean')
                for kind, label in HOST_BOUNDARY_LABELS.items():
                    prefix = 'host_loop_' + kind
                    count = None if detail is None else detail[prefix + '_samples']
                    ns = 'N/A' if not count else f"{detail[prefix + '_sample_ns']/count:.2f}"
                    samples = 'N/A' if count is None else f'{count:g}'
                    lines.append(f'| {identity} | {name} | {kind} / {label} | {samples} | {ns} |')
    if any('h4_material_counter_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## H4 immutable material reuse within one engine', '',
                  'Means per transaction. A hit avoids the bootstrap Box copy and memfd initialization write for that page. Mapping and authorization are rebuilt.',
                  'Cache only immutable material with the exact SharedPage identity. Private/frozen pages retain their handoff and restore protocol.',
                  'Limits: 2,048 pages and 8 stores per engine; 8,192 pages and 64 stores per process. Import normally when the budget is exhausted.',
                  'replaced counts the previous directory size, including retained entries. It does not count deletions or physical evictions. returned requires all old aliases to be closed.', '',
                  '| Group/cell | Cohort | Metric / meaning | mean/tx |', '| --- | --- | --- | --- |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                counters = cohorts[name].get('h4_material_counter_mean')
                for key, label in H4_COUNTER_LABELS.items():
                    value = 'N/A' if counters is None else f'{counters[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} | {value} |')
    if any('h4_cache_detail_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## H4 cache maintenance breakdown', '',
                  'Diagnostic means per transaction overlap factory/cleanup. Do not add them again or extrapolate release gains.',
                  'Component times exclude separately recorded nested cost/detail work and include probe overhead. Lookups are timed individually without per-page events.',
                  'calls counts attempts. pages counts input pages for lookup, directory candidates or planned returns. These can exceed successful hits or returns.',
                  'checked counts actual page checks. locks counts successful page-table lock acquisitions. Failure may leave fewer pages checked than planned.', '',
                  'retire releases the previous directory after the current lease is acquired. Compare retire and stage together against the former directory maintenance cost. Missing fields in older builds show N/A.', '',
                  '| Group/cell | Cohort | Component / meaning | calls/tx | pages/tx | ms/tx | locks/tx | checked/tx |',
                  '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                detail = cohorts[name].get('h4_cache_detail_mean')
                for kind, label in H4_DETAIL_LABELS.items():
                    prefix = 'host_material_cache_' + kind
                    values = ['N/A'] * 5
                    if detail is not None:
                        values[:3] = [f"{detail[prefix + '_calls']:.1f}",
                                      f"{detail[prefix + '_pages']:.1f}", f"{detail[prefix + '_ns']/1e6:.6f}"]
                        if kind == 'close':
                            values[3:] = [f"{detail[prefix + '_lock_acquisitions']:.1f}",
                                          f"{detail[prefix + '_checked_pages']:.1f}"]
                    lines.append(f'| {identity} | {name} | {kind} / {label} | ' + ' | '.join(values) + ' |')
                if 'h4_cache_retire_mean' in cohorts[name]:
                    retired = cohorts[name]['h4_cache_retire_mean']
                    values = ['N/A'] * 3 if retired is None else [
                        f"{retired['host_material_cache_retire_calls']:.1f}",
                        f"{retired['host_material_cache_retire_pages']:.1f}",
                        f"{retired['host_material_cache_retire_ns']/1e6:.6f}"]
                    lines.append(f'| {identity} | {name} | retire / early release of previous directory | ' + ' | '.join(values) + ' | N/A | N/A |')
    if any('h4_directory_counter_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## H4 directory updates and budget operations', '',
                  'Diagnostic means per transaction. Zero retained means no original node survived. Whole-directory retention requires matching material, leases and page positions.',
                  'Retained + new = current staged entries; retained + removed = previous entries; whole-directory retentions + rebuilds = directory updates.',
                  'Budget requests count attempts including failures. Operations span the full cache lifecycle, including discards, so they need not match directory creation/removal counts.',
                  'This table explains stage workload. See directory update in the cache maintenance breakdown for timing. Less work alone does not establish a release speedup.', '',
                  '| Group/cell | Cohort | Metric / meaning | mean/tx |', '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                counters = cohorts[name].get('h4_directory_counter_mean')
                for key, label in H4_DIRECTORY_LABELS.items():
                    value = 'N/A' if counters is None else f'{counters[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} | {value} |')
    if any('h4_storage_counter_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## H4 storage reuse rejections and mapping runs', '',
                  'Diagnostic means per transaction. Each storage check records one final outcome. active/empty include normal active transactions and cold starts.',
                  'Maintenance runs = nonempty batches + virtual page gaps + store crossings + same-store offset gaps. Each run maps with one fd syscall.',
                  'Full execution windows exclude incremental alias updates. Other mappings = all fd map attempts minus successful maintenance and full execution runs. They include incremental mappings and failures.',
                  'Mapping counts cover all phases and overlap the factory subset. They exclude empty address reservations and PROT_NONE restores.', '',
                  '| Group/cell | Cohort | Metric / meaning | mean/tx |', '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                counters = cohorts[name].get('h4_storage_counter_mean')
                for key, label in dict(H4_STORAGE_LABELS, other_map_syscall_calls='Other fd mapping calls (including delta and failures)').items():
                    value = 'N/A' if counters is None else f'{counters[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} | {value} |')
    if any('maintenance_demand_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## On-demand maintenance mappings', '',
                  'Changes only internal canonical maintenance aliases. Guest D/F windows use the existing permissions and publication protocol.',
                  'A deferral may still require a mapping. Assess savings using before/after maintenance pages, canonical_close_walk pages and uninstrumented timing. Missing history shows N/A.', '',
                  '| Group/cell | Cohort | Metric / meaning | mean/tx |', '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                counters = cohorts[name].get('maintenance_demand_mean')
                for key, label in MAINTENANCE_DEMAND_LABELS.items():
                    value = 'N/A' if counters is None else f'{counters[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} | {value} |')
    if any('execution_delta_mean' in row for cohorts in results.values() for row in cohorts.values()):
        lines += ['', '## Incremental execution alias coalescing', '',
                  'Diagnostic means per transaction. One run is one successful syscall. Pages measure work; runs measure coalesced syscalls.',
                  'Restores are a subset of restore_syscall and installs of map_syscall. Do not add these to the totals.',
                  'Revocation cannot cross publications, windows or unchanged pages. Installation also requires matching permissions and contiguous backing. Missing fields show N/A.', '',
                  '| Group/cell | Cohort | Metric / meaning | mean/tx |', '| --- | --- | --- | ---: |']
        for identity, cohorts in results.items():
            for name in ('cold', 'second', 'steady'):
                counters = cohorts[name].get('execution_delta_mean')
                for key, label in EXECUTION_DELTA_LABELS.items():
                    value = 'N/A' if counters is None else f'{counters[key]:.1f}'
                    lines.append(f'| {identity} | {name} | {key} / {label} | {value} |')
    (folder / 'hotspots.md').write_text('\n'.join(lines) + '\n')
    print(folder / 'hotspots.md')


NOISE_HELP = """Rank existing A/A pairs by variation and inspect process-wide environment observations for noisy samples.
Usage from the repository root:
    python3 -B scripts/diagnostics/host_mmu_p.py p1 noise <p1-or-p2-measurement-directory>
Input must contain aa-*-pairs.json. Outputs: noise.md and noise.json. Collect with
--host-observations to see context switches and related counters; otherwise they show N/A. Directories from
mmu_aa_check.py use a different round-* format and are not accepted.
This tool does not resample, exclude samples or change acceptance. Process-wide rusage cannot attribute
a stall to one transaction. Validate evidence with the matching measure/report command before analyzing noise.
Check usage: python3 -B scripts/diagnostics/host_mmu_p.py p1 noise --help. See noise.md for actual results.
"""


# P1 noise analysis describes existing paired A/A variation and environment observations without resampling or
# changing thresholds.
def noise_read(path):
    return json.loads(path.read_text())


def noise_analyze(folder):
    result = []
    for path in sorted(folder.glob('aa-*-pairs.json')):
        for pair in noise_read(path):
            a, b = pair['A'], pair['B']
            for cohort in ('cold', 'second', 'steady'):
                left, right = [statistics.mean(x['cohorts'][cohort]['service_ns']) for x in (a, b)]
                observations = {}
                for arm, capture in (('A', a), ('B', b)):
                    observation = Path(capture['sample']) / 'host-observation.json'
                    observations[arm] = noise_read(observation) if observation.exists() else None
                result.append({'comparison_file': path.name, 'pair': pair['pair'], 'cohort': cohort,
                    'A_ms': left / 1e6, 'B_ms': right / 1e6,
                    'noise_percent': abs(left - right) / ((left + right) / 2) * 100,
                    'host_observations': observations})
    return {'scope': 'diagnostic description only; process resource deltas do not identify '
                     'the cause of individual transaction stalls; no gate changes or exclusions',
            'pairs': sorted(result, key=lambda row: -row['noise_percent'])}


def noise_main(argv=None):
    parser = argparse.ArgumentParser(prog="host_mmu_p.py p1 noise", description=NOISE_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args(argv)
    result = noise_analyze(args.directory)
    (args.directory / 'noise.json').write_text(json.dumps(result, indent=2) + '\n')
    lines = ['# A/A diagnostic observations', '', result['scope'], '',
             '| Comparison | Pair (zero based) | Cohort | A ms | B ms | Noise % | A/B involuntary switches |',
             '| --- | --- | --- | --- | --- | --- | --- |']
    for row in result['pairs']:
        switches = [str(x['child_usage_delta']['ru_nivcsw']) if x else 'N/A'
                    for x in row['host_observations'].values()]
        lines.append(f"| {row['comparison_file']} | {row['pair']} | {row['cohort']} | "
                     f"{row['A_ms']:.4f} | {row['B_ms']:.4f} | {row['noise_percent']:.3f} | "
                     f"{' / '.join(switches)} |")
    (args.directory / 'noise.md').write_text('\n'.join(lines) + '\n')
    print(args.directory / 'noise.md')


VERIFY_HELP = """Run isolation anchors, software cache negative cases, BB1 KERNEL guard tests and backend identity checks for S/H only.
Usage from the repository root:
    python3 -B scripts/diagnostics/host_mmu_p.py p1 verify --directory target/p1-verify-new
Select a new --directory. Build S/H independently from the current working tree and run selected
tests serially. See tests.json, inventory.log, test-*.log and the backend identity logs.
H library tests enable mmu-flow-profile and omit test-support to exercise the actual BB1 cache path and counters.
Verify LOAD/STORE widths, sign extension, Gas, VM/PC rejection, permission failures, write evidence and reclamation. D is excluded.
PASS covers this targeted suite only. Full P2 coverage, T1–T10 and performance acceptance are separate.
No P0 ancestry requirement or product algorithm changes. To test case selection:
    python3 -B scripts/tests/test_host_mmu_p.py p1
"""


BB1_KERNEL_TESTS = (
    'cached_decode_preserves_word_based_gas_prices',
    'bb1_static_classification_preserves_illegal_encoding_and_gas_order',
    'host_decode_cache_is_keyed_by_pc_and_complete_publication_identity',
    'bb1_kernel_scalar_widths_preserve_values_gas_and_scope_routing',
    'bb1_kernel_denied_store_and_misaligned_load_preserve_state',
    'scoped_data_guard_rejects_foreign_vm_and_pc_without_fallback',
    'scoped_kernel_store_commits_evidence_only_after_success',
    'cold_bound_fault_context_preserves_width_kind_pc_and_evidence',
    'cold_bound_unexpected_store_success_quarantines_without_evidence',
    'host_default_block_path_prefills_a_cold_straight_line_block',
    'host_loop_flow_profile_reports_bound_scalar_routing',
)


# P1 targeted validation runs S/H only. List the compiled tests and match each name exactly. Missing and ignored
# tests both fail.
def verify_main(argv=None):
    parser = argparse.ArgumentParser(prog="host_mmu_p.py p1 verify", description=VERIFY_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--directory', type=Path, help='New output directory; by default archive by Shanghai date under target/Txplane-perf-record/')
    args = parser.parse_args(argv)
    args.directory = args.directory or performance_output(ROOT, 'mmu-verify')
    out = args.directory.resolve()
    out.mkdir(parents=True, exist_ok=False)
    import json
    contract = json.loads(P0_CONTRACT.read_text())
    env = {k: v for k, v in os.environ.items() if not k.startswith(('TXPLANE_', 'RISCV_ITEXT_'))}
    env['RUST_TEST_THREADS'] = '1'
    result = {'status': 'RUNNING', 'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
              'scope': 'S/H only: software protection and BB1 KERNEL guard; no dual-capability tests',
              'groups': list(ACTIVE_CONFIGS), 'builds': {}}
    try:
        for config in ACTIVE_CONFIGS:
            folder = out / config
            folder.mkdir()
            anchors = list(contract['tests'][config])
            build = dict(contract['builds'][config])
            if config == 'S':
                anchors += ['software_translation_cache_revalidates_after_permission_revoke',
                            'software_write_permit_cache_revalidates_after_evidence_mode_change']
            else:
                anchors += BB1_KERNEL_TESTS
                build['feature'] += ',mmu-flow-profile'
            print('Verify', config, len(anchors), 'exact anchors', flush=True)
            result['builds'][config] = p0_verify_cases(folder, folder / 'target', build, anchors, env)
            result['builds'][config]['test_features'] = build['feature']
            command = ['cargo', 'test', '--offline', '--locked', '-p', 'riscv32_vm', '--no-default-features',
                       '--features', contract['builds'][config]['feature'], '--target-dir', str(folder / 'target'),
                       '--test', 'host_mmu_p0_identity', '--', '--nocapture', '--test-threads=1']
            for group, spec in contract['groups'].items():
                if group not in ACTIVE_CONFIGS or spec['build'] != config:
                    continue
                log = p0_run(command, env=env | {'TXPLANE_MEMORY_BACKEND': spec['backend']}, log=folder / f'{group}.log')
                p0_require('1 passed; 0 failed; 0 ignored;' in log, 'backend admission did not run')
            write_json(out / 'tests.json', result)
        result['status'] = 'PASS'
    except Exception as error:
        result.update(status='FAIL', error=str(error))
        raise
    finally:
        write_json(out / 'tests.json', result)


# P0: isolation contract and selected tests.
P0_ROOT = Path(__file__).resolve().parents[2]


P0_CONTRACT = P0_ROOT / "scripts/diagnostics/host-mmu-p0-contract.json"


def p0_require(ok, message):
    if not ok:
        raise ValueError(message)


def p0_digest(data):
    return hashlib.sha256(data).hexdigest()


def p0_write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def p0_run(command, *, env=None, log=None):
    env = configured_environment(P0_ROOT, command, env)
    result = subprocess.run(command, cwd=P0_ROOT, env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if log:
        log.write_text(result.stdout)
    p0_require(result.returncode == 0,
            f"command failed ({result.returncode}): {command}; evidence: {log}\n{result.stdout[-2000:]}")
    return result.stdout


def p0_parse_tree(value):
    features = {}
    for line in value.splitlines():
        if "|" not in line:
            continue
        package, selected = line.split("|", 1)
        name = package.split()[0]
        if name not in ("txplane-chain", "riscv32_vm", "txplane_abi"):
            continue
        selected = selected.removesuffix(" (*)")
        resolved = sorted(filter(None, selected.split(",")))
        p0_require(name not in features or features[name] == resolved,
                f"conflicting resolved features for {name}")
        features[name] = resolved
    return features


def p0_check_features(features, build):
    p0_require(set(features) == {"txplane-chain", "riscv32_vm", "txplane_abi"},
            "missing Chain/VM/ABI feature evidence")
    for name, expected in build["resolved_features"].items():
        p0_require(set(features[name]) == set(expected), f"unexpected {name} features: {features[name]}")
    p0_require("host-cost-observation" not in features["txplane_abi"], "ABI observation pollution")


def p0_select_tests(inventory, anchors):
    names = [line[:-6] for line in inventory.splitlines() if line.endswith(": test")]
    selected = []
    for anchor in anchors:
        matches = [name for name in names if name.split("::")[-1] == anchor]
        p0_require(len(matches) == 1, f"anchor must match exactly one compiled test: {anchor}: {matches}")
        selected.append(matches[0])
    return selected


def p0_source_identity(contract):
    head = p0_run(["git", "rev-parse", "HEAD"]).strip()
    for key in ("baseline_commit", "implementation_start_commit"):
        p0_run(["git", "merge-base", "--is-ancestor", contract[key], head])
    paths = p0_run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]).split("\0")
    files = {}
    for name in sorted(set(filter(None, paths))):
        path = P0_ROOT / name
        if path.is_symlink():
            files[name] = {"symlink": os.readlink(path)}
        elif path.is_file():
            files[name] = p0_digest(path.read_bytes())
        elif not path.exists():
            files[name] = None
    return {"head": head, "status": p0_run(["git", "status", "--short"]),
            "files_sha256": p0_digest(json.dumps(files, sort_keys=True).encode()), "files": files}


def p0_frozen_boundaries(contract):
    result = {}
    for name, functions in contract["frozen_boundaries"].items():
        current = (P0_ROOT / name).read_bytes()
        for function in functions:
            p0_require(re.search(rb"\bfn\s+" + function.encode() + rb"\b", current),
                    f"frozen function missing: {name}::{function}")
        baseline = p0_run(["git", "show", contract["baseline_commit"] + ":" + name]).encode()
        start = p0_run(["git", "show", contract["implementation_start_commit"] + ":" + name]).encode()
        result[name] = {"functions": functions, "baseline_sha256": p0_digest(baseline),
                        "implementation_start_sha256": p0_digest(start), "current_sha256": p0_digest(current),
                        "changed_since_baseline": baseline != current,
                        "changed_since_implementation_start": start != current,
                        "scope": "function review boundary; file hash is not a function equivalence proof"}
    return result


def p0_verify_cases(folder, target, build, anchors, env):
    command = ["cargo", "test", "--offline", "--locked", "--no-default-features",
               "--features", build["feature"], "-p", "riscv32_vm", "--target-dir", str(target), "--lib"]
    inventory = p0_run(command + ["--", "--list"], env=env, log=folder / "inventory.log")
    selected = p0_select_tests(inventory, anchors)
    p0_write_json(folder / "selected-tests.json", selected)
    for index, name in enumerate(selected):
        log = folder / f"test-{index:02d}.log"
        value = p0_run(command + [name, "--", "--exact", "--test-threads=1"], env=env, log=log)
        p0_require("test result: ok. 1 passed; 0 failed; 0 ignored;" in value,
                f"test did not execute exactly one non-ignored case: {log}")
    return {"status": "PASS", "selected": selected, "profile": "debug"}


def p0_build_runner(folder, target, build, profile, env):
    command = ["cargo", "build", "--offline", "--locked", "--no-default-features", "--features",
               build["feature"], "-p", "txplane-chain", "--target-dir", str(target),
               "--bin", "txplane-contract-runner", "--message-format=json-render-diagnostics"]
    if profile == "release":
        command.append("--release")
    env = configured_environment(P0_ROOT, command, env)
    log = folder / "cargo-build.jsonl"
    with log.open("w") as output, (folder / "build.stderr.log").open("w") as errors:
        result = subprocess.run(command, cwd=P0_ROOT, env=env, stdout=output, stderr=errors)
    p0_require(result.returncode == 0, f"build failed: {folder / 'build.stderr.log'}")
    features, executable = {}, None
    for line in log.read_text().splitlines():
        item = json.loads(line)
        if item.get("reason") != "compiler-artifact":
            continue
        name = item["target"]["name"]
        if name in ("txplane_chain", "riscv32_vm", "txplane_abi"):
            key = "txplane-chain" if name == "txplane_chain" else name
            p0_require(key not in features or features[key] == item["features"], "conflicting build features")
            features[key] = item["features"]
        if name == "txplane-contract-runner" and item.get("executable"):
            executable = Path(item["executable"])
    p0_check_features(features, build)
    p0_require(executable is not None and executable.is_relative_to(target), "wrong or missing build artifact")
    artifact = folder / "txplane-contract-runner"
    shutil.copy2(executable, artifact)
    capabilities = json.loads(p0_run([str(artifact), "--workload-sequence", "--capabilities"],
                                  env=env, log=folder / "capabilities.json"))
    config = capabilities["configuration"]
    p0_require(config["engine"]["memory_backend"] == build["default_backend"], "compiled default mismatch")
    p0_require(config["probe_policy"] == "production-no-observers" and
            config["observer_build"] == {"chain": False, "vm": False, "host_cost": False},
            "runner contains observers")
    return {"status": "PASS", "profile": profile, "command": command, "resolved_features": features,
            "artifact": str(artifact), "sha256": p0_digest(artifact.read_bytes()),
            "cargo_messages_sha256": p0_digest(log.read_bytes()), "capabilities": capabilities}


def p0_main(argv=None):
    parser = argparse.ArgumentParser(prog="host_mmu_p.py p0", description="P0: build isolation, test inventory and backend identity checks")
    parser.add_argument("--baseline", required=True, help="baseline revision for the boundary comparison")
    parser.add_argument("--implementation-start", required=True, help="revision where the implementation work started")
    parser.add_argument("--out", type=Path, required=True, help="new evidence directory; never overwritten")
    parser.add_argument("--verify", action="store_true", help="run compiled inventories and admission probes")
    parser.add_argument("--build", action="store_true", help="build independent uninstrumented Chain runners")
    profile_argument = parser.add_argument("--profile", choices=("debug", "release"), help="runner profile only")
    args = parser.parse_args(argv)
    if args.profile is None:
        from configured_build import configured_profile
        args.profile = configured_profile(profile_argument.choices, "build.host_profile")
    for key in os.environ:
        p0_require(not (key in {"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER",
                             "RUSTC_WORKSPACE_WRAPPER", "RUSTUP_TOOLCHAIN", "RUSTC", "CARGO_TARGET_DIR"}
                     or key.startswith(("CARGO_PROFILE_", "CARGO_TARGET_"))
                     or key.startswith("CARGO_BUILD_") and key != "CARGO_BUILD_JOBS"),
                f"unset build override for reproducible evidence: {key}")
    contract = json.loads(P0_CONTRACT.read_text())
    for key, ref in (("baseline_commit", args.baseline), ("implementation_start_commit", args.implementation_start)):
        contract[key] = p0_run(["git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"]).strip()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = {k: v for k, v in os.environ.items() if not k.startswith("TXPLANE_")}
    env["RUST_TEST_THREADS"] = "1"
    report = {"schema": "txplane.host-mmu.p0-evidence.v1", "status": "RUNNING",
              "contract": contract, "source": p0_source_identity(contract),
              "toolchain": p0_run(["rustc", "-vV"]), "cargo": p0_run(["cargo", "--version"]).strip(),
              "frozen_boundaries": p0_frozen_boundaries(contract), "builds": {}, "groups": {},
              "p1_transaction_routing": "PENDING", "p1_performance": "PENDING"}
    manifest = out / "manifest.json"
    p0_write_json(manifest, report)
    try:
        for name, build in contract["builds"].items():
            print(f"P0 {name}: resolving features" + (", compiling and verifying" if args.verify else ""), flush=True)
            folder = out / name
            folder.mkdir()
            target = folder / "target"
            tree = p0_run(["cargo", "tree", "--offline", "--locked", "-p", "txplane-chain",
                        "--no-default-features", "--features", build["feature"], "--edges", "normal,build",
                        "--prefix", "none", "--format", "{p}|{f}"], env=env, log=folder / "features.log")
            features = p0_parse_tree(tree)
            p0_check_features(features, build)
            record = report["builds"][name] = {"resolved_features": features, "policy_expected": build["policy"],
                                                "tests": "PENDING", "artifact": "PENDING"}
            p0_write_json(manifest, report)
            if args.verify:
                record["tests"] = p0_verify_cases(folder, target, build, contract["tests"][name], env)
                for group, spec in contract["groups"].items():
                    if spec["build"] != name:
                        continue
                    command = ["cargo", "test", "--offline", "--locked", "-p", "riscv32_vm",
                               "--no-default-features", "--features", build["feature"], "--target-dir", str(target),
                               "--test", "host_mmu_p0_identity", "--", "--nocapture", "--test-threads=1"]
                    value = p0_run(command, env=env | {"TXPLANE_MEMORY_BACKEND": spec["backend"]},
                                log=folder / f"{group}-identity.log")
                    expected = f"P0_BACKEND_IDENTITY policy={build['policy']} requested={spec['backend']} constructed={spec['backend']}"
                    p0_require(expected in value and "1 passed; 0 failed; 0 ignored;" in value, "backend identity mismatch")
                    report["groups"][group] = {**spec, "admission": "PASS", "evidence": expected,
                                                "actual_transaction_backend": "PENDING", "fallback_count": None,
                                                "actual_transaction_loop": "PENDING"}
            if args.build:
                print(f"P0 {name}: building {args.profile} runner", flush=True)
                record["artifact"] = p0_build_runner(folder, target, build, args.profile, env)
            p0_write_json(manifest, report)
        p0_require(p0_source_identity(contract) == report["source"], "source changed during evidence collection")
        report["status"] = "PASS" if args.verify and args.build else "PARTIAL"
    except Exception as error:
        report["status"] = "FAIL"
        report["error"] = str(error)
        raise
    finally:
        p0_write_json(manifest, report)
    print(f"P0 status={report['status']} manifest={manifest}")


# P1: shared measurement protocol and report.
FORMAL_CELLS = ('minimal', 'compute-10000', 'memory-4-permuted-increment')


PENDING_PANELS = ('material-switch', 'authorization-change', 'reentry', 'failure-recovery', 'eviction')


LOOPS = {'software-mmu': 'reference-with-step-quiet', 'host-mmu': 'host-bounded-segment'}


def input_hash(request):
    value = deepcopy(request)
    for key in ('sequence_id', 'repetition'):
        value.pop(key, None)
    for key in ('logical_sequence_id', 'attempt_id'):
        value['execution'].pop(key, None)
    return sha(encoded(value))


def files_hashes(folder):
    return {str(p.relative_to(folder)): sha(p.read_bytes()) for p in sorted(folder.rglob('*')) if p.is_file()}


def profile(value, backend):
    rows = value['mmu_profile']['transactions']
    require([r['transaction_id'] for r in rows] == [r['receipt']['transaction_id'] for r in value['transactions']],
            'profile transaction identity mismatch')
    counters, phases, peaks = defaultdict(int), defaultdict(int), defaultdict(int)
    for row in rows:
        for key, amount in row['counters'].items():
            counters[key] += amount
        for event in row['events']:
            phases[event['phase']] += event['elapsed_ns']
        for field in ('host_resources_after', 'host_resource_process_peaks'):
            usage = row.get(field, {})
            require('error' not in usage, 'resource observation failed')
            for key, amount in usage.items():
                peaks[key] = max(peaks[key], amount)
    if backend == 'software-mmu':
        require(not any(v for k, v in counters.items() if k.startswith('host_')), 'software executed Host work')
        require(not any(peaks.values()), 'software created Host resources')
    else:
        require(counters['host_retired_steps'] > 0 and peaks['windows'] > 0, 'missing actual Host execution/resource evidence')
    overflowed = any(r['overflowed'] for r in rows)
    return {'status': 'PARTIAL_OVERFLOW' if overflowed else 'RECORDED', 'counters': dict(counters),
            'resource_peaks': dict(peaks), 'overflowed': overflowed,
            'inclusive_phase_ns': dict(sorted(phases.items(), key=lambda item: -item[1])),
            'interpretation': 'diagnostic inclusive spans may nest; never sum them or extrapolate release TPS'}


def capture(quick, case, guest, driver, group, folder, cpu, timeout, repetition=0, host_observations=False,
            kernel_symbols=None):
    config, backend = GROUPS[group]
    diagnostic = driver['diagnostic']
    require(kernel_symbols is None or case['batch'] != 't6',
            'T6 requests do not support Guest symbol diagnostics. Remove --kernel-symbols to retain MMU phase timing.')
    folder.mkdir(parents=True)
    require(sha(Path(driver['path']).read_bytes()) == driver['driver_sha256'], 'driver changed')
    build_check_features(driver['features'], config, diagnostic)
    bundle = Path(guest['bundles'][case['batch']]['path'])
    record = request_build_record(guest, case, driver, group)
    request, selected, cell = quick.make_request(case, bundle, record, repetition, folder.name, diagnostic)
    if kernel_symbols is not None:
        require(diagnostic, 'Kernel instruction attribution requires a separate diagnostic executable')
        require(sha(Path(kernel_symbols['path']).read_bytes()) == kernel_symbols['sha256'],
                'Frozen Kernel symbol file has changed')
        # The VM compares the symbol ELF with the running Kernel segment by segment, including PT_LOAD contents and
        # layout. Enable the existing observer here. Instruction counts do not measure elapsed time.
        request['execution']['configuration']['e06_diagnostics'] = {
            'host_path': 'sha256-v1', 'kernel_symbols': dict(kernel_symbols)}
    write_json(folder / 'request.json', request)
    mode = 't6' if case['batch'] == 't6' else 'workload'
    argv = ['taskset', '--cpu-list', str(cpu), driver['path'], f'--{mode}-sequence',
            str(folder / 'request.json'), str(folder / 'sequence.json')]
    command = {'argv': argv, 'driver_sha256': driver['driver_sha256'],
                'source_sha256': driver['source_sha256'], 'diagnostic': diagnostic, 'group': group,
                'environment_override': {'TXPLANE_MEMORY_BACKEND': backend}}
    write_json(folder / 'command.json', command)
    if host_observations:
        host_before, usage_before = environment_snapshot(cpu), environment_child_usage()
    with (folder / 'stdout.log').open('w') as stdout, (folder / 'stderr.log').open('w') as stderr:
        result = subprocess.run(argv, cwd=ROOT,
            env=execution_environment() | {'TXPLANE_MEMORY_BACKEND': backend},
            stdout=stdout, stderr=stderr, timeout=timeout)
    if host_observations:
        write_json(folder / 'host-observation.json', environment_observation(
            host_before, environment_snapshot(cpu), usage_before, environment_child_usage()))
    command['returncode'] = result.returncode
    write_json(folder / 'command.json', command)
    require(result.returncode == 0, f'driver exit {result.returncode}: {folder}')
    value = read(folder / 'sequence.json')
    validate(quick, case, bundle, selected, cell, value, request, driver)
    semantic = sha(encoded(quick.comparable_business(case, value)))
    result = {'status': 'PASS', 'sample': str(folder), 'process_instance_id': value['process_instance_id'],
              'driver_sha256': driver['driver_sha256'], 'group': group, 'loop': LOOPS[backend],
              'semantic_sha256': semantic, 'input_sha256': input_hash(request), 'cohorts': cohorts(value),
              'deploy_service_ns': value['transactions'][0]['service_end_ns'] - value['transactions'][0]['service_start_ns']}
    if diagnostic:
        result['profile'] = profile(value, backend)
    result['files'] = files_hashes(folder)
    write_json(folder / 'capture.json', result)
    return result


def request_build_record(guests, case, driver, group):
    """Select backend features from the actual executable. Preserve the Guest build manifest.

    Guest artifacts can be shared across H/S. Their producer's host_build does not identify the current driver.
    Verify Cargo features as well as the memory_backend label to establish backend identity.
    """
    config, backend = GROUPS[group]
    build_check_features(driver['features'], config, driver['diagnostic'])
    return {**guests['bundles'][case['batch']]['record'], 'memory_backend': backend,
            'host_build': {'features': list(driver['features']['txplane_chain'])},
            'driver_sha256': driver['driver_sha256'],
            'survey_fib': guests['fib'], 'survey_loop': LOOPS[backend]}


def validate(quick, case, bundle, selected, cell, value, request, driver):
    if driver['diagnostic']:
        check_diagnostic_loop(value, request['execution']['configuration']['engine']['interpreter_loop'])
    else:
        check_unobserved_sequence(value)
        require('mmu_profile' not in value, 'diagnostics contaminated production timing')
    if case['batch'] == 't6':
        from measurement import validate_sequence
        validate_sequence(value, roles=['deploy'] + ['measure'] * quick.CALLS,
                          driver_sha256=driver['driver_sha256'], entry_id=request['entry_id'], request=request)
        quick.verify_t6(cell, value, selected['expected'], observed=driver['diagnostic'])
    else:
        from workload_protocol import validate_sequence
        validate_sequence(value, request, driver['driver_sha256'])
        if driver['diagnostic']:
            quick.verify_diagnostic(case, selected, cell, value, read(bundle / 'handoff/manifest.json'))


def assert_inputs(guests, drivers):
    for item in guests['bundles'].values():
        for name, digest in item['frozen_guest_files'].items():
            require(sha((Path(item['path']) / name).read_bytes()) == digest, 'frozen Guest changed')
    require(sha(Path(guests['fib']['bpa']).read_bytes()) == guests['fib']['bpa_sha256'], 'Fib changed')
    for arm in drivers.values():
        for d in arm.values():
            require(sha(Path(d['path']).read_bytes()) == d['driver_sha256'], 'frozen driver changed')


@contextmanager
def compiler_idle(wait=False):
    path = ROOT / 'target/acceptance-build-cache/compiler.lock'
    path.parent.mkdir(parents=True, exist_ok=True)
    require(not path.is_symlink(), 'compiler lock cannot be a symlink')
    with path.open('a') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            raise ValueError('acceptance build/test is active; finish it before measuring') from None
        yield


def verify_build_evidence(root, drivers):
    sources = read(root / 'sources.json')
    for source in sources.values():
        for name, digest in source['source_files'].items():
            require(sha((Path(source['path']) / name).read_bytes()) == digest, 'frozen build source changed')
        require(sha(encoded(source['source_files'])) == source['source_sha256'], 'source digest mismatch')
    for arm, configurations in drivers.items():
        for config, driver in configurations.items():
            require(driver['source_sha256'] == sources['B1' if arm == 'diagnostic' else arm]['source_sha256'],
                    'wrong source for build arm')
            messages = Path(driver['path']).parent / 'cargo.jsonl'
            require(sha(messages.read_bytes()) == driver['cargo_messages_sha256'], 'Cargo evidence changed')
            features = {}
            for line in messages.read_text().splitlines():
                item = json.loads(line)
                if item.get('reason') == 'compiler-artifact' and item['target']['name'] in driver['features']:
                    features[item['target']['name']] = item['features']
            require(features == driver['features'], 'feature labels differ from Cargo evidence')
            build_check_features(features, config, arm == 'diagnostic')
            require(driver['build_environment'] == {'CARGO_PROFILE_RELEASE_LTO': 'true',
                    'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1'}, 'wrong release profile')


def safe_capture(*args, **kwargs):
    try:
        return capture(*args, **kwargs)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        return {'status': 'FAIL', 'error': str(error)}


def measure(args):
    groups = args.groups.split(',')
    require(len(set(groups)) == len(groups) and set(groups) <= set(ACTIVE_CONFIGS),
            'new measurements support only S/H, without duplicate groups')
    root = args.directory.resolve()
    output = root / args.run
    output.mkdir()  # A failed or interrupted run is immutable; choose a new run name.
    quick = build_survey_module()
    guests, drivers = read(root / 'guests.json'), read(root / 'builds.json')
    cases = quick.cases()
    if args.cells:
        names = args.cells.split(',')
        require(set(names) <= {c['id'] for c in cases}, 'unknown cell')
        cases = [c for c in cases if c['id'] in names]
    require(args.pairs >= POLICY['minimum_independent_sequences'], 'P1 requires at least seven pairs')
    require(args.cpu in os.sched_getaffinity(0), 'CPU outside process affinity')
    frequency = environment_frequency_policy(args.cpu)
    if args.require_controlled_frequency:
        require(environment_controlled_frequency(frequency) and all(
                    environment_controlled_frequency(p) for p in environment_snapshot(args.cpu)['sibling_policies'].values()),
                'frequency policy is not fixed with boost disabled; configure the host explicitly before retrying')
    metadata = {'frequency_policy': frequency, 'host_observations': args.host_observations,
                'require_controlled_frequency': args.require_controlled_frequency, 'schema': 'txplane.host-mmu.p1-run.v1', 'status': 'RUNNING', 'policy': POLICY,
                'groups': groups, 'cases': cases, 'pairs': args.pairs, 'cpu': args.cpu,
                'topology': topology(args.cpu), 'phase': args.phase, 'builds': drivers,
                'source_inventory_sha256': sha((root / 'sources.json').read_bytes()),
                'guests_inventory_sha256': sha((root / 'guests.json').read_bytes()),
                'toolchains_sha256': sha((root / 'toolchains.json').read_bytes()),
                'tools': {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in
                    [Path(__file__), *sorted(SUPPORT.glob('*.py')),
                     ROOT / 'scripts/quick-perf.py', ROOT / 'scripts/performance/quick_perf_driver.py']},
                'clock': 'native monotonic run_next service window; build, JSON and diagnostics excluded',
                'cohort_definition': 'cold=call1; second=call2; steady=calls4-8; call3 warmup; deploy separate',
                'limitations': ['OS cache not flushed', 'external workloads not isolated',
                    'eviction/material-switch/reentry/recovery performance panel pending',
                    'eight calls per process: p95/p99 ineligible']}
    write_json(output / 'run.json', metadata)
    diagnostics, survey, comparisons = {}, [], []
    print('Waiting for exclusive measurement/acceptance compiler leases' if args.wait_for_builds else 'Check measurement leases', flush=True)
    with exclusive(), compiler_idle(args.wait_for_builds):
        verify_build_evidence(root, drivers)
        assert_inputs(guests, drivers)
        metadata['host_before'] = snapshot(args.cpu)
        write_json(output / 'run.json', metadata)
        for group in groups:
            config = GROUPS[group][0]
            for case in cases:
                key = group + ':' + case['id']
                print('Diagnostic', key, flush=True)
                diagnostics[key] = safe_capture(quick, case, guests, drivers['diagnostic'][config], group,
                    output / 'diagnostic' / group / case['id'], args.cpu, args.timeout, host_observations=args.host_observations)
                write_json(output / 'diagnostics.json', diagnostics)
        if args.phase in ('all', 'survey'):
            for case in cases:
                for group in groups:
                    print('Survey', group, case['id'], flush=True)
                    config = GROUPS[group][0]
                    sample = safe_capture(quick, case, guests, drivers['B1'][config], group,
                        output / 'survey' / group / case['id'], args.cpu, args.timeout, host_observations=args.host_observations)
                    oracle = diagnostics[group + ':' + case['id']]
                    if oracle['status'] != 'PASS' or sample.get('semantic_sha256') != oracle.get('semantic_sha256'):
                        sample.update(status='FAIL', error='missing/different independent diagnostic business oracle')
                    survey.append({'group': group, 'case_id': case['id'], **sample})
                    write_json(output / 'survey.json', survey)
        if args.phase in ('all', 'paired'):
            for group in groups:
                config = GROUPS[group][0]
                for case in [c for c in cases if c['id'] in FORMAL_CELLS]:
                    aa = None
                    for comparison in ('aa', 'ab'):
                        pairs = []
                        for index in range(args.pairs):
                            pair = {'pair': index, 'order': ['A', 'B'] if index % 2 == 0 else ['B', 'A']}
                            for arm in pair['order']:
                                source = 'B0' if comparison == 'ab' and arm == 'A' else 'B1'
                                print(comparison.upper(), group, case['id'], index + 1, arm, source, flush=True)
                                item = safe_capture(quick, case, guests, drivers[source][config], group,
                                    output / comparison / group / case['id'] / str(index) / arm,
                                    args.cpu, args.timeout, index, host_observations=args.host_observations)
                                oracle = diagnostics[group + ':' + case['id']]
                                if oracle['status'] != 'PASS' or item.get('semantic_sha256') != oracle.get('semantic_sha256'):
                                    item.update(status='FAIL', error='missing/different independent diagnostic business oracle')
                                pair[arm] = item
                            pairs.append(pair)
                            write_json(output / f'{comparison}-{group}-{case["id"]}-pairs.json', pairs)
                        try:
                            result = analyze(pairs, args.pairs, comparison, aa=aa)
                        except (ValueError, KeyError) as error:
                            result = {'status': 'FAIL', 'comparison': comparison, 'error': str(error)}
                        if comparison == 'aa':
                            aa = result
                        comparisons.append({'group': group, 'case_id': case['id'], **result})
                        write_json(output / 'comparisons.json', comparisons)
        assert_inputs(guests, drivers)
        metadata['host_after'] = snapshot(args.cpu)
    metadata['status'] = 'CAPTURED'
    write_json(output / 'run.json', metadata)
    return report(output)


def report(output):
    """Recompute from checked raw captures; cached metrics are never trusted."""
    metadata = read(output / 'run.json')
    require(metadata['status'] == 'CAPTURED', 'incomplete capture schedule')
    require(metadata['policy'] == POLICY, 'changed frozen policy')
    root = output.parent
    require(sha((root / 'sources.json').read_bytes()) == metadata['source_inventory_sha256'], 'source inventory changed')
    require(sha((root / 'guests.json').read_bytes()) == metadata['guests_inventory_sha256'], 'Guest inventory changed')
    verify_build_evidence(root, metadata['builds'])
    assert_inputs(read(root / 'guests.json'), metadata['builds'])
    require(sha((root / 'toolchains.json').read_bytes()) == metadata['toolchains_sha256'], 'toolchain inventory changed')
    for name, digest in metadata['tools'].items():
        require(sha((ROOT / name).read_bytes()) == digest, 'analysis tool changed since capture')
    quick = build_survey_module()
    guests = read(root / 'guests.json')
    checked = {}
    process_ids = set()
    for capture_file in output.rglob('capture.json'):
        item = read(capture_file)
        folder = capture_file.parent
        require(item['sample'] == str(folder), 'capture path changed')
        require(item['files'] == {k: v for k, v in files_hashes(folder).items() if k != 'capture.json'}, 'raw capture changed')
        value, request, command = (read(folder / name) for name in ('sequence.json', 'request.json', 'command.json'))
        case = next(c for c in metadata['cases'] if c['id'] == request['cell_id'])
        group = item['group']
        config, backend = GROUPS[group]
        relative = folder.relative_to(output).parts
        require(relative[1:3] == (group, case['id']), 'capture belongs to a different group/cell')
        require(request['repetition'] == (int(relative[3]) if relative[0] in ('aa', 'ab') else 0), 'wrong scheduled repetition')
        diagnostic = relative[0] == 'diagnostic'
        source = 'diagnostic' if diagnostic else ('B0' if relative[0] == 'ab' and relative[-1] == 'A' else 'B1')
        driver = metadata['builds'][source][config]
        build_check_features(driver['features'], config, diagnostic)
        require(driver['diagnostic'] == diagnostic and item['driver_sha256'] == driver['driver_sha256'], 'wrong build arm')
        bundle = Path(guests['bundles'][case['batch']]['path'])
        record = request_build_record(guests, case, driver, group)
        expected_request, selected, cell = quick.make_request(case, bundle, record, request['repetition'], folder.name, diagnostic)
        require(request == expected_request, 'request differs from frozen Guest recipe')
        mode = 't6' if case['batch'] == 't6' else 'workload'
        require(command == {'argv': ['taskset', '--cpu-list', str(metadata['cpu']), driver['path'],
                f'--{mode}-sequence', str(folder / 'request.json'), str(folder / 'sequence.json')],
                'driver_sha256': driver['driver_sha256'], 'source_sha256': driver['source_sha256'],
                'diagnostic': diagnostic, 'group': group, 'environment_override': {'TXPLANE_MEMORY_BACKEND': backend},
                'returncode': 0}, 'command/build/backend drift')
        validate(quick, case, bundle, selected, cell, value, request, driver)
        require(item['semantic_sha256'] == sha(encoded(quick.comparable_business(case, value))), 'semantic summary mismatch')
        require(item['cohorts'] == cohorts(value) and item['input_sha256'] == input_hash(request)
                and item['process_instance_id'] == value['process_instance_id'] and item['loop'] == LOOPS[backend],
                'capture summary mismatch')
        if diagnostic:
            require(item['profile'] == profile(value, backend), 'profile summary mismatch')
        require(item['process_instance_id'] not in process_ids, 'process reused across captures/comparisons')
        process_ids.add(item['process_instance_id'])
        checked[str(folder)] = item
    diagnostics = read(output / 'diagnostics.json')
    survey = read(output / 'survey.json') if (output / 'survey.json').exists() else []
    for item in diagnostics.values():
        if item['status'] == 'PASS':
            require(checked.get(item['sample']) == item, 'diagnostic record differs from raw capture')
    for item in survey:
        if item['status'] == 'PASS':
            require(checked.get(item['sample']) == {k: v for k, v in item.items() if k != 'case_id'}, 'survey record differs from raw capture')
            require(item['semantic_sha256'] == diagnostics[item['group'] + ':' + item['case_id']]['semantic_sha256'], 'survey oracle mismatch')
    rows = []
    for group in metadata['groups']:
        for case in metadata['cases']:
            aa = None
            for comparison in ('aa', 'ab'):
                path = output / f'{comparison}-{group}-{case["id"]}-pairs.json'
                if not path.exists():
                    if metadata['phase'] != 'survey' and case['id'] in FORMAL_CELLS:
                        rows.append({'group': group, 'case_id': case['id'], 'comparison': comparison,
                                     'status': 'FAIL', 'error': 'missing planned comparison'})
                    continue
                pairs = read(path)
                try:
                    for pair in pairs:
                        for arm in ('A', 'B'):
                            item = pair[arm]
                            require(item['status'] == 'PASS', 'failed capture')
                            native = checked.get(item['sample'])
                            require(item == native, 'pair summary differs from raw capture')
                            oracle = diagnostics[group + ':' + case['id']]
                            require(oracle['status'] == 'PASS' and item['semantic_sha256'] == oracle['semantic_sha256'],
                                    'independent oracle mismatch')
                    result = analyze(pairs, metadata['pairs'], comparison, aa=aa)
                except (ValueError, KeyError, OSError) as error:
                    result = {'comparison': comparison, 'status': 'FAIL', 'error': str(error)}
                if comparison == 'aa':
                    aa = result
                rows.append({'group': group, 'case_id': case['id'], **result})
    expected = len(metadata['groups']) * len(metadata['cases'])
    expected_keys = {g + ':' + c['id'] for g in metadata['groups'] for c in metadata['cases']}
    survey_keys = {s['group'] + ':' + s['case_id'] for s in survey}
    semantic_pass = (set(diagnostics) == expected_keys and all(x['status'] == 'PASS' for x in diagnostics.values())
                     and (metadata['phase'] == 'paired' or (len(survey) == expected and survey_keys == expected_keys and all(x['status'] == 'PASS' for x in survey))))
    if metadata.get('require_controlled_frequency'):
        require(environment_controlled_frequency(metadata['frequency_policy']), 'uncontrolled initial frequency')
        for item in checked.values():
            observation = read(Path(item['sample']) / 'host-observation.json')
            for point in ('before', 'after'):
                actual = observation[point]['frequency_policy']
                require(environment_controlled_frequency(actual) and all(
                    environment_controlled_frequency(p) for p in observation[point]['sibling_policies'].values()),
                    'frequency controls changed during capture')
                require(all(actual[k] == metadata['frequency_policy'][k] for k in (
                    'scaling_min_freq', 'scaling_max_freq', 'scaling_governor', 'boost', 'intel_no_turbo')),
                    'frequency policy drift')
    paired_count = 2 * len(metadata['groups']) * len([c for c in metadata['cases'] if c['id'] in FORMAL_CELLS])
    complete = metadata['phase'] != 'survey' and len(rows) == paired_count and paired_count > 0
    status = ('FAIL' if not semantic_pass or any(r['status'] == 'FAIL' for r in rows)
              else 'PASS' if complete and all(r['status'] == 'PASS' for r in rows) else 'INCONCLUSIVE')
    result = {'schema': 'txplane.host-mmu.p1-report.v1', 'status': status, 'semantic_gate': 'PASS' if semantic_pass else 'FAIL',
              'scope': 'selected groups/cells only; not full P1 exit approval',
              'coverage': {name: {'status': 'PENDING', 'reason': 'independent uninstrumented performance panel not implemented'}
                           for name in PENDING_PANELS},
              'comparisons': rows,
              'host_observation_files': [str(Path(item['sample']) / 'host-observation.json')
                                         for item in checked.values()
                                         if 'host-observation.json' in item['files']],
              'diagnostics': diagnostics, 'survey': survey, 'limitations': metadata['limitations'],
              'tails': 'N/A unless the per-comparison independent sample/stability requirements pass'}
    write_json(output / 'report.json', result)
    markdown_report(output, result)
    print('P1', status, 'semantic', result['semantic_gate'], str(output / 'report.json'), flush=True)
    return result


def markdown_report(output, result):
    lines = ['# Host-MMU P1 recorded baseline', '',
             f"Selected-scope status: **{result['status']}**; semantic gate: **{result['semantic_gate']}**.", '',
             'This is not full P1 exit approval. Raw input, build and protocol checks are in report.json.', '',
             '| Group | Cell | Comparison | Status | Maximum A/A envelope (%) |',
             '| --- | --- | --- | --- | --- |']
    for row in result['comparisons']:
        noise = max((r.get('aa_noise_envelope_percent', r['noise_envelope_percent'])
                     for r in row.get('strata', [])), default=None)
        shown = 'N/A' if noise is None else f'{noise:.3f}'
        lines.append(f"| {row['group']} | {row['case_id']} | {row['comparison']} | {row['status']} | {shown} |")
    lines += ['', '## Uninstrumented survey', '', 'One independent eight-call sequence per cell/group; descriptive only.', '',
              '| Group | Cell | Status | Cold ms | Second ms | Steady mean ms | Steady TPS |',
              '| --- | --- | --- | --- | --- | --- | --- |']
    for row in result['survey']:
        if row['status'] == 'PASS':
            c = row['cohorts']
            vals = [sum(c[n]['service_ns']) / len(c[n]['service_ns']) / 1e6 for n in ('cold', 'second', 'steady')]
            measures = ' | '.join(f'{v:.4f}' for v in vals) + f" | {c['steady']['tps']:.2f}"
        else:
            measures = 'N/A | N/A | N/A | N/A'
        lines.append(f"| {row['group']} | {row['case_id']} | {row['status']} | {measures} |")
    lines += ['', '## Detached diagnostics', '',
              'Cumulative inclusive spans may overlap. No percentages or release TPS are inferred from them.', '',
              '| Group/cell | Coverage | Five largest inclusive spans (ms) |', '| --- | --- | --- |']
    resource = defaultdict(lambda: defaultdict(int))
    for key, row in result['diagnostics'].items():
        if row['status'] != 'PASS':
            lines.append(f"| {key} | FAIL | {row.get('error')} |")
            continue
        prof = row['profile']
        # JSON canonicalization sorts keys, so sort numerically again when replaying.
        largest = ', '.join(f'{k}={v / 1e6:.3f}' for k, v in sorted(prof['inclusive_phase_ns'].items(), key=lambda x: -x[1])[:5])
        lines.append(f"| {key} | {prof['status']} | {largest} |")
        for name, amount in prof['resource_peaks'].items():
            group = key.split(':')[0]
            resource[group][name] = max(resource[group][name], amount)
    lines += ['', 'Maximum observed diagnostic process resources across cells:', '',
              '| Group | Reserved bytes | Windows | Stores | Pages | Aliases |', '| --- | --- | --- | --- | --- | --- |']
    for group, usage in sorted(resource.items()):
        lines.append('| ' + group + ' | ' + ' | '.join(str(usage.get(k, 0)) for k in
                     ('reserved_bytes', 'windows', 'stores', 'pages', 'aliases')) + ' |')
    lines += ['', '## Pending performance coverage', '',
              '| Panel | Status |', '| --- | --- |']
    lines += [f"| {name} | {row['status']} |" for name, row in result['coverage'].items()]
    lines += ['', '## Limits', '', *['- ' + v for v in result['limitations']], '',
              '- p95/p99: N/A for the current short sequences. Full thresholds remain enforced.', '']
    (output / 'summary.md').write_text('\n'.join(lines))


def p1_core_main(argv=None):
    parser = argparse.ArgumentParser(prog="host_mmu_p.py p1", description="P1: S/H measurement and offline reports")
    sub = parser.add_subparsers(dest='command', required=True)
    run = sub.add_parser('measure')
    run.add_argument('--directory', type=Path, required=True)
    run.add_argument('--run', default='run-' + str(time.time_ns()))
    run.add_argument('--phase', choices=('all', 'survey', 'paired'), default='all')
    run.add_argument('--cpu', type=int, required=True)
    run.add_argument('--groups', type=fixed_backend_groups, default=','.join(ACTIVE_CONFIGS), help='S and H only (default S,H)')
    run.add_argument('--cells')
    run.add_argument('--pairs', type=int, default=7)
    run.add_argument('--timeout', type=int, default=180)
    run.add_argument('--host-observations', action='store_true', help='record per-process resource usage and CPU/sibling snapshots outside transaction windows')
    run.add_argument('--require-controlled-frequency', action='store_true', help='require fixed frequency bounds and boost disabled; implies host observations; does not isolate CPUs')
    run.add_argument('--wait-for-builds', action='store_true', help='queue behind the acceptance compiler lease')
    recalc = sub.add_parser('report')
    recalc.add_argument('directory', type=Path)
    args = parser.parse_args(argv)
    if args.command == 'measure' and args.require_controlled_frequency:
        args.host_observations = True
    result = measure(args) if args.command == 'measure' else report(args.directory.resolve())
    return 1 if result['status'] == 'FAIL' else 0


# Build only the selected Guest group and retain a separate uninstrumented executable. This diagnostic skips A/A
# runs and CPU tuning.
DIAGNOSE_HELP = """Prepare contracts and the Kernel for selected cases, build a fixed-backend MMU diagnostic executable for --backend S/H,
and run diagnostic and separate uninstrumented measurements. Outputs: summary.md, report.json, hotspots.md/json and overview.png/svg/md.
Example from the repository root:
  target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 diagnose \\
    --case d1-separate-c8-b4 --cpu 10 --directory target/mmu-d1-diagnose-01
  target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 diagnose --backend S \\
    --case fib-10 --cpu 10 --directory target/mmu-soft-fib-diagnose-01
Default H (Host-only); S selects Software-only. Use a new directory for each backend.
S charts show software_loop, translation timings and cache counters. Host-only mapping and publication counters do not apply.
Repeat --case for multiple scenarios, use --list to list them, or --rebuild to create fresh Guest build records.
--kernel-symbols <unstripped-kernel-elf> For non-T6 cases only (e.g. fib-10). Symbols must match the running Kernel's PT_LOAD contents.
This option adds Guest lifecycle instruction and LOAD/STORE counts, not phase times. Enable it only in the diagnostic driver and keep timing independent.
T6 d1/d2 cannot use --kernel-symbols until the T6 request protocol supports it. Guest function and lifecycle instruction attribution show N/A.
d1/d2 still report overall lifecycle times. An unattributed Guest phase is not a measured zero.
New H hotspots.md / overview.md report factory/loop/other candidate lease construction and sparse acquire/insert samples. Missing history shows N/A. Do not extrapolate total time.
Validate/reuse the contract build cache against current source by default. Build each diagnostic driver independently.
Default per scenario: one diagnostic and three uninstrumented timing runs. Use uninstrumented runs for product timing.
Use a new output directory. Failure preserves logs and exits nonzero. Partial samples cannot establish a pass.
This command diagnoses the current version only. It does not produce a before baseline, run full functional acceptance or perform A/A calibration.
"""


def diagnose_environment():
    """Use the same Python/LLVM helpers as the recorded Guest build recipe."""
    os.environ['PATH'] = str(Path(sys.executable).parent) + os.pathsep + os.environ['PATH']
    if not shutil.which('llvm-nm') and not shutil.which('riscv32-unknown-elf-nm'):
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        channel = tomllib.loads((ROOT / 'kernel/rust-toolchain.toml').read_text())['toolchain']['channel']
        sysroot = Path(subprocess.check_output(
            ['rustup', 'run', channel, 'rustc', '--print', 'sysroot'], text=True).strip())
        llvm = next(iter(sysroot.glob('lib/rustlib/*/bin/llvm-nm')), None)
        require(llvm is not None, 'Kernel layout check requires llvm-tools-preview for its pinned toolchain')
        os.environ['PATH'] = str(llvm.parent) + os.pathsep + os.environ['PATH']


def diagnose_builds(quick, cases, output, rebuild, group='H', cargo_target=None):
    """Reuse admitted Guest/product builders; never reuse their non-flow diagnostic driver."""
    diagnose_environment()
    require(group in ACTIVE_CONFIGS, 'diagnose only supports S/H')
    backend = GROUPS[group][1]
    before = source_files()
    write_json(output / 'source-files.json', before)
    bundles, records, identity = quick.prepare_builds(cases, rebuild, False, backend)
    guests = {'bundles': {}, 'fib': {}}
    for batch, bundle in bundles.items():
        record = records[batch]
        guests['bundles'][batch] = {
            'path': str(bundle), 'record': record,
            'frozen_guest_files': {name: digest for name, digest in record['files'].items()
                                   if name.startswith('handoff/')}}
        if 'survey_fib' in record:
            guests['fib'] = record['survey_fib']
    write_json(output / 'guests.json', guests)
    original = next(iter(records.values()))['timing_driver']
    build_check_features(original['resolved_features'], group, False)
    # Copy the admitted binary so subsequent Cargo builds cannot replace it.
    folder = output / 'builds' / group
    folder.mkdir(parents=True)
    shutil.copy2(original['path'], folder / 'driver')
    product = {**original, 'path': str(folder / 'driver'), 'original_path': original['path'],
               'source_sha256': identity, 'features': original['resolved_features'], 'diagnostic': False}
    require(sha((folder / 'driver').read_bytes()) == product['driver_sha256'], 'timing copy changed')
    write_json(folder / 'build.json', product)
    write_json(output / 'builds.json', {'product': product})
    print(f'Build {group} ({backend}) MMU flow diagnostic driver…', flush=True)
    with exclusive():
        diagnostic = build_driver(output / 'builds', {'path': str(ROOT), 'source_sha256': identity}, group, True,
                                  **({'cargo_target': cargo_target} if cargo_target is not None else {}))
    require(source_files() == before, 'source changed while preparing diagnostic/product builds')
    drivers = {'product': product, 'diagnostic': diagnostic}
    write_json(output / 'builds.json', drivers)
    return guests, drivers


def diagnose_inputs(guests, drivers, group='H'):
    """The selected panel may have no Fib; verify only the admitted inputs it uses."""
    for bundle in guests['bundles'].values():
        for name, digest in bundle['frozen_guest_files'].items():
            require(sha((Path(bundle['path']) / name).read_bytes()) == digest, 'frozen Guest changed')
    if guests['fib']:
        require(sha(Path(guests['fib']['bpa']).read_bytes()) == guests['fib']['bpa_sha256'], 'Fib changed')
    for name, driver in drivers.items():
        require(driver['diagnostic'] == (name == 'diagnostic'), 'wrong diagnostic/product role')
        build_check_features(driver['features'], group, driver['diagnostic'])
        require(sha(Path(driver['path']).read_bytes()) == driver['driver_sha256'], 'driver changed')


# Charts and Markdown use the same machine-readable evidence so rounded Markdown values do not affect the charts.
CHART_PHASE_LABELS = {
    'run_next': 'Transaction execution entry',
    'common_package': 'Common transaction package preparation',
    'common_preload': 'Common resource preload',
    'factory': 'VM creation and setup',
    'execute': 'Transaction execution',
    'software_loop': 'Software backend instruction loop',
    'host_loop': 'Host backend instruction loop',
    'execute_tail': 'Execution finalization',
    'cleanup': 'Transaction resource cleanup',
    'common_commit_tail': 'Common commit finalization',
    'host_prepare': 'Host mapping state preparation',
    'host_install': 'Host mapping state installation',
    'host_reclaim': 'Host resource reclamation',
    'host_session_acquire': 'Acquire Host execution session',
    'host_session_close': 'Close Host execution session',
    'cleanup_revoke_windows': 'Revoke execution window during cleanup',
    'cleanup_export_pages': 'Export pages during cleanup',
    'cleanup_runtime_reclaim': 'Reclaim runtime resources during cleanup',
    'reclaim_execution_close': 'Close execution window during reclamation',
    'reclaim_cache_return': 'Return reclaimed resources to cache',
    'reclaim_canonical_close': 'Close canonical page manager during reclamation',
    'cleanup_memory_views': 'Clean up memory views',
    'cleanup_publish_handoff': 'Publish handoff state during cleanup',
    'cleanup_ledger_finish': 'Finalize resource ledger during cleanup',
    'cleanup_pool_cache': 'Clean resource pools and caches',
    'install_revoke_windows': 'Revoke previous execution window during installation',
    'install_execution_deltas': 'Install execution window mapping delta',
    'install_whole_windows': 'Handle full-window mapping during installation',
    'install_delta_validate': 'Validate mapping delta',
    'install_delta_structural': 'Revoke and install changed alias mappings',
    'install_delta_index': 'Update mapping delta index',
    'install_delta_protect': 'Update mapping permissions',
    'install_whole_restore': 'Restore full-window address reservation',
    'install_whole_bookkeeping': 'Update full-window mapping accounting',
    'install_canonical_close': 'Close previous canonical page manager on installation',
    'factory_vm_acquire': 'Acquire VM instance',
    'factory_vm_init': 'Initialize VM',
    'factory_host_runtime_init': 'Initialize Host runtime',
    'factory_package_assembly': 'Assemble transaction package',
    'factory_deployment_assembly': 'Assemble deployment state',
    'factory_bootstrap': 'Prepare VM bootstrap',
    'factory_bootstrap_preflight': 'Bootstrap preflight',
    'factory_bootstrap_memory_views': 'Prepare memory views at bootstrap',
    'factory_bootstrap_kernel_publish': 'Publish Kernel state at bootstrap',
    'factory_bootstrap_ledger_assembly': 'Assemble resource ledger at bootstrap',
    'factory_bootstrap_domain_materialize': 'Load execution domains at bootstrap',
    'factory_bootstrap_metadata_publish': 'Publish metadata at bootstrap',
    'factory_bootstrap_initial_staging': 'Prepare initial staging state at bootstrap',
    'factory_initial_staging_begin': 'Start initial staging transaction',
    'factory_initial_staging_prepare': 'Prepare initial staging state',
    'factory_initial_staging_commit': 'Commit initial staging transaction',
    'initial_staging_resolve_create': 'Resolve load information and create staging view',
    'initial_staging_lookup': 'Look up reusable staging backing',
    'initial_staging_activate': 'Activate initial staging view',
    'initial_staging_retire': 'Reclaim staging view backing',
    'initial_staging_commit_init': 'Initialize staging commit',
    'initial_staging_memory_prepare': 'Prepare initial staging memory',
    'initial_staging_publish': 'Publish initial staging state',
    'initial_staging_page_plan': 'Plan initial staging pages',
    'initial_staging_stage_pages': 'Stage initial pages',
    'initial_staging_apply_writes': 'Apply initial staging writes',
    'initial_staging_finalize': 'Finish initial staging commit',
    'canonical_close_restore': 'Restore maintenance window reservation at close',
    'canonical_close_alias_detach': 'Detach maintenance aliases and ownership records at close',
    'canonical_close_reservation': 'Release address reservation at close',
    'canonical_close_lease_release': 'Release exclusive pages at close',
    'canonical_close_lease_retire': 'Return page references and remove container entries at close',
    'canonical_close_handoff': 'Hand off reusable window at close',
    'canonical_release_inventory': 'Check list of releasable pages',
    'factory_bootstrap_canonical_import': 'Import canonical pages at bootstrap',
    'factory_bootstrap_gate_enable': 'Enable access gate at bootstrap',
    'factory_gate_thread_acquire': 'Acquire thread access gate resources',
    'factory_gate_configure': 'Configure access gate',
    'factory_host_bootstrap_publish': 'Publish initial Host state',
    'factory_host_bootstrap_prepare_transaction': 'Prepare initial Host transaction state',
    'factory_host_bootstrap_runtime_install': 'Install initial Host runtime state',
    'factory_canonical_store_create': 'Create canonical page store',
    'factory_canonical_page_import': 'Import canonical pages',
    'factory_reservation_acquire': 'Acquire address reservation',
    'factory_reservation_reuse': 'Reuse address reservation',
    'factory_execution_alias_install': 'Install execution window aliases',
    'factory_publication': 'Publish initial VM access state',
    'factory_canonical_page_materialize': 'Prepare backing storage for canonical pages',
    'factory_materialize_lease_assembly': 'Assemble page references for materialization',
    'factory_materialize_lease_sample': 'Sample page reference state',
    'factory_materialize_metadata_sample': 'Sample page metadata',
    'factory_materialize_run_plan': 'Plan contiguous page writes',
    'factory_materialize_run_validate': 'Validate contiguous page writes',
    'factory_materialize_backing_write': 'Write page backing storage',
    'factory_maintenance_alias_install': 'Install maintenance window aliases',
    'cleanup_export_snapshot': 'Create export snapshot during cleanup',
    'host_projection_prepare': 'Prepare mapping plan per memory view',
    'host_publication_snapshot': 'Snapshot memory view for publication',
    'host_publication_prepare': 'Prepare permissions and write records for publication',
}
CHART_COST_LABELS = dict(zip(MAPPING_COST_KINDS, (
    'Revocation walk', 'Canonical window close walk', 'Mapping preparation walk', 'Allocation and reference copy',
    'Restore reservation', 'Map', 'Reserve address range', 'Unmap', 'Change protection',
    'Release resources', 'Materialize iovec metadata')))
CHART_COUNTER_LABELS = dict(zip(PUBLICATION_COUNTERS + MAPPING_REUSE_COUNTERS, (
    'Publication preparations', 'Views scanned for publication', 'Pages scanned for publication', 'Write directories allocated', 'Write leaves allocated',
    'Evidence bindings', 'Publication snapshots', 'Projection plans', 'Projection pages scanned', 'Resident candidate pages',
    'Written candidate pages', 'New candidate pages', 'Reservation reuse hits', 'Execution windows recycled',
    'Exact mapping matches', 'Permission-only changes', 'New mapping classifications', 'Donor candidates checked',
    'Donors selected', 'Exact-match donors selected', 'Write leaves reused', 'Aliases removed')))
CHART_NOTES = (
    'cold = call 1, second = call 2, steady = calls 4–8. Deployment and call 3 are excluded from these cohorts.',
    'Bars average the independent process means. Dots show individual process means, not confidence intervals. Lower latency is better.',
    'Diagnostic phases report exclusive time after subtracting direct children. Percentages use diagnostic RunNext time as the denominator.',
    'Cost timings subtract nested cost operations but overlap phases. Do not sum the tables or subtract them from uninstrumented time to estimate overhead.',
    'ms/tx = milliseconds per transaction; calls/tx = region entries per transaction; pages/tx = cumulative pages processed per transaction.',
    'restore/reserve/unmap count cumulative virtual pages rather than physical memory usage. Other page counts can include repeats too.',
    'walk includes traversal, checks, locks and accounting. allocate_copy includes container allocation and reference copying; its call count is not a malloc count.',
    'syscall includes the call and its return check. materialize_copy measures only iovec metadata allocation.',
    'Calls and pages include failed attempts and retries. Reuse counters measure different objects and do not define a global hit rate.',
    'RECORDED means valid diagnostic evidence. COMPLETED/PASS means the run finished with consistent business evidence. Performance acceptance is separate.',
    'This single-version diagnostic has no before baseline for computing a speedup. Missing counters appear as N/A.',
)


def diagnose_group(record):
    """Older diagnose records support H only. New records identify the backend explicitly. Relabeling cannot change artifact identity."""
    group = record.get('group', 'H')
    require(group in ACTIVE_CONFIGS, 'diagnose only supports S/H')
    require(record.get('memory_backend', GROUPS[group][1]) == GROUPS[group][1], 'diagnose backend identity mismatch')
    return group


def diagnose_chart_data(folder, selected, cohort):
    """Cross-check both summaries against hashed raw evidence before plotting."""
    report = read(folder / 'report.json')
    require(report.get('schema') == 'txplane.host-mmu.diagnose-report.v1', 'chart requires a p1 diagnose output directory')
    require(report.get('status') == 'COMPLETED' and report.get('semantic_gate') == 'PASS', 'Diagnosis incomplete or business validation failed')
    group = diagnose_group(report)
    backend = GROUPS[group][1]
    if (folder / 'run.json').exists():
        require(diagnose_group(read(folder / 'run.json')) == group, 'run/report backend mismatch')
    require(cohort in ('cold', 'second', 'steady'), 'invalid chart cohort')
    hotspots = read(folder / 'hotspots.json')
    require(hotspots.get('schema') == 'txplane.host-mmu.p1-diagnostic-exclusive.v1', 'invalid hotspots schema')
    cases = [item['case_id'] for item in report['cases']]
    require(cases and len(cases) == len(set(cases)), 'missing/duplicate cases')
    require(len(selected) == len(set(selected)) and set(selected) <= set(cases), 'Unknown or repeated --case')
    require(set(report['diagnostics']) == {group + ':' + name for name in cases}, 'incomplete diagnostics')
    require(set(item['case_id'] for item in report['timings']) == set(cases), 'incomplete timings')
    process_ids, result = set(), []
    for item in report['cases']:
        name = item['case_id']; identity = group + ':' + name
        oracle = report['diagnostics'][identity]
        timings = [row for row in report['timings'] if row['case_id'] == name]
        expected = len(item['cohorts']['cold']['process_mean_ns'])
        require(expected > 0 and len(timings) == expected and
                {row['repetition'] for row in timings} == set(range(expected)), 'incomplete/duplicate timing repetitions')
        for capture in [oracle, *timings]:
            require(capture['status'] == 'PASS' and capture['semantic_sha256'] == oracle['semantic_sha256'], 'business evidence differs')
            require(capture.get('group') == group and capture.get('loop') == LOOPS[backend], 'capture backend/loop mismatch')
            pid = capture['process_instance_id']
            require(pid and pid not in process_ids, 'reused process')
            process_ids.add(pid)
            path = Path(capture['sample']) / 'sequence.json'
            require(sha(path.read_bytes()) == capture['files']['sequence.json'], 'raw sequence changed')
            raw = read(path)
            engine = raw.get('configuration', {}).get('engine', {})
            require(engine.get('memory_backend') == backend and engine.get('interpreter_loop') == LOOPS[backend],
                    'raw backend/loop mismatch')
            require(len(raw['transactions']) == 9, 'Deployment and all eight calls are required; a partial sample cannot be summarized')
            require(cohorts(raw) == capture['cohorts'], 'raw timing differs from capture')
            if capture is oracle:
                analyzed = hotspots_analyze_sequence(raw)
                require(hotspots['raw_sha256'][identity] == capture['files']['sequence.json'] and
                        hotspots['cases'][identity] == analyzed, 'Hotspots disagree with raw evidence; rerun p1 hotspots')
            else:
                require(not raw.get('mmu_profile'), 'timing contains instrumentation')
        for phase in ('cold', 'second', 'steady'):
            values = [statistics.mean(row['cohorts'][phase]['service_ns']) for row in timings]
            require(item['cohorts'][phase] == {'process_mean_ns': values, 'mean_ns': statistics.mean(values),
                                             'median_ns': statistics.median(values)}, 'Summary disagrees with raw timings')
        row = analyzed[cohort]
        require(row['status'] == 'RECORDED' and row['exclusive_mean_ns'] is not None, 'Missing or overflowing diagnostics prevent a valid hotspot chart')
        if not selected or name in selected:
            result.append({'case_id': name, 'group': group, 'product': item['cohorts'], 'diagnostic': row})
    return result


def diagnose_chart_metadata(folder, cohort):
    """Use build identity captured during the run. Leave missing historical fields unknown instead of consulting the current HEAD."""
    run = read(folder / 'run.json') if (folder / 'run.json').exists() else {}
    builds = read(folder / 'builds.json') if (folder / 'builds.json').exists() else {}
    product = builds.get('product', {})
    commit = product.get('source_commit') or 'not recorded'
    status = product.get('source_status')
    dirty = 'working-tree status not recorded' if status is None else ('uncommitted changes' if status.strip() else 'clean working tree')
    source = product.get('source_sha256') or product.get('source_identity') or 'not recorded'
    generated = datetime.now().astimezone().isoformat(timespec='seconds')
    parameters = ' · '.join(f'{key}={run.get(key, "not recorded")}' for key in
                            ('group', 'memory_backend', 'cpu', 'repetitions', 'timeout', 'rebuild'))
    return {'commit': commit, 'source_status': dirty, 'source_sha256': source,
            'generated_at': generated, 'parameters': parameters,
            'run_started_at': run.get('started_at', 'not recorded'),
            'chart_tool_sha256': sha(Path(__file__).read_bytes()),
            'header': f'Measured build commit: {commit} ({dirty}) · Source SHA-256: {source[:16]}\n'
                      f'Run parameters: {parameters} · chart cohort={cohort}\n'
                      f'Chart generated: {generated} (time zone included; distinct from measurement time)'}


def diagnose_chart(folder, selected=(), cohort='steady'):
    """Render the overview and metric guide from read-only evidence without rebuilding or running transactions."""
    rows = diagnose_chart_data(folder, selected, cohort)
    group = rows[0]['group']
    label = 'Host MMU' if group == 'H' else 'Software MMU'
    backend_label = 'H (Host-only)' if group == 'H' else 'S (Software-only)'
    metadata = diagnose_chart_metadata(folder, cohort)
    os.environ.setdefault('MPLCONFIGDIR', str(ROOT / 'target/quick-perf-matplotlib'))
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except ImportError as error:
        raise ValueError('Plotting requires matplotlib. Use target/quick-perf-venv/bin/python or install scripts/performance/quick-perf-requirements.txt') from error
    def table(ax, headers, data, widths):
        ax.axis('off')
        chart = ax.table(cellText=data, colLabels=headers, colWidths=widths, cellLoc='left', bbox=[0, 0, 1, .91])
        chart.auto_set_font_size(False); chart.set_fontsize(9)
        for (r, c), cell in chart.get_celld().items():
            cell.set_edgecolor('#ffffff')
            cell.set_facecolor('#dce9f3' if r == 0 else ('#f0f5f9' if r % 2 else '#ffffff'))
    def number(value):
        return 'N/A' if value is None else f'{value:,.1f}'
    with plt.rc_context({'font.family': 'DejaVu Sans', 'axes.unicode_minus': False, 'svg.fonttype': 'path'}):
        height = 12 * len(rows) + 2.5
        fig = plt.figure(figsize=(19, height), facecolor='white')
        grid = fig.add_gridspec(2 * len(rows), 2, width_ratios=[1, 1.2], height_ratios=[1, 2] * len(rows),
                               left=.055, right=.97, top=1 - 1.8/height, bottom=.075, wspace=.32, hspace=.42)
        fig.suptitle(f'{label} Scenario diagnostics · {backend_label} · diagnostic cohort: {cohort}', fontsize=19, y=1 - .18/height)
        fig.text(.055, 1 - .65/height, metadata['header'], fontsize=10, va='top', linespacing=1.7)
        for index, item in enumerate(rows):
            row = item['diagnostic']; product = item['product']; name = item['case_id']
            ax = fig.add_subplot(grid[index * 2, 0])
            names = ('cold', 'second', 'steady')
            values = [product[key]['mean_ns'] / 1e6 for key in names]
            ax.bar(names, values, color=['#8db7d4', '#5896be', '#226c9b'], width=.55)
            for x, key in enumerate(names):
                dots = product[key]['process_mean_ns']
                ax.scatter([x + (i - (len(dots)-1)/2) * .035 for i in range(len(dots))],
                           [v / 1e6 for v in dots], color='#e49324', s=23, zorder=3)
                ax.text(x, max(values) * 1.15, f'{values[x]:.3f}', ha='center', fontsize=12)
            ax.set_ylim(0, max(values) * 1.35); ax.set_ylabel('ms/tx · lower is faster')
            ax.set_title(f'{name}\nA  Uninstrumented latency · {len(dots)} independent processes', loc='left', fontsize=12)
            ax.spines[['top', 'right']].set_visible(False)
            ax = fig.add_subplot(grid[index * 2, 1])
            spans = sorted(row['exclusive_mean_ns'].items(), key=lambda pair: -pair[1])
            total = sum(value for _, value in spans)
            top = spans[:5] + [('Other phases combined', sum(value for _, value in spans[5:]))]
            ax.barh(range(len(top)), [v/1e6 for _, v in top], color='#399889')
            labels = [key + '\n' + CHART_PHASE_LABELS.get(key, 'Unlabeled phase')
                      if key != 'Other phases combined' else key for key, _ in top]
            ax.set_yticks(range(len(top)), labels, fontsize=9); ax.invert_yaxis()
            for y, (_, value) in enumerate(top):
                percent = f'{value / total:.1%}' if total else 'N/A'
                ax.text(value/1e6 + total/1e6*.01, y, f'{value/1e6:.3f} ms · {percent}', va='center', fontsize=10)
            ax.set_xlim(0, max(v for _, v in top)/1e6 * 1.4 if total else 1)
            ax.set_xlabel('Exclusive ms/tx (instrumented; overlaps cannot be combined with A)')
            ax.set_title(f'B  Diagnostic hotspots · {row["planned_transactions"]} transactions averaged · total {total/1e6:.3f} ms/tx', loc='left', fontsize=12)
            ax.spines[['top', 'right']].set_visible(False)
            if group == 'S':
                ax = fig.add_subplot(grid[index * 2 + 1, 0])
                ax.set_title('C  Software translation and maintenance\nInclusive times overlap B; partial MMU coverage', loc='left', fontsize=12)
                table(ax, ['Function / meaning', 'ms/tx ↓', 'calls/tx', 'ns/call'], software_cost_table(row), [.55, .15, .15, .15])
                ax = fig.add_subplot(grid[index * 2 + 1, 1])
                ax.set_title('D  Software translation cache and workload · mean/tx\nHit rate covers this cache only; it does not measure a speedup\n'
                             f'events {row["maximum_recorded_events"]} / capacity {row["event_capacities"]} · RECORDED', loc='left', fontsize=12)
                table(ax, ['Counter / meaning', 'Mean/tx or hit rate'], software_counter_table(row), [.76, .24])
                continue
            ax = fig.add_subplot(grid[index * 2 + 1, 0]); ax.set_title('C  Mapping operations · overlaps B', loc='left', fontsize=12)
            costs = row['mapping_cost_counter_mean']
            cost_rows = []
            for kind in MAPPING_COST_KINDS:
                prefix = 'host_cost_' + kind
                values = ['N/A'] * 3 if costs is None else [f'{costs[prefix+"_ns"]/1e6:.4f}', number(costs[prefix+'_calls']), number(costs[prefix+'_pages'])]
                cost_rows.append([kind + '\n' + CHART_COST_LABELS[kind], *values])
            detail = row.get('canonical_close_detail_mean')
            if 'canonical_close_detail_mean' in row:
                for kind, label in CANONICAL_DETAIL_LABELS.items():
                    prefix = 'host_canonical_' + kind
                    values = ['N/A'] * 3 if detail is None else [f'{detail[prefix+"_ns"]/1e6:.4f}',
                              number(detail[prefix+'_calls']), number(detail[prefix+'_pages'])]
                    cost_rows.append(['Close component: ' + kind + '\n' + label, *values])
                cost_rows.append(['Alias lock attempts', '—', number(None if detail is None else
                                  detail['host_canonical_alias_lock_acquisitions']), '—'])
                ax.set_title('C  Operation costs · close components are included in the parent', loc='left', fontsize=12)
            table(ax, ['Operation', 'ms/tx ↓', 'calls/tx', 'pages/tx *'], cost_rows, [.46, .16, .16, .22])
            ax = fig.add_subplot(grid[index * 2 + 1, 1])
            publication_times = ' / '.join(f'{row["exclusive_mean_ns"].get(phase, 0)/1e6:.3f}' for phase in
                                          ('host_publication_prepare', 'host_publication_snapshot', 'host_projection_prepare'))
            ax.set_title(f'D  Publication and reuse · mean/tx\nPrepare / snapshot / project: {publication_times} ms/tx\n'
                         f'events {row["maximum_recorded_events"]} / capacity {row["event_capacities"]} · RECORDED', loc='left', fontsize=12)
            counters = {**(row['publication_counter_mean'] or {}), **(costs or {})}
            table(ax, ['Counter / meaning', 'mean/tx'],
                  [[key + ' / ' + CHART_COUNTER_LABELS[key], number(counters.get(key))]
                   for key in PUBLICATION_COUNTERS + MAPPING_REUSE_COUNTERS], [.84, .16])
        footer = ('* pages/tx counts cumulative work. restore/reserve/unmap cover virtual spans. Calls include attempts and retries. Reuse counters do not define a global hit rate.'
                  if group == 'H' else 'C: ms/tx and calls/tx are per-transaction means; ns/call = total time / total calls. D: hits/(hits+misses) is a software cache rate, not a hardware TLB rate.')
        fig.text(.055, .012,
                 'A: dots show process means. Cold = call 1, second = call 2, steady = calls 4–8. B/C/D use a separate instrumented process and include probe overhead.\n'
                 + footer + '\n'
                 'This chart covers the current version without a before baseline. See overview.md for metrics and evidence. Zero is measured; N/A is missing.', fontsize=11)
        try:
            for extension in ('png', 'svg'):
                fig.savefig(folder / ('overview.' + extension), dpi=150, facecolor='white')
        finally:
            plt.close(fig)
    notes = CHART_NOTES if group == 'H' else (*CHART_NOTES[:3], *SOFTWARE_NOTES, *CHART_NOTES[-2:])
    lines = [f'# {label} Diagnostic charts and metrics', '', '![Diagnostic overview](overview.png)', '',
             '[Vector chart](overview.svg) · [Transaction summary](summary.md) · [Hotspot details](hotspots.md)', '',
             f'Backend: {backend_label}; scenario: {", ".join(item["case_id"] for item in rows)}; diagnostic cohort: `{cohort}`.', '',
             '## Version, run parameters and timestamps', '',
             f'- Measured build Git commit: `{metadata["commit"]}` ({metadata["source_status"]}).',
             f'- Measured source SHA-256: `{metadata["source_sha256"]}`. With uncommitted changes the commit alone cannot identify the measured source.',
             f'- Run parameters: `{metadata["parameters"]}`. repetitions counts independent uninstrumented processes; timeout is in seconds.',
             f'- Measurement job started: `{metadata["run_started_at"]}` (includes the build phase).',
             f'- Chart generated: `{metadata["generated_at"]}` (time zone included; updated on offline redraw).',
             f'- Chart script SHA-256: `{metadata["chart_tool_sha256"]}`.',
             '- Commit and working-tree status come from the product build in builds.json. Run parameters come from run.json. Missing fields show "not recorded"; the current HEAD is never substituted.', '',
             '## Reading the chart', '', *['- ' + note for note in notes], '',
             'wrapper_residual_mean_ns is service time outside RunNext. It is excluded from the denominator in B.',
             'maximum_recorded_events / event_capacities is the peak per-transaction event count / probe capacity. These are separate from instruction counts.', '',
             '## Operation metrics', '', '| Operation (counter prefix host_cost_) | Meaning |', '| --- | --- |',
             *[f'| `{key}` | {value}; suffixes `_ns`, `_calls` and `_pages` denote nanoseconds, calls and pages |' for key, value in CHART_COST_LABELS.items()], '',
             'New diagnostics break canonical close into four components:' + '; '.join(
                 key + '=' + value for key, value in CANONICAL_DETAIL_LABELS.items()) + '.',
             'Components exclude nested detail and syscalls but remain in canonical_close_walk. Do not add them to the parent.',
             'Alias lock counts include alias-path attempts only, excluding release and budget locks. Missing detail shows N/A.', '',
             '## Publication and reuse metrics', '', '| Metric | Meaning (mean/tx) |', '| --- | --- |',
             *[f'| `{key}` | {value} |' for key, value in CHART_COUNTER_LABELS.items()], '',
             '`mapping_delta_exact` counts exact-match classifications, independently of successful donor transfers. Zero donors does not rule out other reuse.', '',
             '### Reading panel D', '',
             'Publication prepares memory views, permissions and write records for execution. It is distinct from contract deployment or transaction broadcast.',
             'Prepare, snapshot and projection are cumulative exclusive diagnostic times per transaction. Prepare excludes the snapshot child phase.',
             'A publication snapshot captures memory view state without necessarily copying all page data. Projection converts pages and permissions into a mapping plan.',
             '`mean/tx` is the per-transaction mean within the selected cohort. Steady typically covers five transactions in one diagnostic process.',
             'Publication/projection scans count every visit. A transaction may prepare views repeatedly; counts can exceed unique views or pages.',
             'Write directories/leaves are metadata for page write targets. Evidence bindings count target entries populated in new leaves, independently of actual write operations.',
             'Resident/written/new candidate pages sum page set sizes at each preparation. These are distinct from OS RSS and per-transaction unique pages.',
             'Reservation reuse, execution window recycling and write-leaf reuse measure address space, window lifetime and write metadata respectively. They have different denominators.',
             'Exact matches, permission-only changes and new mappings classify the plan. Donor counts cover only the selection of previous windows for the new plan.',
             'Removing an alias detaches an address mapping from a backing page. The physical page may remain allocated.',
             'Compare workload against the same scenario and metric definitions before the change. Use measured time to evaluate whether more reuse helps performance.', '',
             '## Hotspot metrics', '', '| Metric | Meaning |', '| --- | --- |',
             *[f'| `{key}` | {value} (exclusive time) |' for key, value in CHART_PHASE_LABELS.items()],
             '| Other phases combined | Sum of exclusive phases outside the top five |', '',
             '## Evidence and reproduction', '',
             'Use report.json and hotspots.json. Verify raw sequence.json hashes, complete timing samples, process independence and agreement with the summary.',
             'Use machine-readable evidence directly, preserving the original report. Offline rendering does not rebuild or rerun transactions.', '',
             f'report.json SHA-256: `{sha((folder / "report.json").read_bytes())}`', '',
             f'hotspots.json SHA-256: `{sha((folder / "hotspots.json").read_bytes())}`', '',
             '```bash', f'target/quick-perf-venv/bin/python -B scripts/diagnostics/host_mmu_p.py p1 chart {folder} --cohort {cohort}' +
             ''.join(' --case ' + name for name in selected), '```', '',
             '`directory`: existing p1 diagnose results; repeat `--case` to select scenarios (default: all).',
             '`--cohort`: cold, second or steady (default) in panels B/C/D. Panel A always shows all three.',
             'Rerunning replaces overview.png/svg/md and preserves raw measurements, summaries and hotspots.']
    if group == 'S':
        start, end = lines.index('## Operation metrics'), lines.index('## Hotspot metrics')
        lines[start:end] = [
            '## Panel C: software translation and maintenance', '', '| Function | Meaning |', '| --- | --- |',
            *[f'| `{key}` | {value} |' for key, value in SOFTWARE_COST_LABELS.items()], '',
            'Single-page translation can also serve fetch or validation. Calls do not equal data cache misses, and some hit checks run outside these functions.',
            'Memory mapping transaction commit measures runtime commits only, a subset of total Factory preparation.', '',
            '## Panel D: software translation cache and workload', '', '| Metric | Meaning |', '| --- | --- |',
            *[f'| `{key}` | {value} (mean per transaction) |' for key, value in SOFTWARE_COUNTER_LABELS.items()], '',
            'Pool hits and misses across the selected cohort before computing hits/(hits+misses). Do not average per-transaction percentages.',
            'Counts cover the paths observed by software probes. They cannot measure all accesses, unique addresses or hardware page walks.', '',
        ]
    else:
        lines += hotspots_canonical_prepare_lines(
            {group + ':' + item['case_id']: {cohort: item['diagnostic']} for item in rows}, (cohort,))
        lines += hotspots_cost_split_lines(
            {group + ':' + item['case_id']: {cohort: item['diagnostic']} for item in rows}, (cohort,))
    (folder / 'overview.md').write_text('\n'.join(lines) + '\n')
    return folder / 'overview.png'


def chart_main(argv=None):
    parser = argparse.ArgumentParser(prog='host_mmu_p.py p1 chart', description='Combine p1 diagnose summary and hotspots into an offline overview without rerunning transactions.')
    parser.add_argument('directory', type=Path, help='Completed p1 diagnose output directory')
    parser.add_argument('--case', action='append', default=[], help='Show selected scenarios only; repeat for more (default: all)')
    parser.add_argument('--cohort', choices=('cold', 'second', 'steady'), default='steady', help='Diagnostic cohort (default: steady); product timings always show all three')
    args = parser.parse_args(argv)
    try:
        print(diagnose_chart(args.directory.resolve(), args.case, args.cohort))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f'chart: {error}', file=sys.stderr)
        return 1


# Partition lifecycle time into exclusive intervals using the complete event tree. Keep uninstrumented timings
# separate from diagnostics.
DISTRIBUTION_STAGES = {
    'common_prepare': ('Common material and transaction preparation', '#4c78a8'),
    'vm_create': ('VM creation and image assembly', '#72b7b2'),
    'execution_loop': ('Execution loop and other runtime work', '#f2cf5b'),
    'runtime_mmu': ('Host MMU maintenance during execution', '#f58518'),
    'execute_tail': ('Execution finalization', '#b279a2'),
    'cleanup': ('Resource cleanup and return', '#54a24b'),
    'commit': ('Ledger commit finalization', '#e45756'),
    'unattributed': ('Unattributed within RunNext', '#9d9da1'),
    'wrapper': ('Service wrapper residual', '#d5d5d5'),
}
DISTRIBUTION_WORKLOAD = {
    'native_instructions': 'Guest instructions', 'gas_consumed': 'Gas',
    'cross_domain_calls': 'Cross-domain calls', 'kcalls': 'KCALLs', 'hcalls': 'HCALLs',
    'host_publications_prepared': 'Host publication preparations',
    'host_publication_pages_scanned': 'Host pages scanned for publication',
    'host_projection_pages_scanned': 'Host pages scanned for projection',
    'host_write_leaves_allocated': 'New Host write-directory leaves',
    'host_write_leaves_reused': 'Host write directory leaf blocks reused',
    'aliases_detached': 'Host aliases removed',
    'software_retired_steps': 'Software instructions executed',
    'host_retired_steps': 'Host instructions executed',
}
DISTRIBUTION_NOTES = (
    'Panel A uses independent uninstrumented processes. TPS is the mean of per-process throughput over the selected interval, including gaps between calls. ms/tx is mean service time.',
    'Panel B uses diagnostic processes. Each event contributes to one phase after subtracting its immediate children. The nine phases sum to service time for that process.',
    'Factory, cleanup, commit and finalization take precedence in ancestor attribution. Mapping preparation inside them is counted once.',
    'The execution loop includes the Guest Kernel, user contracts, interpreter, gas, permission checks and cross-domain work without separate timers.',
    'S has no separate execution-time Host MMU phase. Its execution loop may include software cross-domain loading and memory maintenance.',
    'Unobserved means no matching event. Not applicable means the backend has no such independent Host event. The table shows zero alongside the status.',
    'Panel C reports inclusive time with children and exclusive time with children subtracted. Inclusive times cannot be summed. Counts measure timer entries, which can differ from contract calls.',
    'Guest instructions and work counters are counts. Diagnostic shares cannot be applied to release times, and probe timings include instrumentation overhead.',
    'Cold and second select the first and second non-deploy transactions. Steady skips the warmup count (default 3). Custom all includes every non-deploy transaction.',
    'RAW_ONLY validates sequence structure, clocks and the event tree. It provides neither contract outcome validation nor uninstrumented TPS or performance acceptance.',
)


def distribution_stage(phases):
    """Attribute work by ancestor so that Host startup and cleanup work stays in its parent phase."""
    if 'factory' in phases or any(p.startswith('factory_') for p in phases):
        return 'vm_create'
    if 'cleanup' in phases or any(p.startswith('cleanup_') for p in phases):
        return 'cleanup'
    if 'common_commit_tail' in phases:
        return 'commit'
    if 'common_package' in phases or 'common_preload' in phases:
        return 'common_prepare'
    if 'execute_tail' in phases:
        return 'execute_tail'
    if any(p in ('host_prepare', 'host_install', 'host_reclaim', 'host_session_acquire', 'host_session_close')
           or p.startswith(('install_', 'reclaim_', 'canonical_close_', 'host_projection_', 'host_publication_'))
           for p in phases):
        return 'runtime_mmu'
    if any(p in ('execute', 'host_loop', 'software_loop') for p in phases):
        return 'execution_loop'
    return 'unattributed'


def distribution_transaction(row, service_ns, backend):
    """Validate the tree and conserve integer nanoseconds when calculating exclusive phases and raw phase totals."""
    require(backend in LOOPS and type(service_ns) is int and service_ns > 0, 'invalid distribution service/backend')
    require(row.get('overflowed') is False, 'missing/overflowed distribution diagnostic')
    require(isinstance(row.get('events'), list) and row['events'], 'missing distribution events')
    for event in row['events']:
        require(type(event.get('id')) is int and event['id'] >= 0 and
                (event.get('parent_id') is None or type(event['parent_id']) is int) and
                isinstance(event.get('phase'), str) and bool(event['phase']), 'invalid span identity/phase')
        require('parent_id' in event, 'missing span parent')
    forbidden_loop = 'host_loop' if backend == 'software-mmu' else 'software_loop'
    require(not any(e['phase'] == forbidden_loop for e in row['events']), 'mixed backend loop phases')
    if 'event_capacity' in row:
        require(type(row['event_capacity']) is int and 0 < len(row['events']) <= row['event_capacity'], 'invalid event capacity')
    verified = hotspots_exclusive(row, service_ns)
    require(verified['status'] == 'RECORDED', 'invalid distribution event tree')
    events = {e['id']: e for e in row['events']}
    children = defaultdict(list)
    assignments = {}
    for event in events.values():
        children[event['parent_id']].append(event)
        ancestry, current = [], event
        while current is not None:
            ancestry.append(current['phase'])
            current = events.get(current['parent_id'])
        assignments[event['id']] = distribution_stage(ancestry)
    stage_ns = dict.fromkeys(DISTRIBUTION_STAGES, 0)
    inclusive = dict.fromkeys(DISTRIBUTION_STAGES, 0)
    calls = dict.fromkeys(DISTRIBUTION_STAGES, 0)
    phases = {}
    for event in events.values():
        key = assignments[event['id']]
        exclusive = event['elapsed_ns'] - sum(e['elapsed_ns'] for e in children[event['id']])
        stage_ns[key] += exclusive
        # Count outermost entries into each phase. Inclusive times can include descendants attributed elsewhere and
        # serve only as a breakdown.
        if event['parent_id'] is None or assignments[event['parent_id']] != key:
            inclusive[key] += event['elapsed_ns']
            calls[key] += 1
        phase = phases.setdefault(event['phase'], {'inclusive_ns': 0, 'exclusive_ns': 0, 'calls': 0})
        phase['inclusive_ns'] += event['elapsed_ns']
        phase['exclusive_ns'] += exclusive
        phase['calls'] += 1
    stage_ns['wrapper'] = verified['wrapper_residual_ns']
    inclusive['wrapper'] = stage_ns['wrapper']
    calls['wrapper'] = 1
    if backend == 'software-mmu':
        require(calls['runtime_mmu'] == 0, 'Software sequence contains Host MMU phases')
    status = {key: ('RECORDED' if calls[key] else 'NOT_OBSERVED') for key in DISTRIBUTION_STAGES}
    if backend == 'software-mmu':
        status['runtime_mmu'] = 'NOT_APPLICABLE'
    require(sum(stage_ns.values()) == service_ns, 'distribution does not conserve service time')
    return {'stage_ns': stage_ns, 'stage_inclusive_ns': inclusive, 'stage_calls': calls,
            'stage_status': status, 'phases': phases, 'service_ns': service_ns,
            'run_next_ns': service_ns - stage_ns['wrapper']}


def distribution_sequence(raw, cohort='steady', warmup=3):
    """Read diagnostic sequences of any length. Exclude deployments by role and reject invalid records even when other samples succeeded."""
    require(cohort in ('cold', 'second', 'steady', 'all') and type(warmup) is int and warmup >= 0, 'invalid cohort/warmup')
    backend = raw.get('configuration', {}).get('engine', {}).get('memory_backend')
    require(backend in LOOPS, 'missing/unsupported raw backend')
    require(raw['configuration']['engine'].get('interpreter_loop') == LOOPS[backend], 'raw backend/loop mismatch')
    native = raw.get('transactions')
    profile_rows = raw.get('mmu_profile', {}).get('transactions')
    require(isinstance(native, list) and native and isinstance(profile_rows, list), 'missing native/profile transactions')
    require(len(native) == len(profile_rows), 'profile transaction population mismatch')
    previous, seen, calls, all_rows = -1, set(), [], []
    for index, (tx, profile_row) in enumerate(zip(native, profile_rows)):
        receipt = tx.get('receipt', {})
        identity = receipt.get('transaction_id')
        require(identity is not None and identity == profile_row.get('transaction_id') and
                str(identity) not in seen, 'duplicate/mismatched transaction identity')
        seen.add(str(identity))
        require(isinstance(tx.get('role'), str) and tx['role'], 'missing transaction role')
        require(receipt.get('status') == 'Committed', 'failed transaction cannot enter distribution')
        start, end = tx.get('service_start_ns'), tx.get('service_end_ns')
        require(type(start) is int and type(end) is int and 0 <= start and previous <= start < end,
                'invalid/overlapping service clock')
        previous = end
        row = distribution_transaction(profile_row, end - start, backend)
        row['transaction_id'] = identity
        row['role'] = tx['role']
        all_rows.append(row)
        if tx['role'] != 'deploy':
            calls.append(index)
    selected = calls[:1] if cohort == 'cold' else calls[1:2] if cohort == 'second' else calls if cohort == 'all' else calls[warmup:]
    require(selected, f'no {cohort} transactions after filtering deploy/warmup')
    chosen = [all_rows[i] for i in selected]
    count = len(chosen)
    phase_names = sorted({phase for row in chosen for phase in row['phases']})
    phase_mean = {phase: {target: sum(row['phases'].get(phase, {}).get(source, 0) for row in chosen) / count
                         for source, target in (('exclusive_ns', 'exclusive_mean_ns'),
                                                ('inclusive_ns', 'inclusive_mean_ns'), ('calls', 'calls_mean'))}
                  for phase in phase_names}
    workload = {}
    for key in DISTRIBUTION_WORKLOAD:
        values = [(native[i]['receipt'] if key in ('native_instructions', 'gas_consumed', 'cross_domain_calls',
                                                    'kcalls', 'hcalls') else profile_rows[i].get('counters', {})).get(key)
                  for i in selected]
        require(all(v is None or (type(v) is int and v >= 0) for v in values), 'invalid workload counter')
        workload[key] = statistics.mean(values) if all(v is not None for v in values) else None
    status = {key: ('RECORDED' if any(row['stage_status'][key] == 'RECORDED' for row in chosen)
                    else chosen[0]['stage_status'][key]) for key in DISTRIBUTION_STAGES}
    return {'group': 'S' if backend == 'software-mmu' else 'H', 'cohort': cohort, 'warmup': warmup,
            'transactions': chosen, 'transaction_count': count,
            'selected_transaction_ids': [row['transaction_id'] for row in chosen],
            'excluded_deployments': sum(tx['role'] == 'deploy' for tx in native),
            'stage_mean_ns': {key: sum(row['stage_ns'][key] for row in chosen) / count for key in DISTRIBUTION_STAGES},
            'stage_inclusive_mean_ns': {key: sum(row['stage_inclusive_ns'][key] for row in chosen) / count
                                        for key in DISTRIBUTION_STAGES},
            'stage_calls_mean': {key: sum(row['stage_calls'][key] for row in chosen) / count for key in DISTRIBUTION_STAGES},
            'stage_status': status, 'phase_mean': phase_mean, 'workload_mean': workload,
            'service_mean_ns': statistics.mean(row['service_ns'] for row in chosen),
            'guest_counts': distribution_guest_counts(native, selected)}


DISTRIBUTION_GUEST_STAGES = {
    'startup': 'Kernel startup', 'profile': 'Profile validation', 'directory': 'Directory initialization',
    'enter': 'Domain entry', 'user': 'User contract', 'service': 'Runtime Kernel services', 'return': 'Return attribution',
}


def distribution_guest_counts(native, selected):
    """Optionally attribute Guest instructions by PC using the existing validator. Report counts only."""
    from e06_diagnostics import guest_cost, guest_lifecycle
    validated = {}
    for i, tx in enumerate(native):
        if tx['role'] == 'deploy':
            continue
        observation = tx['receipt'].get('workload_observation') or {}
        guest = observation.get('guest_cost')
        if guest is not None:
            functions = guest_cost(tx)
            lifecycle = guest_lifecycle(tx)
            validated[i] = (functions, lifecycle)
    if not validated:
        return {'status': 'NOT_OBSERVED', 'stage_mean': None, 'function_mean': None}
    require(all(i in validated for i in selected), 'partial Guest lifecycle population')
    stages, functions = {}, defaultdict(lambda: defaultdict(int))
    for stage in DISTRIBUTION_GUEST_STAGES:
        rows = [next(r for r in validated[i][1]['phases'] if r['stage'] == stage) for i in selected]
        stages[stage] = {key: statistics.mean(r[key] for r in rows)
                         for key in ('steps', 'entries', 'loads', 'stores', 'unclassified_steps')}
    for i in selected:
        for row in validated[i][0]['regions']:
            for key in ('steps', 'entries'):
                functions[row['symbol']][key] += row[key]
    return {'status': 'RECORDED', 'stage_mean': stages,
            'function_mean': {symbol: {key: value / len(selected) for key, value in counts.items()}
                              for symbol, counts in sorted(functions.items(), key=lambda pair: -pair[1]['steps'])},
            'interpretation': 'exclusive retired Guest instructions by PC and lifecycle; not wall time'}


def distribution_request_identity(sample, capture, raw):
    """Verify the original requests and artifact bytes. Ignore run numbers, paths and specified backend differences when comparing."""
    request_path = sample / 'request.json'
    require(sha(request_path.read_bytes()) == capture['files'].get('request.json'), 'raw request changed')
    request = read(request_path)
    require(input_hash(request) == capture['input_sha256'], 'capture request identity mismatch')
    normalized = deepcopy(request)
    artifacts = {}
    def visit(value, prefix=''):
        if isinstance(value, dict):
            if isinstance(value.get('path'), str) and isinstance(value.get('sha256'), str):
                artifact_path = Path(value['path'])
                require(artifact_path.is_file() and sha(artifact_path.read_bytes()) == value['sha256'],
                        f'input artifact missing/changed: {prefix}')
                artifacts[prefix.rstrip('.')] = value['sha256']
                value['path'] = {'content_sha256': value['sha256']}
            for key, val in list(value.items()):
                name = prefix + key
                digest = value.get(key + '_sha256')
                if isinstance(val, str) and digest is not None:
                    path = Path(val)
                    require(path.is_file() and sha(path.read_bytes()) == digest, f'input artifact missing/changed: {name}')
                    artifacts[name] = digest
                    value[key] = {'content_sha256': digest}
                elif isinstance(val, (dict, list)):
                    visit(val, name + '.')
        elif isinstance(value, list):
            for i, val in enumerate(value):
                visit(val, prefix + str(i) + '.')
    visit(normalized)
    require('bpa' in artifacts and 'kernel' in artifacts, 'missing actual Guest/Kernel artifact identity')
    for key in ('bpa', 'kernel'):
        require(raw.get(key + '_sha256') == artifacts[key], 'raw/request artifact mismatch')
    for key in ('sequence_id', 'repetition', 'diagnostic'):
        normalized.pop(key, None)
    execution = normalized.get('execution', {})
    for key in ('logical_sequence_id', 'attempt_id'):
        execution.pop(key, None)
    engine = execution.get('configuration', {}).get('engine', {})
    engine.pop('memory_backend', None)
    engine.pop('interpreter_loop', None)
    return {'request_sha256': sha(encoded(normalized)), 'artifacts': artifacts}


def distribution_records(directories=(), sequences=(), selected=(), cohort='steady', warmup=3):
    """Read accepted diagnostics or raw-only sequences. Compare S and H only when workload, artifacts, source and configuration match."""
    require(len(selected) == len(set(selected)), 'duplicate --case')
    records = []
    for folder in map(lambda p: Path(p).resolve(), directories):
        report = read(folder / 'report.json')
        # Even for a single scenario, verify the full set of raw data, hotspots, timings and business evidence in
        # its directory.
        require(cohort != 'all', 'diagnose directories support cold, second and steady. Use all only with a custom --sequence')
        chart_rows = diagnose_chart_data(folder, (), cohort)
        metadata = diagnose_chart_metadata(folder, cohort)
        run = read(folder / 'run.json') if (folder / 'run.json').exists() else {}
        for chart_row in chart_rows:
            name, group = chart_row['case_id'], chart_row['group']
            if selected and name not in selected:
                continue
            capture_row = report['diagnostics'][group + ':' + name]
            sample = Path(capture_row['sample'])
            raw = read(sample / 'sequence.json')
            identity = distribution_request_identity(sample, capture_row, raw)
            identity.update(source_sha256=metadata['source_sha256'], commit=metadata['commit'],
                            source_status=metadata['source_status'], cpu=run.get('cpu'),
                            parameters=metadata['parameters'], run_started_at=metadata['run_started_at'],
                            semantic_sha256=capture_row['semantic_sha256'])
            diagnostic = distribution_sequence(raw, cohort, warmup)
            timings = [r for r in report['timings'] if r['case_id'] == name]
            for timed in timings:
                timing_raw = read(Path(timed['sample']) / 'sequence.json')
                timed_identity = distribution_request_identity(Path(timed['sample']), timed, timing_raw)
                primary = lambda items: {k: v for k, v in items.items() if not k.startswith('execution.configuration.e06_diagnostics.')}
                require(primary(timed_identity['artifacts']) == primary(identity['artifacts']), 'diagnostic/timing artifacts differ')
            require(warmup == 3, 'diagnose directories require --warmup 3 for steady measurements. Custom sequences can use other values')
            product = deepcopy(chart_row['product'][cohort])
            product['process_tps'] = [r['cohorts'][cohort]['tps'] for r in timings]
            product['mean_tps'] = statistics.mean(product['process_tps'])
            records.append({'case_id': name, 'group': group, 'diagnostic': diagnostic, 'product': product,
                            'evidence_status': 'BUSINESS_VALIDATED', 'identity': identity,
                            'input_directory': str(folder), 'sequence': str(sample / 'sequence.json'),
                            'raw_sha256': capture_row['files']['sequence.json']})
    for path in map(lambda p: Path(p).resolve(), sequences):
        raw = read(path)
        name = raw.get('cell_id') or raw.get('workload_id') or path.stem
        require(isinstance(name, str) and name, 'missing custom sequence name')
        if selected and name not in selected:
            continue
        diagnostic = distribution_sequence(raw, cohort, warmup)
        records.append({'case_id': name, 'group': diagnostic['group'], 'diagnostic': diagnostic,
                        'product': None, 'evidence_status': 'RAW_ONLY', 'sequence': str(path),
                        'raw_sha256': sha(path.read_bytes()),
                        'identity': {'commit': 'not recorded (current HEAD is not substituted)', 'source_sha256': 'not recorded',
                                     'source_status': 'not recorded', 'parameters': 'custom sequence with unverified workload expectations',
                                     'semantic_sha256': None, 'artifacts': {}, 'cpu': None}})
    require(records and (not selected or set(selected) == {r['case_id'] for r in records}), 'no records or unknown --case')
    seen, grouped = set(), defaultdict(list)
    for row in records:
        key = (row['case_id'], row['group'])
        require(key not in seen, 'duplicate case/backend; use separate output directories for different revisions')
        seen.add(key)
        grouped[row['case_id']].append(row)
    for name, rows in grouped.items():
        if len(rows) < 2:
            rows[0]['comparison_status'] = 'SINGLE_BACKEND'
            continue
        require(all(row['evidence_status'] == 'BUSINESS_VALIDATED' for row in rows),
                f'{name}: raw-only inputs have no comparable identity. Plot them separately')
        identities = [row['identity'] for row in rows]
        require(all(i['source_sha256'] not in (None, '', 'not recorded') and i['commit'] not in (None, '', 'not recorded')
                    and i['cpu'] is not None for i in identities), f'{name}: missing comparison source/CPU identity')
        for key in ('semantic_sha256', 'artifacts', 'request_sha256', 'source_sha256', 'commit', 'cpu'):
            require(all(i[key] == identities[0][key] for i in identities), f'{name}: incompatible {key}; refuse mixed comparison')
        for row in rows:
            row['comparison_status'] = 'SAME_SOURCE_INPUT_BUSINESS_CPU'
    return records


def distribution_write(directory, records, cohort='steady', parameters=None):
    """Generate JSON, CSV, Markdown, PNG and SVG from the same offline inputs. Diagnostic times cannot establish uninstrumented TPS."""
    import csv
    require(records, 'missing distribution records')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    generated = datetime.now().astimezone().isoformat(timespec='seconds')
    document = {'schema': 'txplane.contract-lifecycle-distribution.v1', 'generated_at': generated,
                'cohort': cohort, 'parameters': parameters or {}, 'analysis_sha256': sha(Path(__file__).read_bytes()),
                'notes': list(DISTRIBUTION_NOTES), 'stages': {k: v[0] for k, v in DISTRIBUTION_STAGES.items()},
                'records': records}
    write_json(directory / 'distribution.json', document)
    with (directory / 'distribution.csv').open('w', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['case', 'backend', 'cohort', 'kind', 'name', 'label', 'status', 'exclusive_mean_ns',
                         'inclusive_mean_ns', 'calls_mean', 'share_of_diagnostic_service_percent'])
        for row in records:
            d = row['diagnostic']
            for key, (label, _) in DISTRIBUTION_STAGES.items():
                ns = d['stage_mean_ns'][key]
                writer.writerow([row['case_id'], row['group'], cohort, 'stage', key, label,
                                 d['stage_status'][key], ns, d['stage_inclusive_mean_ns'][key],
                                 d['stage_calls_mean'][key], ns * 100 / d['service_mean_ns']])
            for key, value in d['phase_mean'].items():
                writer.writerow([row['case_id'], row['group'], cohort, 'phase', key, CHART_PHASE_LABELS.get(key, key),
                                 'RECORDED', value['exclusive_mean_ns'], value['inclusive_mean_ns'], value['calls_mean'],
                                 value['exclusive_mean_ns'] * 100 / d['service_mean_ns']])
    lines = ['# Contract lifecycle timing distribution', '', f'Generated: {generated}; cohort: {cohort}.', '',
             '![Timing distribution](distribution.png)', '', '[Vector chart](distribution.svg) · [Full data](distribution.json) · [Phase data](distribution.csv)', '',
             '## Measurement method', '', *['- ' + note for note in DISTRIBUTION_NOTES], '',
             'Flow: shared input preparation → VM/image assembly → execution loop ⇄ cross-domain and MMU maintenance → finalization → cleanup → commit.',
             'Kernel startup, profile validation, directory initialization, domain entry and return execute Guest instructions. These stages have no separate timers. Their instruction shares cannot establish elapsed time.', '']
    for row in records:
        d, identity, product = row['diagnostic'], row['identity'], row['product']
        lines += [f"## {row['case_id']} / {row['group']}", '',
                  f"Evidence: {row['evidence_status']}; comparison identity: {row.get('comparison_status', 'not compared')}; transactions: {d['transaction_count']}.", '',
                  f"Build commit: `{identity['commit']}`; source SHA-256: `{identity['source_sha256']}`; {identity['source_status']}.", '',
                  f"Run parameters: {identity['parameters']}; plot arguments: `{json.dumps(parameters or {}, ensure_ascii=False)}`.", '',
                  f"Raw sequence: `{row['sequence']}`; SHA-256: `{row['raw_sha256']}`.", '',
                  ('Uninstrumented performance: unavailable. Diagnostic timings are not extrapolated.' if product is None else
                   f"Uninstrumented performance: {product['mean_ns']/1e6:.4f} ms/tx, {product['mean_tps']:.3f} TPS, {len(product['process_mean_ns'])} independent processes."), '',
                  f"Diagnostic service time: {d['service_mean_ns']/1e6:.4f} ms/tx. The nine exclusive phases below sum to this time.", '',
                  '| Phase | Exclusive ms/tx | Diagnostic service share | Outermost entries/tx | Status |', '| --- | ---: | ---: | ---: | --- |']
        for key, (label, _) in DISTRIBUTION_STAGES.items():
            ns = d['stage_mean_ns'][key]
            lines.append(f"| {label} | {ns/1e6:.6f} | {ns/d['service_mean_ns']*100:.2f}% | {d['stage_calls_mean'][key]:.2f} | {d['stage_status'][key]} |")
        lines += ['', 'Raw phase details (inclusive times include children and cannot be summed. See CSV/JSON for all phases):', '',
                  '| Raw phase / description | exclusive ms/tx | inclusive ms/tx | calls/tx |', '| --- | ---: | ---: | ---: |']
        for key, v in sorted(d['phase_mean'].items(), key=lambda pair: -pair[1]['exclusive_mean_ns']):
            lines.append(f"| `{key}` / {CHART_PHASE_LABELS.get(key, 'Unnamed subphase')} | {v['exclusive_mean_ns']/1e6:.6f} | {v['inclusive_mean_ns']/1e6:.6f} | {v['calls_mean']:.2f} |")
        lines += ['', '| Workload | Mean per transaction |', '| --- | ---: |']
        lines += [f"| {label} | {'N/A (not recorded)' if d['workload_mean'][key] is None else format(d['workload_mean'][key], ',.2f')} |"
                  for key, label in DISTRIBUTION_WORKLOAD.items()]
        guest = d['guest_counts']
        lines += ['', 'Guest Kernel lifecycle attribution (instruction counts):', '']
        if guest['status'] != 'RECORDED':
            lines += ['N/A: Guest PC/symbol attribution was not collected. For non-T6 scenarios such as Fib, pass the matching Kernel ELF with --kernel-symbols. d1/d2 require an extension to the T6 diagnostic protocol.']
        else:
            lines += ['| Guest phase | Instructions/tx | Entries/tx | LOAD/tx | STORE/tx |', '| --- | ---: | ---: | ---: | ---: |']
            for stage, label in DISTRIBUTION_GUEST_STAGES.items():
                counts = guest['stage_mean'][stage]
                lines.append('| ' + label + ' | ' + ' | '.join(f'{counts[k]:,.2f}' for k in ('steps', 'entries', 'loads', 'stores')) + ' |')
            lines += ['', '| Kernel functions by instructions executed | Instructions/tx | Entries/tx |', '| --- | ---: | ---: |']
            for symbol, counts in list(guest['function_mean'].items())[:20]:
                lines.append(f"| `{symbol}` | {counts['steps']:,.2f} | {counts['entries']:,.2f} |")
        lines += ['']
    (directory / 'distribution.md').write_text('\n'.join(lines) + '\n')
    distribution_plot(directory, document)
    return directory / 'distribution.png'


def distribution_plot(directory, document):
    """Plot product timings, exclusive phases, raw hotspots and work counters together."""
    os.environ.setdefault('MPLCONFIGDIR', str(ROOT / 'target/quick-perf-matplotlib'))
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except ImportError as error:
        raise ValueError('distribution plots require matplotlib. Use target/quick-perf-venv/bin/python') from error
    records = document['records']
    groups = defaultdict(list)
    for row in records:
        groups[row['case_id']].append(row)
    guest_rows = any(r['diagnostic']['guest_counts']['status'] == 'RECORDED' for r in records)
    per_case = 3 if guest_rows else 2
    height = (11 if guest_rows else 8) * len(groups) + 3.5
    with plt.rc_context({'font.family': 'DejaVu Sans', 'axes.unicode_minus': False, 'svg.fonttype': 'path'}):
        fig = plt.figure(figsize=(21, height), facecolor='white')
        grid = fig.add_gridspec(per_case * len(groups), 2, left=.07, right=.97, bottom=1.3/height,
                               top=1 - 2.1/height, hspace=.85, wspace=.35)
        fig.suptitle('Contract execution time | Uninstrumented performance and diagnostic attribution', fontsize=20, y=1-.18/height)
        identities = []
        for row in records:
            i = row['identity']
            identities.append(f"{row['group']} {row['case_id']} | commit={i['commit']} | source={i['source_sha256'][:16]} | {i['source_status']} | cpu={i.get('cpu', 'not recorded')}")
        fig.text(.07, 1-.65/height, '\n'.join(identities) +
                 f"\nGenerated: {document['generated_at']} | cohort={document['cohort']} | warmup={records[0]['diagnostic']['warmup']} | inputs={len(records)}; see distribution.md for all arguments",
                 fontsize=9, va='top')
        for index, (case, rows) in enumerate(groups.items()):
            labels = [r['group'] for r in rows]
            ax = fig.add_subplot(grid[per_case*index, 0])
            for x, row in enumerate(rows):
                p = row['product']
                if p is None:
                    ax.text(x, 0, 'RAW_ONLY\nNo uninstrumented evidence', ha='center', va='bottom')
                else:
                    value = p['mean_ns'] / 1e6
                    ax.bar(x, value, width=.55, color='#4c78a8' if row['group'] == 'S' else '#f58518')
                    ax.scatter([x] * len(p['process_mean_ns']), [v/1e6 for v in p['process_mean_ns']], color='#153448', s=20)
                    ax.text(x, value, f"{value:.3f} ms\n{p['mean_tps']:.2f} TPS", ha='center', va='bottom', fontsize=11)
            ax.set_xticks(range(len(rows)), labels)
            ax.set_ylim(0, max([r['product']['mean_ns']/1e6 for r in rows if r['product']] + [1]) * 1.4)
            ax.set_ylabel('Uninstrumented ms/tx (lower is faster); TPS (higher is faster)')
            if not any(r['product'] is not None for r in rows):
                ax.clear(); ax.axis('off')
                ax.text(.5, .5, 'RAW_ONLY: no independent uninstrumented evidence\nDiagnostic timings cannot establish product TPS',
                        transform=ax.transAxes, ha='center', va='center', fontsize=13, color='#6a6a6a')
            ax.set_title(f'{case}\nA  Product latency and throughput', loc='left')
            stage_grid = grid[per_case*index, 1].subgridspec(1, 2, width_ratios=[1, 2.3], wspace=.22)
            ax = fig.add_subplot(stage_grid[0, 0])
            for x, row in enumerate(rows):
                bottom = 0
                for key, (label, color) in DISTRIBUTION_STAGES.items():
                    value = row['diagnostic']['stage_mean_ns'][key] / 1e6
                    ax.bar(x, value, bottom=bottom, color=color, width=.55)
                    bottom += value
                ax.text(x, bottom, f'{bottom:.3f} ms', ha='center', va='bottom')
            ax.set_xticks(range(len(rows)), labels)
            ax.set_ylabel('Diagnostic ms/tx (includes probe overhead)')
            ax.set_title('B  Exclusive phases sum to diagnostic service time', loc='left')
            ax.set_ylim(0, max(r['diagnostic']['service_mean_ns']/1e6 for r in rows) * 1.2)
            ax = fig.add_subplot(stage_grid[0, 1]); ax.axis('off')
            data = []
            for key, (label, _) in DISTRIBUTION_STAGES.items():
                values = []
                for row in rows:
                    d = row['diagnostic']
                    ns = d['stage_mean_ns'][key]
                    status = {'NOT_APPLICABLE': '\nNot applicable', 'NOT_OBSERVED': '\nUnobserved'}.get(d['stage_status'][key], '')
                    values.extend([f'{ns/1e6:.6f}{status}', f"{ns/d['service_mean_ns']*100:.2f}%"])
                data.append(['', label, *values])
            data.append(['', 'Total diagnostic service time', *[value for row in rows
                        for value in (f"{row['diagnostic']['service_mean_ns']/1e6:.6f}", '100.00%')]])
            headers = ['', 'Phase', *[value for group in labels
                                     for value in (f'{group} Time\n(ms/tx)', f'{group} Share')]]
            table = ax.table(cellText=data, colLabels=headers,
                             colWidths=[.035, .365]+[.34/len(rows), .26/len(rows)]*len(rows),
                             cellLoc='right', bbox=[0, 0, 1, 1])
            table.auto_set_font_size(False); table.set_fontsize(8)
            colors = [color for _, color in DISTRIBUTION_STAGES.values()]
            for (r, c), cell in table.get_celld().items():
                cell.set_edgecolor('white')
                cell.set_facecolor('#dce9f3' if r in (0, len(data)) else '#f0f5f9' if r % 2 else 'white')
                if c == 0 and 1 <= r <= len(colors):
                    cell.set_facecolor(colors[r-1])
                if c == 1:
                    cell.get_text().set_ha('left')
                if r in (0, len(data)):
                    cell.get_text().set_weight('bold')
            ax = fig.add_subplot(grid[per_case*index+1, 0])
            phases = sorted({p for r in rows for p in r['diagnostic']['phase_mean']},
                            key=lambda p: -max(r['diagnostic']['phase_mean'].get(p, {}).get('exclusive_mean_ns', 0) for r in rows))[:7]
            for x, row in enumerate(rows):
                offset = (x - (len(rows)-1)/2) * .32
                values = [row['diagnostic']['phase_mean'].get(p, {}).get('exclusive_mean_ns', 0)/1e6 for p in phases]
                ax.barh([i + offset for i in range(len(phases))], values, height=.3, label=row['group'],
                        color='#4c78a8' if row['group'] == 'S' else '#f58518')
            ax.set_yticks(range(len(phases)), [p+'\n'+CHART_PHASE_LABELS.get(p, 'Subphase (raw name)') for p in phases], fontsize=8)
            ax.invert_yaxis(); ax.legend(); ax.set_xlabel('Exclusive ms/tx by raw phase (diagnostic)')
            ax.set_title('C  Exclusive hotspots by raw phase (same time as B)', loc='left')
            ax = fig.add_subplot(grid[per_case*index+1, 1]); ax.axis('off')
            data = [[label, *['N/A' if r['diagnostic']['workload_mean'][key] is None else
                             f"{r['diagnostic']['workload_mean'][key]:,.1f}" for r in rows]]
                    for key, label in DISTRIBUTION_WORKLOAD.items()]
            table = ax.table(cellText=data, colLabels=['Work per transaction', *labels], colWidths=[.65]+[.35/len(rows)]*len(rows),
                             cellLoc='left', bbox=[0, 0, 1, 1])
            table.auto_set_font_size(False); table.set_fontsize(9)
            for (r, c), cell in table.get_celld().items():
                cell.set_edgecolor('white'); cell.set_facecolor('#dce9f3' if r == 0 else '#f0f5f9' if r % 2 else 'white')
            ax.set_title('D  Guest instructions and maintenance counts', loc='left', pad=14)
            if guest_rows:
                ax = fig.add_subplot(grid[per_case*index+2, 0])
                guest_stages = list(DISTRIBUTION_GUEST_STAGES)
                for x, row in enumerate(rows):
                    guest = row['diagnostic']['guest_counts']
                    if guest['status'] != 'RECORDED':
                        continue
                    offset = (x-(len(rows)-1)/2)*.32
                    ax.barh([i+offset for i in range(len(guest_stages))],
                            [guest['stage_mean'][k]['steps'] for k in guest_stages], height=.3,
                            label=row['group'], color='#4c78a8' if row['group']=='S' else '#f58518')
                ax.set_yticks(range(len(guest_stages)), [DISTRIBUTION_GUEST_STAGES[k] for k in guest_stages], fontsize=9)
                ax.invert_yaxis(); ax.legend(); ax.set_xlabel('Guest instructions/tx (counts)')
                ax.set_title('E  Guest Kernel lifecycle by executed PC', loc='left')
                ax = fig.add_subplot(grid[per_case*index+2, 1]); ax.axis('off')
                data = []
                for stage in guest_stages:
                    values = []
                    for row in rows:
                        guest = row['diagnostic']['guest_counts']
                        if guest['status'] != 'RECORDED':
                            values.append('N/A')
                        else:
                            counts = guest['stage_mean'][stage]
                            values.append(f"{counts['entries']:,.1f} / {counts['loads']:,.1f} / {counts['stores']:,.1f}")
                    data.append([DISTRIBUTION_GUEST_STAGES[stage], *values])
                table = ax.table(cellText=data, colLabels=['Phase', *[g+': entries / LOAD / STORE' for g in labels]],
                                 cellLoc='left', bbox=[0, 0, 1, .9])
                table.auto_set_font_size(False); table.set_fontsize(8)
                for (r, c), cell in table.get_celld().items():
                    cell.set_edgecolor('white'); cell.set_facecolor('#dce9f3' if r==0 else '#f0f5f9' if r%2 else 'white')
                ax.set_title('F  Guest phase entries and memory operations per tx', loc='left')
        fig.text(.07, .1/height,
                 'Diagnostic shares do not predict release performance. Inclusive parent and child times overlap. S may include cross-domain loading and maintenance in its execution loop.\n'
                 'Kernel startup, profile validation, directory initialization, domain entry and return have no separate timers. See distribution.md/json/csv for raw phases, status, identity and arguments.\n'
                 'RAW_ONLY does not establish contract acceptance.', fontsize=9, va='bottom')
        fig.savefig(directory / 'distribution.png', dpi=160, bbox_inches='tight')
        fig.savefig(directory / 'distribution.svg', bbox_inches='tight')
        plt.close(fig)


def distribution_main(argv=None):
    parser = argparse.ArgumentParser(prog='host_mmu_p.py p1 distribution',
        description='Plot contract lifecycle timings offline. Combine matching S/H diagnose directories or import sequences with mmu_profile (RAW_ONLY).')
    parser.add_argument('inputs', nargs='*', type=Path, help='Completed p1 diagnose directory. Supply both S and H to compare')
    parser.add_argument('--sequence', action='append', default=[], type=Path, help='Diagnostic sequence.json (repeatable), without workload acceptance')
    parser.add_argument('--directory', type=Path, help='New output directory; by default archive by Shanghai date under target/Txplane-perf-record/')
    parser.add_argument('--case', action='append', default=[], help='Report only the specified scenario (repeatable)')
    parser.add_argument('--cohort', choices=('cold', 'second', 'steady', 'all'), default='steady', help='all includes every non-deploy transaction in a custom sequence')
    parser.add_argument('--warmup', type=int, default=3, help='Number of non-deploy transactions to skip for steady (fixed at 3 for diagnose directories)')
    args = parser.parse_args(argv)
    try:
        args.directory = args.directory or performance_output(ROOT, 'mmu-distribution')
        require(args.inputs or args.sequence, 'Supply at least one diagnostic directory or --sequence')
        require(not args.directory.exists(), 'Output directory already exists. Choose a new directory')
        rows = distribution_records(args.inputs, args.sequence, args.case, args.cohort, args.warmup)
        print(distribution_write(args.directory.resolve(), rows, args.cohort,
                                 {'inputs': [str(p.resolve()) for p in args.inputs],
                                  'sequences': [str(p.resolve()) for p in args.sequence],
                                  'case': args.case, 'cohort': args.cohort, 'warmup': args.warmup}))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f'distribution: {error}', file=sys.stderr)
        return 1


def diagnose_summary(output, cases, diagnostics, timings, repetitions, group='H'):
    """Require the whole planned population; compare business evidence before averaging."""
    require(group in ACTIVE_CONFIGS, 'diagnose only supports S/H')
    backend = GROUPS[group][1]
    label = 'Host MMU' if group == 'H' else 'Software MMU'
    require(set(diagnostics) == {group + ':' + case['id'] for case in cases}, 'incomplete diagnostic population')
    require(len(timings) == len(cases) * repetitions, 'incomplete timing population')
    process_ids, summaries = set(), []
    for case in cases:
        oracle = diagnostics[group + ':' + case['id']]
        require(oracle['status'] == 'PASS' and not oracle['profile']['overflowed'], 'invalid/overflowed diagnostic')
        selected = [item for item in timings if item['case_id'] == case['id']]
        require(len(selected) == repetitions and {item['repetition'] for item in selected} == set(range(repetitions)),
                'missing/duplicate timing repetition')
        for item in [oracle, *selected]:
            require(item.get('group') == group and item.get('loop') == LOOPS[backend], 'capture backend/loop mismatch')
            require(item['status'] == 'PASS' and item['semantic_sha256'] == oracle['semantic_sha256'],
                    'diagnostic/timing business evidence differs')
            require(item['process_instance_id'] and item['process_instance_id'] not in process_ids,
                    'reused process across diagnostic/timing captures')
            process_ids.add(item['process_instance_id'])
        cohorts_summary = {}
        for name in ('cold', 'second', 'steady'):
            values = [statistics.mean(item['cohorts'][name]['service_ns']) for item in selected]
            cohorts_summary[name] = {'process_mean_ns': values, 'mean_ns': statistics.mean(values),
                                    'median_ns': statistics.median(values)}
        summaries.append({'case_id': case['id'], 'cohorts': cohorts_summary})
    result = {'schema': 'txplane.host-mmu.diagnose-report.v1', 'status': 'COMPLETED', 'semantic_gate': 'PASS',
              'group': group, 'memory_backend': backend,
              'scope': 'current-version engineering diagnosis; no AA/AB admission or full functional acceptance',
              'diagnostics': diagnostics, 'timings': timings, 'cases': summaries}
    write_json(output / 'report.json', result)
    hotspots_main([str(output)])
    lines = [f'# {label} scenario diagnostics', '', f'Backend: {group} / {backend}. Status: COMPLETED. Diagnostic and uninstrumented runs agree on workload evidence.', '',
             'Engineering diagnostics for the current version. Version comparisons, full acceptance and A/A were not run. CPU settings were left unchanged.',
             'One diagnostic run per scenario. Uninstrumented timings use fresh processes. Phase means are calculated per process, then averaged across processes.',
             'cold = call 1, second = call 2, steady = calls 4–8. Deployment is recorded separately. Call 3 is excluded from steady.', '',
             '| Scenario | Uninstrumented processes | cold ms | second ms | steady ms |', '| --- | --- | --- | --- | --- |']
    for item in summaries:
        times = ' | '.join(f"{item['cohorts'][name]['mean_ns'] / 1e6:.4f}" for name in ('cold', 'second', 'steady'))
        lines.append(f"| {item['case_id']} | {repetitions} | {times} |")
    details = 'exclusive phase times, system interface calls, time, page coverage and reuse hits' if group == 'H' else 'exclusive software loop and other phase times, translation timings and cache hits'
    lines += ['', f'See [hotspots.md](hotspots.md) for {details}.',
              'Diagnostic timings include probe overhead. Nested phase and cost timings overlap.', '',
              '## Raw evidence', '', '- `raw/diagnostic/<Scenario>/sequence.json`: per-transaction MMU data.',
              '- `raw/timing/<Scenario>/repeat-*/sequence.json`: independent uninstrumented timings.',
              '- Each raw directory contains the request, command, capture, stdout and stderr.',
              f'- `builds/{group}/driver`: saved uninstrumented executable. `builds/{group}-diagnostic/driver`: diagnostic executable.',
              f'- `guests.json`: build locations and hashes for the selected contracts and Kernel. Guest builds are cached in `target/quick-perf-builds/{backend}/`.',
              '- `builds.json`, `source-files.json` and `run.json`: program, source, plan and tool identities.',
              '- Recompute hotspots offline: `python3 -B scripts/diagnostics/host_mmu_p.py p1 hotspots <run-output-directory>`.']
    (output / 'summary.md').write_text('\n'.join(lines) + '\n')
    diagnose_chart(output)
    distribution_write(output, distribution_records([output]), parameters={'automatic': 'p1 diagnose', 'cohort': 'steady', 'warmup': 3})
    with (output / 'summary.md').open('a') as stream:
        stream.write('\n## Chart overview\n\n![Diagnostic overview](overview.png)\n\n[Parameters](overview.md) · [Vector chart](overview.svg)\n\n[Lifecycle timing distribution](distribution.md) · [Distribution chart](distribution.png)\n')
    return result


def diagnose_run(args, quick, cases, output):
    group = args.backend
    backend = GROUPS[group][1]
    metadata = {'schema': 'txplane.host-mmu.diagnose-run.v1', 'status': 'BUILDING', 'cases': cases,
                'started_at': datetime.now().astimezone().isoformat(timespec='seconds'),
                'cpu': args.cpu, 'repetitions': args.repetitions, 'timeout': args.timeout,
                'rebuild': args.rebuild, 'memory_backend': backend, 'group': group,
                'diagnostic_target': str(args.diagnostic_target.resolve())
                    if getattr(args, 'diagnostic_target', None) is not None else None,
                'tools': {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in
                          [Path(__file__), ROOT / 'scripts/quick-perf.py', ROOT / 'scripts/performance/quick_perf_driver.py',
                           *sorted(SUPPORT.glob('*.py'))]}}
    write_json(output / 'run.json', metadata)
    try:
        kernel_symbols = None
        if getattr(args, 'kernel_symbols', None) is not None:
            source_symbols = args.kernel_symbols.resolve()
            data = source_symbols.read_bytes()
            symbols_path = output / 'inputs/kernel-symbols.elf'
            symbols_path.parent.mkdir()
            symbols_path.write_bytes(data)
            kernel_symbols = {'path': str(symbols_path), 'sha256': sha(data)}
            metadata['kernel_symbols'] = {**kernel_symbols, 'original_path': str(source_symbols)}
            write_json(output / 'run.json', metadata)
        # prepare_builds/build_driver acquire the performance lease themselves;
        # keep the acceptance compiler lease without recursively taking that lease.
        with compiler_idle():
            guests, drivers = diagnose_builds(quick, cases, output, args.rebuild, group,
                **({'cargo_target': args.diagnostic_target} if getattr(args, 'diagnostic_target', None) is not None else {}))
        metadata['status'] = 'MEASURING'
        write_json(output / 'run.json', metadata)
        diagnostics, timings = {}, []
        with exclusive(), compiler_idle():
            diagnose_inputs(guests, drivers, group)
            for case in cases:
                print('MMU diagnostic', case['id'], flush=True)
                folder = output / 'raw/diagnostic' / case['id']
                item = capture(quick, case, guests, drivers['diagnostic'], group, folder, args.cpu, args.timeout,
                               **({'kernel_symbols': kernel_symbols} if kernel_symbols is not None else {}))
                diagnostics[group + ':' + case['id']] = item
                write_json(output / 'diagnostics.json', diagnostics)
                analyzed = hotspots_analyze_sequence(read(folder / 'sequence.json'))
                require(all(row['status'] == 'RECORDED' for row in analyzed.values()), 'incomplete/overflowed MMU cost evidence')
                if group == 'H':
                    require(all(row['mapping_cost_counter_mean'] is not None for row in analyzed.values()), 'missing Host cost evidence')
                else:
                    require(all(analyzed[name]['exclusive_mean_ns'].get('software_loop', 0) > 0
                                and analyzed[name]['software_cost_mean'] is not None
                                and all(v is not None for v in analyzed[name]['software_counter_mean'].values())
                                for name in ('cold', 'second', 'steady')), 'missing Software cost evidence')
                for repetition in range(args.repetitions):
                    print('Uninstrumented timing', case['id'], repetition + 1, flush=True)
                    timed = capture(quick, case, guests, drivers['product'], group,
                                    output / 'raw/timing' / case['id'] / f'repeat-{repetition + 1:02}',
                                    args.cpu, args.timeout, repetition)
                    require(timed['semantic_sha256'] == item['semantic_sha256'], 'timed business/state/Gas differs from diagnostic')
                    timings.append({'case_id': case['id'], 'repetition': repetition, **timed})
                    write_json(output / 'timings.json', timings)
            diagnose_inputs(guests, drivers, group)
            if kernel_symbols is not None:
                require(sha(Path(kernel_symbols['path']).read_bytes()) == kernel_symbols['sha256'],
                        'Frozen Kernel symbol file has changed')
        for name, digest in metadata['tools'].items():
            require(sha((ROOT / name).read_bytes()) == digest, 'analysis tool changed during run')
        diagnose_summary(output, cases, diagnostics, timings, args.repetitions, group)
        metadata['status'] = 'COMPLETED'
        write_json(output / 'run.json', metadata)
        print(output / 'summary.md', flush=True)
        return 0
    except (ValueError, OSError, KeyError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        metadata.update(status='INTERRUPTED' if isinstance(error, KeyboardInterrupt) else 'FAILED', error=str(error))
        write_json(output / 'run.json', metadata)
        write_json(output / 'error.json', {'status': metadata['status'], 'error': str(error)})
        # A partial capture must never retain a successful semantic gate/report.
        write_json(output / 'report.json', {'status': metadata['status'], 'semantic_gate': 'FAIL', 'error': str(error)})
        label = 'Host MMU' if group == 'H' else 'Software MMU'
        (output / 'summary.md').write_text(f'# {label} Diagnostics incomplete\n\n' + str(error) + '\n\nRaw logs retained. Partial samples are excluded from the summary.\n')
        print(f'diagnose: {error}; evidence: {output}', file=sys.stderr)
        return 130 if isinstance(error, KeyboardInterrupt) else 1


def diagnose_main(argv=None):
    parser = argparse.ArgumentParser(prog='host_mmu_p.py p1 diagnose', description=DIAGNOSE_HELP,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--backend', choices=ACTIVE_CONFIGS, default='H', help='Select one backend: S (software only) or H (Host only, default)')
    parser.add_argument('--case', action='append', default=[], help='Scenario ID (repeatable). Prepare only the required contract groups')
    parser.add_argument('--list', action='store_true', help='List scenarios and exit')
    parser.add_argument('--directory', type=Path, help='New output directory (default: archive by Shanghai date under target/Txplane-perf-record/)')
    parser.add_argument('--cpu', type=int, help='Logical CPU for test processes. Frequency settings are preserved')
    parser.add_argument('--repetitions', type=int, default=3, help='Independent uninstrumented processes per scenario (default: 3)')
    parser.add_argument('--timeout', type=int, default=180, help='Timeout in seconds per process (default: 180)')
    parser.add_argument('--rebuild', action='store_true', help='Skip the Guest build cache. Cargo/Make may still build incrementally')
    parser.add_argument('--kernel-symbols', type=Path,
                        help='Optional matching unstripped Kernel ELF for Guest instruction attribution outside T6. The VM verifies the loaded contents')
    parser.add_argument('--diagnostic-target', type=Path,
                        help='Optional Cargo cache for the diagnostic executable. Source and features are verified and the executable is copied for this run. Old measurements are not reused')
    args = parser.parse_args(argv)
    quick = build_survey_module()
    panel = quick.cases()
    if args.list:
        for case in panel:
            print(f"{case['id']:42} {case.get('label', case['id'])}")
        return 0
    names = args.case
    if not names or len(names) != len(set(names)) or not set(names) <= {c['id'] for c in panel}:
        parser.error('Use --case to specify valid, distinct scenarios. See --list')
    if args.cpu is None or args.cpu not in os.sched_getaffinity(0):
        parser.error('Select an available CPU with --cpu')
    if args.repetitions < 1 or args.timeout < 1:
        parser.error('--repetitions and --timeout must be positive')
    if args.kernel_symbols is not None and not args.kernel_symbols.is_file():
        parser.error('--kernel-symbols must point to an existing unstripped Kernel ELF')
    if args.kernel_symbols is not None and any(c.get('batch') == 't6' for c in panel if c['id'] in names):
        parser.error('T6 requests do not yet support Guest symbol diagnostics. For d1/d2, omit --kernel-symbols and use MMU phase timings')
    args.directory = args.directory or performance_output(ROOT, 'mmu-diagnose-' + args.backend)
    output = args.directory.resolve()
    if output.exists():
        parser.error('Output directory already exists. Choose a new directory to preserve existing evidence')
    output.mkdir(parents=True)
    return diagnose_run(args, quick, [c for c in panel if c['id'] in names], output)


def p1_main(argv=None):
    parser = argparse.ArgumentParser(
        prog="host_mmu_p.py p1",
        description="P1 build, measurement, reporting, environment control and diagnostics",
        epilog="controlled previews by default. Enable environment observations with measure --host-observations. Statistics are calculated during measure/report.")
    handlers = {"build": lambda args: candidate_build_main(args, stage="p1"), "measure": p1_core_main, "report": p1_core_main,
                "diagnose": diagnose_main, "chart": chart_main, "distribution": distribution_main,
                "controlled": controlled_main, "hotspots": hotspots_main,
                "noise": noise_main, "verify": verify_main, "preflight": preflight_main}
    parser.add_argument("command", choices=tuple(handlers))
    parser.add_argument("arguments", nargs=argparse.REMAINDER, help="Arguments for the selected command. Append --help for details")
    args = parser.parse_args(argv)
    forwarded = [args.command, *args.arguments] if args.command in ("measure", "report") else args.arguments
    result = handlers[args.command](forwarded)
    return 0 if result is None else result


# Build both arms from their selected sources.
def candidate_snapshot(out, baseline, stage):
    require(stage in ("p1", "p2", "p3", "p4"), "unsupported candidate stage")
    before = source_files()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    baseline = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", baseline + "^{commit}"], cwd=ROOT, text=True).strip()
    sources = out / "sources"
    sources.mkdir()
    records = {}
    for arm, commit in (("B0", baseline), ("B1", revision)):
        folder = sources / arm
        folder.mkdir()
        archive = sources / (arm + ".tar")
        with archive.open("wb") as stream:
            subprocess.run(["git", "archive", "--format=tar", commit], cwd=ROOT,
                           stdout=stream, check=True)
        subprocess.run(["tar", "-xf", str(archive), "-C", str(folder)], check=True)
        if arm == "B1":
            names = subprocess.check_output(
                ["git", "diff", "HEAD", "--name-only", "-z"], cwd=ROOT).split(b"\0")
            names += subprocess.check_output(
                ["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=ROOT).split(b"\0")
            for raw in set(names) - {b""}:
                name = os.fsdecode(raw)
                source, target = ROOT / name, folder / name
                if source.is_file():
                    require(source.resolve().is_relative_to(ROOT), "external source symlink")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target)
                elif target.is_file():
                    target.unlink()  # Only inside the newly created private snapshot.
        inputs = {str(p.relative_to(folder)): sha(p.read_bytes())
                  for p in folder.rglob("*") if p.is_file()}
        records[arm] = {"commit": commit, "path": str(folder), "archive_sha256": sha(archive.read_bytes()),
                        "source_files": inputs, "source_sha256": sha(encoded(inputs)),
                        "baseline_adapter_sha256": None}
    require(source_files() == before, "source changed while snapshotting")
    write_json(out / "sources.json", records)
    write_json(out / (stage + ".json"), {
        "schema": f"txplane.host-mmu.{stage}-build.v1", "baseline_commit": baseline,
        "arm_definition": {"B0": f"pre-{stage.upper()} commit; no adapter", "B1": "current working tree"},
        "builder_sha256": sha(Path(__file__).read_bytes()),
        "performance_admission": "requires P1 A/A precision and paired equivalence gates",
    })
    return records


def p2_snapshot(out, baseline):
    return candidate_snapshot(out, baseline, "p2")


def candidate_build_main(argv=None, *, stage="p2"):
    parser = argparse.ArgumentParser(prog=f"host_mmu_p.py {stage} build", description=f"{stage.upper()}: six independent builds covering before/after S, H and diagnostic binaries")
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--baseline", required=True, help="explicit pre-optimization commit")
    parser.add_argument("--guest-root", type=Path, required=True)
    args = parser.parse_args(argv)
    root = args.directory.resolve()
    root.mkdir()
    sources = candidate_snapshot(root, args.baseline, stage)
    build_freeze_guests(args.guest_root.resolve(), root)
    write_json(root / "toolchains.json", {name: subprocess.check_output(command, text=True).strip()
        for name, command in {"rustc": ["rustc", "-Vv"], "cargo": ["cargo", "-V"],
                              "linker": ["cc", "--version"], "kernel": ["uname", "-a"]}.items()})
    results = {}
    with exclusive():
        for arm in ("B0", "B1", "diagnostic"):
            results[arm] = {}
            for config in ACTIVE_CONFIGS:
                print("Build", stage.upper(), arm, config, flush=True)
                source_arm = "B1" if arm == "diagnostic" else arm
                results[arm][config] = build_driver(
                    root / "builds" / source_arm, sources[source_arm], config, arm == "diagnostic")
                write_json(root / "builds.json", results)


def p2_build_main(argv=None):
    return candidate_build_main(argv, stage="p2")


# P2 measurements use the fixed publication scenarios, panel contract and P1 thresholds.
P2_MEASURE_HELP = """Run S/H A/A and A/B comparisons on frequent P2 publication scenarios to check the net benefit of local reuse.
Usage from the repository root:
    python3 -B scripts/diagnostics/host_mmu_p.py p2 measure --directory <p2-build-directory> --run targets-new --groups S,H --cpu 8 --host-observations
    python3 -B scripts/diagnostics/host_mmu_p.py p2 report <same-build-directory>/targets-new
Scenarios are fixed to create-8 and d1-separate-c8-b4. The command has no --cells or --phase option.
The default is seven independent process pairs per comparison using P1 thresholds. Prepare the binaries first and use a new run directory.
See summary.md/report.json. INCONCLUSIVE can also exit with status 0. Use
p2 report to recompute this panel and verify p2-panel.json. A regular P1 report does not perform this check. If the full tool hash
changes (including comment edits), use the matching historical tool to verify the original evidence.
Tool tests: python3 -B scripts/tests/test_host_mmu_p.py p2
"""


P2_TARGET_CELLS = ("create-8", "d1-separate-c8-b4")


P2_FORMAL_CELLS = (*FORMAL_CELLS, *P2_TARGET_CELLS)


def p2_panel_contract():
    return {"schema": "txplane.host-mmu.p2-panel.v1",
            "tool_sha256": sha(Path(__file__).read_bytes()),
            "formal_cells": list(P2_FORMAL_CELLS), "policy": POLICY,
            "selection": "publication-heavy targets identified by P1 cost observations; P1 controls retained separately"}


@contextmanager
def p2_target_panel():
    """Enable P2 scenarios temporarily and restore the P1 selection on exit."""
    global FORMAL_CELLS
    previous = FORMAL_CELLS
    FORMAL_CELLS = P2_FORMAL_CELLS
    try:
        yield
    finally:
        FORMAL_CELLS = previous


def p2_replay(folder):
    require(read(folder / "p2-panel.json") == p2_panel_contract(), "P2 panel/tool/policy changed")
    with p2_target_panel():
        return report(folder)


def panel_measure_main(argv=None, *, stage="p2"):
    panels = {
        "p2": (p2_panel_contract, p2_target_panel, p2_replay, P2_TARGET_CELLS, P2_MEASURE_HELP),
        "p3": (p3_panel_contract, p3_target_panel, p3_replay, P3_TARGET_CELLS, P3_MEASURE_HELP),
        "p4": (p4_panel_contract, p4_target_panel, p4_replay, P4_TARGET_CELLS, P4_MEASURE_HELP),
    }
    require(stage in panels, "unsupported panel stage")
    contract_fn, panel_scope, replay, targets, description = panels[stage]
    parser = argparse.ArgumentParser(prog=f"host_mmu_p.py {stage}", description=description,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("measure", description=description,
                              formatter_class=argparse.RawDescriptionHelpFormatter)
    run.add_argument("--directory", type=Path, required=True)
    run.add_argument("--run", default=stage + "-targets-" + str(time.time_ns()))
    run.add_argument("--cpu", type=int, required=True)
    run.add_argument("--groups", type=fixed_backend_groups, default=','.join(ACTIVE_CONFIGS), help='S and H only (default S,H)')
    run.add_argument("--pairs", type=int, default=7)
    run.add_argument("--timeout", type=int, default=180)
    run.add_argument("--host-observations", action="store_true")
    run.add_argument("--require-controlled-frequency", action="store_true")
    run.add_argument("--wait-for-builds", action="store_true")
    recalc = commands.add_parser("report", description="Validate the panel contract and raw evidence before recomputing the report. Historical records require a matching tool hash.")
    recalc.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    if args.command == "report":
        result = replay(args.directory.resolve())
    else:
        args.phase, args.cells = "paired", ",".join(targets)
        args.host_observations |= args.require_controlled_frequency
        folder = args.directory.resolve() / args.run
        require(not folder.exists(), "choose a fresh run name")
        # Record the panel before any process is measured, even on interruption.
        contract = contract_fn()
        with (folder.parent / (folder.name + f".{stage}-panel.json")).open("xb") as stream:
            stream.write(encoded(contract))
        with panel_scope():
            try:
                result = measure(args)
            finally:
                if folder.is_dir():
                    write_json(folder / f"{stage}-panel.json", contract)
    return int(result["status"] == "FAIL")


def p2_measure_main(argv=None):
    return panel_measure_main(argv, stage="p2")


def p2_main(argv=None):
    parser = argparse.ArgumentParser(prog="host_mmu_p.py p2", description="P2 builds, paired scenario runs and report regeneration")
    parser.add_argument("command", choices=("build", "measure", "report"))
    parser.add_argument("arguments", nargs=argparse.REMAINDER, help="Arguments for the selected command")
    args = parser.parse_args(argv)
    if args.command == "build":
        return p2_build_main(args.arguments)
    return p2_measure_main([args.command, *args.arguments])


# P3: bound donor lookup, fix the cross-domain target and retain the P1 performance thresholds.
P3_TARGET_CELLS = ("d1-separate-c8-b4", "d2-full-c8-b4")
P3_FORMAL_CELLS = (*FORMAL_CELLS, *P3_TARGET_CELLS)
P3_MEASURE_HELP = """Measure cross-domain A/A, A/B and independent diagnostics for the P3 donor-selection candidate.
Usage from the repository root:
    python3 -B scripts/diagnostics/host_mmu_p.py p3 build --directory target/p3-new --baseline <ref> --guest-root <frozen-guest-directory>
    python3 -B scripts/diagnostics/host_mmu_p.py p3 measure --directory target/p3-new --run targets --cpu 8
    python3 -B scripts/diagnostics/host_mmu_p.py p3 report target/p3-new/targets
Scenarios: d1-separate-c8-b4 and d2-full-c8-b4. Full functional acceptance is separate. A run may produce no multi-donor hits.
Inspect host_donor_candidates_examined/selections/exact_selections. These count choices during preparation.
Installation and performance gains require separate evidence. Release runs use no probes. Use p1 measure for software controls.
Tool tests: python3 -B scripts/tests/test_host_mmu_p.py p3 -v.
"""


def p3_panel_contract():
    return {"schema": "txplane.host-mmu.p3-panel.v1",
            "tool_sha256": sha(Path(__file__).read_bytes()),
            "formal_cells": list(P3_FORMAL_CELLS), "policy": POLICY,
            "selection": "cross-domain donor targets; P1 controls retained separately"}


@contextmanager
def p3_target_panel():
    global FORMAL_CELLS
    previous = FORMAL_CELLS
    FORMAL_CELLS = P3_FORMAL_CELLS
    try:
        yield
    finally:
        FORMAL_CELLS = previous


def p3_replay(folder):
    require(read(folder / "p3-panel.json") == p3_panel_contract(), "P3 panel/tool/policy changed")
    with p3_target_panel():
        return report(folder)


def p3_main(argv=None):
    parser = argparse.ArgumentParser(prog="host_mmu_p.py p3", description=P3_MEASURE_HELP,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("build", "measure", "report"))
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.command == "build":
        return candidate_build_main(args.arguments, stage="p3")
    return panel_measure_main([args.command, *args.arguments], stage="p3")


# P4 H3: inline the successful Host scalar-access branch. Record it separately from the P3 donor panel.
P4_TARGET_CELLS = (*FORMAL_CELLS, "fib-10", "memory-4-sequential-read")
P4_FORMAL_CELLS = P4_TARGET_CELLS
P4_MEASURE_HELP = """Compare the P4 HostLoop success path using S/H A/A and A/B across compute, memory and short calls.
From the repository root (recommended interpreter: target/quick-perf-venv/bin/python):
    python3 -B scripts/diagnostics/host_mmu_p.py p4 build --directory target/p4-new --baseline <ref> --guest-root <frozen-guest-directory>
    python3 -B scripts/diagnostics/host_mmu_p.py p4 measure --directory target/p4-new --run targets-01 --cpu 8 --host-observations
    python3 -B scripts/diagnostics/host_mmu_p.py p4 report target/p4-new/targets-01
build creates six independent release binaries for before/after S, H and diagnostics. measure uses existing builds and preserves frequency/Boost settings.
Fixed scenarios: minimal, compute-10000, memory-4-permuted-increment, fib-10 and memory-4-sequential-read.
P1 noise and software guard thresholds apply. Full functional acceptance and Host reference/segment comparisons are separate.
The 20 quick-perf scenarios provide an engineering survey. Tool tests: python3 -B scripts/tests/test_host_mmu_p.py p4 -v.
"""


def p4_panel_contract():
    return {"schema": "txplane.host-mmu.p4-panel.v1",
            "tool_sha256": sha(Path(__file__).read_bytes()),
            "formal_cells": list(P4_FORMAL_CELLS), "policy": POLICY,
            "selection": "H3 scalar completion; short/compute/memory controls plus fetch/read targets"}


@contextmanager
def p4_target_panel():
    global FORMAL_CELLS
    previous = FORMAL_CELLS
    FORMAL_CELLS = P4_FORMAL_CELLS
    try:
        yield
    finally:
        FORMAL_CELLS = previous


def p4_replay(folder):
    require(read(folder / "p4-panel.json") == p4_panel_contract(), "P4 panel/tool/policy changed")
    with p4_target_panel():
        return report(folder)


def p4_main(argv=None):
    if argv and argv[0] == 'bb1':
        return bb1_main(argv[1:])
    parser = argparse.ArgumentParser(prog="host_mmu_p.py p4", description=P4_MEASURE_HELP,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("build", "measure", "report"))
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.command == "build":
        return candidate_build_main(args.arguments, stage="p4")
    return panel_measure_main([args.command, *args.arguments], stage="p4")


BB1_DEFAULT_CASES = ('minimal', 'compute-10000', 'd1-separate-c8-b4', 'd2-full-c8-b4',
                     'market-swap-series-8', 'create-8')
BB1_CASES = (*BB1_DEFAULT_CASES, 'fib-10')
BB1_QUICK_CASES = ('fib-10', 'd1-separate-c8-b4')
BB1_QUICK_SCHEMA = 'txplane.host-mmu.bb1-quick-run.v1'
BB1_QUICK_TOOL_FILES = {'scripts/diagnostics/host_mmu_p.py', 'scripts/tests/test_host_mmu_p.py'}
BB1_HELP = """Profile hardware hotspots in the current BB1 release, run matching diagnostics and compare S/H before and after. CPU settings are preserved. A/A is skipped.
quick/compare retain the historical screening protocol. Use the current protocol for acceptance.
Use paired for current optimizations: nine pairs for initial screening and eleven for independent confirmation by default. The decision uses median TPS. Means and all slow samples are reported.
Example: p4 bb1 paired --directory <frozen-comparison-directory> --run initial-01 --cpu 28. For confirmation, add --confirm initial-01 --run confirm-01.
Compare HEAD to the working tree without preparing build/guests.json:
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 compare --directory target/host-mmu-next --run compare-01 --cpu 10
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 compare --directory target/host-mmu-next --run compare-02 --cpu 10 --reuse
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 report --directory target/host-mmu-next --run compare-01
compare measures fib-10 and d1-separate-c8-b4 in order: S/HEAD, S/working tree, H/HEAD, H/working tree.
--repetitions defaults to 3. Each version retains its executable, Kernel/BPA/dependency images and source. --reuse measures existing artifacts without compiling.
After an interrupted build, use --resume with a new --run to finish preparing frozen versions. Failed logs are retained. Subsequent edits and failed-transaction retries are excluded.
Verified artifacts in the same directory are reused automatically. Choose a new --directory after changes to HEAD or source. Explicit --reuse measures the frozen versions.
Only the two selected cases run. Preparing the normal contract build also prepares some shared dependencies.
Sequential groups provide a quick screen. The report lists TPS, relative change and agreement on inputs, workload, gas and instructions.
Example from the repository root (build before, edit, then build after):
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 build --directory target/bb1-new --arm before --guest-manifest <guests.json>
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 diagnose --directory target/bb1-new --arm before --cpu 10
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 profile --directory target/bb1-new --arm before --cpu 10 --sudo-perf
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 build --directory target/bb1-new --arm after
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 diagnose --directory target/bb1-new --arm after --cpu 10
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 measure --directory target/bb1-new --cpu 10
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 report --directory target/bb1-new
build defaults to H/S/diagnostic. Add diagnostics with --kinds diagnostic. Existing artifacts are protected.
profile defaults to 128 transactions each for d1 and d2. --sudo-perf elevates only perf. The Guest runs as the current user.
Whole-process cycles:u samples do not determine steady-state wall time. measure separately runs six scenarios with seven independent process pairs.
Use --cases to add fib-10 with the same frozen Kernel/Fib artifacts. The default covers six scenarios.
report recomputes offline from verified raw evidence. Tests: scripts/tests/test_host_mmu_p.py p4.
Screen local changes by first freezing both arms with build --kinds H,S or reusing frozen executables:
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 build --directory target/bb1-quick-new --arm before --kinds H,S --guest-manifest <guests.json>
  # After editing product code, freeze after. Use a new experiment directory if after already exists.
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 build --directory target/bb1-quick-new --arm after --kinds H,S
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 quick --directory target/bb1-quick-new --run quick-fib-d1-01 --cpu 10
  python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 report --directory target/bb1-quick-new --run quick-fib-d1-01
quick runs fib-10 and d1-separate-c8-b4 with three pairs (AB/BA/AB) per backend and scenario, totaling 24 processes. Other selections are rejected.
H reports TPS after each scenario, followed by both S guard checks. Builds, diagnostics and additional scenarios are separate.
TPS uses the elapsed interval for calls 4–8, including gaps. The report averages per-process TPS.
Both H scenarios must meet the gain criteria. Otherwise screening stops. Diagnostics, full functional validation and performance acceptance are separate.
after identifies the frozen executable. Rebuild after when product code changes.
"""


def bb1_build(args):
    root = args.directory.resolve(); root.mkdir(parents=True, exist_ok=True)
    if args.guest_manifest:
        guests = read(args.guest_manifest)
        require(not (root / 'guests.json').exists() or read(root / 'guests.json') == guests, 'Guest manifest changed')
        write_json(root / 'guests.json', guests)
    require((root / 'guests.json').is_file(), 'provide --guest-manifest for first build')
    folder = root / args.arm; folder.mkdir(exist_ok=True)
    builds = read(folder / 'builds.json') if (folder / 'builds.json').exists() else {}
    kinds = args.kinds.split(',')
    require(len(set(kinds)) == len(kinds) and set(kinds) <= {'H', 'S', 'diagnostic'}, 'only H/S/diagnostic supported')
    require(not set(kinds) & builds.keys(), 'cannot overwrite frozen build')
    sources = source_files()
    import tarfile
    changed = subprocess.check_output(['git', 'ls-files', '-m', '-o', '--exclude-standard'], cwd=ROOT, text=True).splitlines()
    with exclusive(), compiler_idle(wait=True):
        for kind in kinds:
            write_json(folder / (kind + '-sources.json'), sources)
            with tarfile.open(folder / (kind + '-overlay.tar.gz'), 'w:gz') as archive:
                for name in sorted(set(changed)):
                    if name in sources and (ROOT / name).is_file(): archive.add(ROOT / name, arcname=name)
            print('Build BB1', args.arm, kind, flush=True)
            builds[kind] = build_driver(folder / 'builds', {'path': str(ROOT), 'source_sha256': sha(encoded(sources))},
                'H' if kind == 'diagnostic' else kind, kind == 'diagnostic', cargo_target=args.cargo_target)
            builds[kind]['source_commit'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
            write_json(folder / 'builds.json', builds)
    require(source_files() == sources, 'source changed during build')
    return 0


def bb1_cases(args, quick):
    selected = args.cases.split(',')
    require(len(set(selected)) == len(selected) and set(selected) <= set(BB1_CASES), 'unsupported/duplicate BB1 case')
    return [c for c in quick.cases() if c['id'] in selected]


def bb1_diagnose(args):
    root = args.directory.resolve(); folder = root / args.arm
    drivers, guests = read(folder / 'builds.json'), read(root / 'guests.json')
    require(not (folder / 'report.json').exists(), 'diagnostics already recorded')
    quick = build_survey_module(); rows = {}
    with exclusive(), compiler_idle():
        assert_inputs(guests, {'arm': drivers})
        for case in bb1_cases(args, quick):
            print('Diagnose BB1', args.arm, case['id'], flush=True)
            rows['H:' + case['id']] = capture(quick, case, guests, drivers['diagnostic'], 'H',
                folder / 'diagnostic-raw' / case['id'], args.cpu, args.timeout)
            require(not rows['H:' + case['id']]['profile']['overflowed'], 'BB1 diagnostic overflow')
            write_json(folder / 'report.json', {'semantic_gate': 'INCOMPLETE', 'diagnostics': rows})
        assert_inputs(guests, {'arm': drivers})
    write_json(folder / 'report.json', {'semantic_gate': 'PASS', 'diagnostics': rows})
    hotspots_main([str(folder)])
    return 0


def bb1_profile(args):
    root = args.directory.resolve(); driver = read(root / args.arm / 'builds.json')['H']
    guests = read(root / 'guests.json'); quick = build_survey_module()
    require(args.invocations >= 8, 'profile needs at least eight invocations')
    with exclusive(), compiler_idle():
        assert_inputs(guests, {'arm': {'H': driver}})
        for case in bb1_cases(args, quick):
            require(case['batch'] == 't6', 'hardware profile currently supports T6 cases')
            folder = root / args.arm / 'perf' / case['id']; folder.mkdir(parents=True, exist_ok=False)
            bundle = Path(guests['bundles']['t6']['path'])
            record = request_build_record(guests, case, driver, 'H')
            request, selected, cell = quick.make_request(case, bundle, record, 0, 'bb1-perf', False)
            request['measured_transactions'] = args.invocations
            write_json(folder / 'request.json', request)
            runner = ['env', 'TXPLANE_MEMORY_BACKEND=host-mmu', 'taskset', '--cpu-list', str(args.cpu),
                      driver['path'], '--t6-sequence', str(folder / 'request.json'), str(folder / 'sequence.json')]
            if args.sudo_perf:
                runner = ['setpriv', '--reuid', str(os.getuid()), '--regid', str(os.getgid()), '--init-groups', *runner]
            argv = (['sudo', '-n'] if args.sudo_perf else []) + ['perf', 'record', '--buildid-all', '-e', 'cycles:u',
                '-F', '3999', '-o', str(folder / 'perf.data'), '--', *runner]
            write_json(folder / 'command.json', {'argv': argv, 'driver': driver, 'scope': 'entire-process user cycles; not wall-time benchmark'})
            print('Profile BB1 release', args.arm, case['id'], flush=True)
            with (folder / 'stdout.log').open('w') as stdout, (folder / 'stderr.log').open('w') as stderr:
                subprocess.run(argv, env=execution_environment(), stdout=stdout, stderr=stderr, check=True, timeout=args.timeout)
            if args.sudo_perf:
                subprocess.run(['sudo', '-n', 'chown', f'{os.getuid()}:{os.getgid()}', str(folder / 'perf.data')], check=True)
            value = read(folder / 'sequence.json'); quick.CALLS = args.invocations
            validate(quick, case, bundle, selected, cell, value, request, driver)
            for name, command in [('report.txt', ['report', '--stdio', '--no-children', '-n', '--percent-limit', '0.2']),
                                  ('bb1-annotate.txt', ['annotate', '--stdio', '--symbol',
                                   'riscv32_vm::core::base_vm::BaseVMImpl::run_execution_loop_quiet_host_bb_generic']),
                                  ('samples.txt', ['script', '-F', 'time,event,ip,sym,symoff,dso,period']),
                                  ('header.txt', ['report', '--header-only', '--stdio']),
                                  ('lost.txt', ['script', '--show-lost-events'])]:
                with (folder / name).open('w') as stream:
                    subprocess.run(['perf', *command, '-i', str(folder / 'perf.data')], stdout=stream, check=True)
            require('PERF_RECORD_LOST' not in (folder / 'lost.txt').read_text(), 'perf sample loss; profile incomplete')
            write_json(folder / 'validation.json', {'status': 'PASS', 'driver_sha256': driver['driver_sha256'],
                'semantic_sha256': sha(encoded(quick.comparable_business(case, value))),
                'files': files_hashes(folder), 'tool_sha256': sha(Path(__file__).read_bytes())})
    return 0


def bb1_measure(args):
    root = args.directory.resolve(); folder = root / args.run
    require(Path(args.run).name == args.run and args.run not in ('.', '..'), 'run must be a directory name')
    folder.mkdir(exist_ok=False)
    builds = {arm: read(root / arm / 'builds.json') for arm in ('before', 'after')}
    guests = read(root / 'guests.json'); quick = build_survey_module(); cases = bb1_cases(args, quick); rows = []
    require(args.pairs > 0, 'pairs must be positive')
    diagnostics = {arm: read(root / arm / 'report.json') for arm in builds}
    require(all(d['semantic_gate'] == 'PASS' for d in diagnostics.values()), 'incomplete BB1 diagnostics')
    write_json(folder / 'parameters.json', {'builds': builds, 'guests': guests, 'cases': [c['id'] for c in cases], 'pairs': args.pairs,
        'cpu': args.cpu, 'created_at': datetime.now().astimezone().isoformat(), 'groups': ['H', 'S'],
        'tool_sha256': sha(Path(__file__).read_bytes()), 'diagnostics': {
            arm: diagnostics[arm]['diagnostics'] for arm in builds}})
    with exclusive(), compiler_idle():
        assert_inputs(guests, builds)
        for group in ('H', 'S'):
            for case in cases:
                for pair in range(args.pairs):
                    for arm in (('before', 'after') if pair % 2 == 0 else ('after', 'before')):
                        print('BB1 timing', group, case['id'], pair + 1, arm, flush=True)
                        row = capture(quick, case, guests, builds[arm][group], group,
                            folder / 'raw' / group / case['id'] / str(pair) / arm, args.cpu, args.timeout, pair)
                        rows.append({'case': case['id'], 'pair': pair, 'arm': arm, **row})
                        write_json(folder / 'timings.json', rows)
        assert_inputs(guests, builds)
    return bb1_report(args)


def bb1_verify_capture(item, driver, guests, quick, case, cpu, repetition):
    """Recheck timings and diagnostics against raw requests and receipts, including workload, gas and identity checks."""
    sample = Path(item['sample']); diagnostic = driver['diagnostic']
    require(read(sample / 'capture.json') == item, 'capture changed')
    require(item['files'] == {k:v for k,v in files_hashes(sample).items() if k != 'capture.json'}, 'raw evidence changed')
    value, request, command = (read(sample / name) for name in ('sequence.json', 'request.json', 'command.json'))
    config, backend = GROUPS[item['group']]
    build_check_features(driver['features'], config, diagnostic)
    bundle = Path(guests['bundles'][case['batch']]['path'])
    record = request_build_record(guests, case, driver, item['group'])
    expected, selected, cell = quick.make_request(case, bundle, record, repetition, sample.name, diagnostic)
    require(request == expected, 'BB1 request differs from frozen Guest recipe')
    mode = 't6' if case['batch'] == 't6' else 'workload'
    require(command == {'argv': ['taskset', '--cpu-list', str(cpu), driver['path'], f'--{mode}-sequence',
            str(sample / 'request.json'), str(sample / 'sequence.json')], 'driver_sha256': driver['driver_sha256'],
            'source_sha256': driver['source_sha256'], 'diagnostic': diagnostic, 'group': item['group'],
            'environment_override': {'TXPLANE_MEMORY_BACKEND': backend}, 'returncode': 0}, 'BB1 command drift')
    validate(quick, case, bundle, selected, cell, value, request, driver)
    require(item['status'] == 'PASS' and item['driver_sha256'] == value['driver_sha256'] == driver['driver_sha256'], 'wrong BB1 artifact')
    require(item['process_instance_id'] == value['process_instance_id'] and item['cohorts'] == cohorts(value)
            and item['loop'] == LOOPS[backend], 'timing metadata mismatch')
    require(item['input_sha256'] == input_hash(request) and item['semantic_sha256'] == sha(encoded(quick.comparable_business(case, value))), 'business evidence mismatch')
    if diagnostic:
        require(item['profile'] == profile(value, backend) and not item['profile']['overflowed'], 'invalid BB1 diagnostic evidence')


def bb1_quick_schedule(groups=('H', 'S'), cases=BB1_QUICK_CASES):
    return [(group, case, pair, arm) for group in groups for case in cases for pair in range(3)
            for arm in (('before', 'after') if pair % 2 == 0 else ('after', 'before'))]


def bb1_quick_verify_builds(guests, builds):
    """Verify the frozen executable and its Cargo features using binary evidence."""
    require(set(builds) == {'before', 'after'} and all(set(v) == {'H', 'S'} for v in builds.values()),
            'quick requires frozen before/after H/S builds')
    assert_inputs(guests, builds)
    for arm in builds.values():
        for group, driver in arm.items():
            bb1_verify_product_driver(driver, group)


def bb1_verify_product_driver(driver, group):
    require(driver['diagnostic'] is False and driver['profile'] == 'release',
            'quick requires uninstrumented release builds')
    require(driver['build_environment'] == {'CARGO_PROFILE_RELEASE_LTO': 'true',
            'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1'}, 'wrong quick release profile')
    frozen = read(Path(driver['path']).parent / 'build.json')
    require(all(frozen[key] == driver[key] for key in ('path', 'features', 'profile', 'diagnostic',
            'driver_sha256', 'source_sha256', 'cargo_messages_sha256', 'build_environment')),
            'quick build manifest differs from frozen build')
    messages = Path(driver['path']).parent / 'cargo.jsonl'
    require(sha(messages.read_bytes()) == driver['cargo_messages_sha256'], 'Cargo evidence changed')
    features = {}; runner_seen = False
    for line in messages.read_text().splitlines():
        item = json.loads(line)
        if item.get('reason') != 'compiler-artifact':
            continue
        name = item['target']['name']
        if name in driver['features'] or name == 'txplane-contract-runner':
            require(item['profile']['opt_level'] == '3' and item['profile']['test'] is False
                    and item['profile']['debug_assertions'] is False, 'Cargo artifact is not release')
            require(item['target']['kind'] == (['bin'] if name == 'txplane-contract-runner' else ['lib']),
                    'unexpected quick Cargo target')
            if name == 'txplane-contract-runner':
                runner_seen = True
                require(item['features'] == driver['features']['txplane_chain'], 'runner features differ')
            else:
                features[name] = item['features']
    require(runner_seen, 'missing quick runner Cargo evidence')
    require(features == driver['features'], 'feature labels differ from Cargo evidence')
    build_check_features(features, group, False)


def bb1_quick_source_freshness(root, builds):
    """Require after to match current product inputs before collection, except for the two tools compiled separately from the runner."""
    current = source_files(); manifests = {}; differences = {}
    for group in ('H', 'S'):
        path = root / 'after' / (group + '-sources.json')
        if not path.is_file():
            path = root / 'after' / 'sources.json'
        require(path.is_file(), 'missing after source manifest; rebuild after with bb1 build --kinds H,S')
        frozen = read(path)
        require(sha(encoded(frozen)) == builds['after'][group]['source_sha256'], 'after source manifest identity mismatch')
        changed = sorted(name for name in set(current) | set(frozen) if current.get(name) != frozen.get(name))
        require(set(changed) <= BB1_QUICK_TOOL_FILES,
                'after is stale; rebuild after with bb1 build --kinds H,S; changed: ' + ', '.join(changed))
        differences[group] = changed
        manifests[group] = {'path': str(path), 'file_sha256': sha(path.read_bytes()),
                            'source_sha256': builds['after'][group]['source_sha256']}
    return {'status': 'CURRENT_PRODUCT_INPUTS_MATCH', 'checked_at': datetime.now().astimezone().isoformat(),
            'current_source_sha256': sha(encoded(current)), 'after_manifests': manifests,
            'tool_only_differences': differences}


def bb1_quick_verify_sources(record, builds):
    """Historical reports validate the manifest frozen at collection time."""
    require(record['status'] == 'CURRENT_PRODUCT_INPUTS_MATCH'
            and set(record['after_manifests']) == {'H', 'S'}
            and set(record['tool_only_differences']) == {'H', 'S'}, 'invalid quick source freshness evidence')
    for group, item in record['after_manifests'].items():
        path = Path(item['path'])
        require(sha(path.read_bytes()) == item['file_sha256']
                and sha(encoded(read(path))) == item['source_sha256'] == builds['after'][group]['source_sha256'],
                'frozen after source manifest changed')
        require(set(record['tool_only_differences'][group]) <= BB1_QUICK_TOOL_FILES,
                'product changes cannot be excused as quick tool changes')


def bb1_quick_comparison(rows, group, case):
    """Calculate per-process TPS over the actual steady interval, including gaps."""
    selected = [r for r in rows if r['group'] == group and r['case'] == case]
    require([(r['group'], r['case'], r['pair'], r['arm']) for r in selected] == bb1_quick_schedule((group,), (case,)),
            'incomplete/duplicate/out-of-order quick pairs')
    require(all(r['status'] == 'PASS' for r in selected), 'failed quick capture')
    require(len({r['process_instance_id'] for r in selected}) == 6
            and all(r['process_instance_id'] for r in selected), 'quick process reused')
    require(len({r['semantic_sha256'] for r in selected}) == 1, 'quick business/Gas/instructions differ')
    require(len({r['input_sha256'] for r in selected}) == 1, 'quick Guest inputs differ')
    values = {arm: [r['cohorts']['steady']['tps'] for r in sorted(selected, key=lambda r:r['pair'])
                    if r['arm'] == arm] for arm in ('before', 'after')}
    require(all(type(v) in (int, float) and math.isfinite(v) and v > 0 for vs in values.values() for v in vs),
            'invalid quick TPS')
    means = {arm: statistics.mean(vs) for arm, vs in values.items()}
    mean_ms = {arm: statistics.mean(statistics.mean(r['cohorts']['steady']['service_ns']) / 1e6
               for r in selected if r['arm'] == arm) for arm in ('before', 'after')}
    return {'mean_tps': means, 'tps_change_percent': (means['after'] / means['before'] - 1) * 100,
            'faster_pairs': sum(b > a for a, b in zip(values['before'], values['after'])),
            'per_process_tps': values, 'mean_service_ms': mean_ms}


def bb1_quick_host_gain(comparison):
    return comparison['tps_change_percent'] > 0 and comparison['faster_pairs'] >= 2


def bb1_quick_decision(comparisons, builds):
    gains = {case: bb1_quick_host_gain(comparisons['H:' + case]) for case in BB1_QUICK_CASES}
    host_gain = all(gains.values())
    same = builds['before']['S']['driver_sha256'] == builds['after']['S']['driver_sha256']
    software = {case: ('CODE_IDENTICAL' if same else 'TIMING_NON_REGRESSION_CODE_AUDIT_REQUIRED'
                if comparisons['S:' + case]['tps_change_percent'] >= 0 else 'SOFTWARE_REGRESSION')
                for case in BB1_QUICK_CASES}
    if 'SOFTWARE_REGRESSION' in software.values():
        decision, advice = 'STOP_SOFTWARE_REGRESSION', 'S binaries differ and TPS regressed. Investigate the software path before extending testing.'
    elif not host_gain:
        decision = 'STOP_MIXED_HOST_RESULT' if any(gains.values()) else 'STOP_NO_HOST_GAIN'
        advice = 'At least one H scenario missed the required increase in mean TPS or the majority of pairs. Stop further performance tests.'
    elif not same:
        decision, advice = 'CANDIDATE_GAIN_CODE_AUDIT_REQUIRED', 'H shows a candidate gain and S timings did not regress. Inspect S machine code before extending testing.'
    else:
        decision, advice = 'CANDIDATE_GAIN', 'H shows a candidate gain and the complete S executables match. Complete functional validation before extending testing.'
    return {'host_screen': {case: 'CANDIDATE_GAIN' if gain else 'NO_GAIN' for case, gain in gains.items()},
            'software_protection': software, 'decision': decision, 'recommendation': advice}


class BB1QuickSetupError(ValueError):
    """Explain how to prepare missing frozen inputs using a genuine before baseline."""


def bb1_quick_inputs(root):
    paths = [root / arm / 'builds.json' for arm in ('before', 'after')] + [root / 'guests.json']
    missing = [str(path) for path in paths if not path.is_file()]
    builds = {}
    for arm in ('before', 'after'):
        path = root / arm / 'builds.json'
        if path.is_file():
            builds[arm] = {g: d for g, d in read(path).items() if g in ('H', 'S')}
            missing.extend(f'{path}: missing {group} build' for group in ('H', 'S') if group not in builds[arm])
    if missing:
        raise BB1QuickSetupError(
            'quick cannot start because frozen inputs are incomplete:\n' + '\n'.join('  - ' + name for name in missing)
            + '\nquick requires --directory to contain before/after H/S builds and guests.json.'
            + '\nFor an existing experiment, use its directory. For a new one, before editing code run build --arm before --kinds H,S --guest-manifest <verified-manifest>, '
            + 'After editing, run build --arm after --kinds H,S. See p4 bb1 --help for a complete example.'
            + '\nIf code has already changed, use the previously frozen before executable. Building the current source twice cannot establish a baseline.')
    return builds, read(root / 'guests.json')


def bb1_quick(args):
    require(args.cases == ','.join(BB1_QUICK_CASES) and args.pairs == 3,
            'quick only supports fib-10,d1-separate-c8-b4 and exactly 3 pairs')
    require(args.cpu in os.sched_getaffinity(0), 'CPU outside process affinity')
    require(Path(args.run).name == args.run and args.run not in ('.', '..'), 'run must be a directory name')
    root = args.directory.resolve(); folder = root / args.run
    builds, guests = bb1_quick_inputs(root)
    # Keep the frozen artifacts required for these two scenarios only. Other scenarios and diagnostic programs are
    # optional.
    guests = {**guests, 'bundles': {name: guests['bundles'][name] for name in ('normal', 't6')}}
    quick = build_survey_module(); cases = {c['id']: c for c in quick.cases() if c['id'] in BB1_QUICK_CASES}
    rows = []; tool_sha256 = sha(Path(__file__).read_bytes())
    with exclusive(), compiler_idle():
        bb1_quick_verify_builds(guests, builds)
        freshness = bb1_quick_source_freshness(root, builds)
        folder.mkdir(exist_ok=False)
        write_json(folder / 'parameters.json', {'schema': BB1_QUICK_SCHEMA, 'builds': builds, 'guests': guests,
            'cases': list(BB1_QUICK_CASES), 'groups': ['H', 'S'], 'pairs': 3, 'cpu': args.cpu, 'timeout': args.timeout,
            'created_at': datetime.now().astimezone().isoformat(), 'tool_sha256': tool_sha256,
            'source_freshness': freshness})
        write_json(folder / 'timings.json', rows)
        for group in ('H', 'S'):
            for case in BB1_QUICK_CASES:
                for _, _, pair, arm in bb1_quick_schedule((group,), (case,)):
                    print('BB1 quick timing', group, case, pair + 1, arm, flush=True)
                    row = capture(quick, cases[case], guests, builds[arm][group], group,
                        folder / 'raw' / group / case / str(pair) / arm, args.cpu, args.timeout, pair)
                    rows.append({'case': case, 'pair': pair, 'arm': arm, **row})
                    write_json(folder / 'timings.json', rows)
                if group == 'H':
                    selected = [r for r in rows if r['case'] == case]
                    bb1_quick_verify_rows(folder, read(folder / 'parameters.json'), selected, quick,
                                          groups=('H',), cases=(case,))
                    result = bb1_quick_comparison(rows, 'H', case)
                    gain = bb1_quick_host_gain(result)
                    print(f'H {case} Screen: {result["mean_tps"]["before"]:.3f} → {result["mean_tps"]["after"]:.3f} TPS, '
                          f'{result["tps_change_percent"]:+.2f}%, {result["faster_pairs"]} of 3 pairs improved;'
                          + ('Candidate gain observed.' if gain else 'Gain criteria not met. No additional scenarios will run after this screen.')
                          + 'S=PENDING. The scheduled two scenarios and S guard checks will continue.', flush=True)
        assert_inputs(guests, builds)
        bb1_quick_source_freshness(root, builds)
        require(sha(Path(__file__).read_bytes()) == tool_sha256, 'quick tool changed during capture; choose a new run')
    return bb1_quick_report(args)


def bb1_quick_verify_rows(folder, config, rows, quick, groups=('H', 'S'), cases=BB1_QUICK_CASES):
    schedule = bb1_quick_schedule(groups, cases)
    require([(r['group'], r['case'], r['pair'], r['arm']) for r in rows] == schedule,
            'incomplete/duplicate/out-of-order quick panel')
    require(len({r['process_instance_id'] for r in rows}) == len(schedule)
            and all(r['process_instance_id'] for r in rows), 'quick process reused')
    definitions = {c['id']: c for c in quick.cases() if c['id'] in cases}
    for row in rows:
        require(Path(row['sample']) == folder / 'raw' / row['group'] / row['case'] / str(row['pair']) / row['arm'],
                'quick capture in wrong slot')
        bb1_verify_capture({k:v for k,v in row.items() if k not in ('case', 'pair', 'arm')},
            config['builds'][row['arm']][row['group']], config['guests'], quick, definitions[row['case']], config['cpu'], row['pair'])
        require(len(read(Path(row['sample']) / 'sequence.json')['transactions']) == 9, 'quick requires deployment and 8 calls')
    for case in cases:
        require(len({r['semantic_sha256'] for r in rows if r['case'] == case}) == 1, 'H/S business/Gas/instructions differ')


def bb1_quick_report(args):
    folder = args.directory.resolve() / args.run
    config, rows = read(folder / 'parameters.json'), read(folder / 'timings.json')
    require(config['schema'] == BB1_QUICK_SCHEMA and config['groups'] == ['H', 'S']
            and config['cases'] == list(BB1_QUICK_CASES) and config['pairs'] == 3, 'invalid quick panel')
    # Verify the complete plan before opening frozen executables. Missing samples invalidate the report.
    require([(r['group'], r['case'], r['pair'], r['arm']) for r in rows] == bb1_quick_schedule(),
            'incomplete/duplicate/out-of-order quick panel')
    bb1_quick_verify_builds(config['guests'], config['builds'])
    bb1_quick_verify_sources(config['source_freshness'], config['builds'])
    bb1_quick_verify_rows(folder, config, rows, build_survey_module())
    comparisons = {g + ':' + case: bb1_quick_comparison(rows, g, case)
                   for g in ('H', 'S') for case in BB1_QUICK_CASES}
    decision = bb1_quick_decision(comparisons, config['builds'])
    result = {'schema': 'txplane.host-mmu.bb1-quick-report.v1', 'semantic_gate': 'PASS',
        'diagnostic_gate': 'NOT_RUN', 'full_functional_gate': 'NOT_RUN', 'performance_admission': 'NOT_RUN',
        'comparisons': comparisons, **decision, 'measurement_tool_sha256': config['tool_sha256'],
        'analysis_tool_sha256': sha(Path(__file__).read_bytes())}
    lines = ['# Fib/d1 H/S quick performance screen', '',
        'This report uses the historical quick screen. For the current median thresholds, use p4 bb1 paired with nine initial pairs and eleven independent confirmation pairs.',
        f'Run time: {config["created_at"]}; CPU {config["cpu"]}; fib-10 and d1-separate-c8-b4, three AB/BA/AB pairs per backend and scenario, totaling 24 independent processes.',
        'Each process makes eight calls after deployment. Steady covers calls 4–8. Higher TPS is faster.',
        'TPS is calculated over the full steady interval of each process, including gaps, then averaged over three processes.', '',
        '| Backend/scenario | before TPS | after TPS | TPS change | Pairs improved | before service ms | after service ms |',
        '| --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for group, c in comparisons.items():
        lines.append(f'| {group} | {c["mean_tps"]["before"]:.3f} | {c["mean_tps"]["after"]:.3f} | '
            f'{c["tps_change_percent"]:+.2f}% | {c["faster_pairs"]}/3 | '
            f'{c["mean_service_ms"]["before"]:.4f} | {c["mean_service_ms"]["after"]:.4f} |')
    lines += ['', f'Screen result: {decision["decision"]}.{decision["recommendation"]}',
        *[f'S/{case} Guard evidence: {value}.' for case, value in decision['software_protection'].items()],
        'CODE_IDENTICAL means the complete executables have the same SHA-256. This command does not compare machine code for different files.',
        'Both H scenarios must increase mean TPS and improve in at least two of three pairs. Three pairs support screening only.',
        'Raw workload outcomes, Guest instruction counts and gas were rechecked. Diagnostics, full functional tests and formal performance acceptance are NOT_RUN.',
        'Builds and functional validation are separate. Only the listed scenarios run. CPU settings are preserved.', '',
        '| Version/backend | Git commit | Source manifest SHA-256 | Executable SHA-256 |', '| --- | --- | --- | --- |']
    for arm in ('before', 'after'):
        for group in ('H', 'S'):
            d = config['builds'][arm][group]
            lines.append(f'| {arm}/{group} | {d.get("source_commit", "not recorded")} | {d["source_sha256"]} | {d["driver_sha256"]} |')
    lines += ['', 'Executable identity and Cargo features are verified from the frozen files. Source labels alone cannot establish build freshness.',
        'At collection, the after manifest matched working-tree product inputs. Only this script and its tests may differ. See source_freshness.',
        'after identifies the frozen executable. Rebuild after product code changes. The tool version is recorded separately for offline reports.',
        'parameters.json stores the run plan, timings.json stores process samples, and raw/ contains full requests, commands, receipts and output.',
        'report recomputes offline and rejects missing samples, duplicate processes, reordered runs, instrumentation and differences in identity or workload.', '',
        '```bash', f'python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 report --directory {args.directory} --run {args.run}', '```']
    write_json(folder / 'comparison.json', result)
    (folder / 'summary.md').write_text('\n'.join(lines) + '\n')
    print(decision['decision'], decision['recommendation'], folder / 'summary.md', flush=True)
    return 0


def bb1_report(args):
    folder = args.directory.resolve() / args.run
    config, rows = read(folder / 'parameters.json'), read(folder / 'timings.json')
    if config.get('schema') == BB1_QUICK_SCHEMA:
        return bb1_quick_report(args)
    if config.get('schema') == BB1_COMPARE_SCHEMA:
        return bb1_compare_report(args)
    if config.get('schema') == BB1_PAIRED_SCHEMA:
        return bb1_paired_report(args)
    require(config['groups'] == ['H', 'S'] and config['pairs'] > 0 and config['cases']
            and len(set(config['cases'])) == len(config['cases']) and set(config['cases']) <= set(BB1_CASES), 'invalid BB1 panel')
    expected = {(group, case, pair, arm) for group in ('H', 'S') for case in config['cases']
                for pair in range(config['pairs']) for arm in ('before', 'after')}
    require(len(rows) == len(expected) and {(r['group'], r['case'], r['pair'], r['arm']) for r in rows} == expected,
            'incomplete/duplicate BB1 panel')
    require(len({r['process_instance_id'] for r in rows}) == len(rows), 'BB1 process reused')
    quick = build_survey_module(); cases = {c['id']: c for c in quick.cases()}
    for row in rows:
        driver = config['builds'][row['arm']][row['group']]
        require(not driver['diagnostic'], 'diagnostic build used for release timing')
        require(Path(row['sample']) == folder / 'raw' / row['group'] / row['case'] / str(row['pair']) / row['arm'], 'BB1 capture in wrong slot')
        bb1_verify_capture({k:v for k,v in row.items() if k not in ('case','pair','arm')}, driver,
                           config['guests'], quick, cases[row['case']], config['cpu'], row['pair'])
    for arm in ('before', 'after'):
        for case in config['cases']:
            item = config['diagnostics'][arm]['H:' + case]
            driver = config['builds'][arm]['diagnostic']
            require(driver['diagnostic'] and item['group'] == 'H', 'wrong BB1 diagnostic arm')
            bb1_verify_capture(item, driver, config['guests'], quick, cases[case], config['cpu'], 0)
    comparisons = {}; lines = ['# BB1 release comparison', '',
        f"Run time: {config['created_at']}; CPU {config['cpu']}; per scenario: {config['pairs']} independent process pairs for H/S only.",
        'Each process makes eight calls. Steady covers calls 4–8. CPU settings are preserved and A/A is skipped. Negative change means faster.', '',
        '| Backend/scenario | before ms/tx | after ms/tx | Steady change | Faster pairs |', '| --- | ---: | ---: | ---: | ---: |']
    for case in config['cases']:
        selected = [r for r in rows if r['case'] == case]
        require(len({r['semantic_sha256'] for r in selected}) == 1, 'H/S business/Gas/instructions differ')
        for arm in ('before', 'after'):
            require(config['diagnostics'][arm]['H:' + case]['semantic_sha256'] == selected[0]['semantic_sha256'], 'diagnostic semantics differ')
        for group in ('H', 'S'):
            selected = [r for r in rows if r['case'] == case and r['group'] == group]
            require(len({r['input_sha256'] for r in selected}) == 1, 'Guest inputs differ')
            values = {arm: [statistics.mean(r['cohorts']['steady']['service_ns']) / 1e6 for r in sorted(selected, key=lambda r:r['pair']) if r['arm'] == arm] for arm in ('before','after')}
            means = {k:statistics.mean(v) for k,v in values.items()}
            delta = (means['after'] / means['before'] - 1) * 100
            faster = sum(b < a for a,b in zip(values['before'],values['after']))
            comparisons[group+':'+case] = {'mean_ms':means,'change_percent':delta,'faster_pairs':faster,'per_process_ms':values}
            lines.append(f'| {group}/{case} | {means["before"]:.4f} | {means["after"]:.4f} | {delta:+.2f}% | {faster}/{config["pairs"]} |')
    write_json(folder / 'comparison.json', {'semantic_gate':'PASS','comparisons':comparisons,
        'measurement_tool_sha256':config['tool_sha256'],'analysis_tool_sha256':sha(Path(__file__).read_bytes())})
    lines += ['', '## Artifacts and interpretation', '', 'Both versions can share HEAD while including different uncommitted edits. Check source manifests and executable SHA-256.', '',
              '| Version/backend | Git commit | Source manifest SHA-256 | Executable SHA-256 |', '| --- | --- | --- | --- |']
    for arm in ('before', 'after'):
        for group in ('H', 'S'):
            d = config['builds'][arm][group]
            lines.append(f'| {arm}/{group} | {d.get("source_commit", "See frozen source manifest")} | {d["source_sha256"]} | {d["driver_sha256"]} |')
    lines += ['', 'See parameters.json for run parameters and command.json in each raw directory for complete commands.',
              'Raw receipts verify workload, gas, instruction counts and diagnostic consistency. Timing changes are observations from this run. A/A precision was not assessed.']
    (folder / 'summary.md').write_text('\n'.join(lines)+'\n')
    print(folder / 'summary.md', flush=True)
    return 0


BB1_COMPARE_SCHEMA = 'txplane.host-mmu.bb1-commit-compare.v1'


def bb1_compare_schedule(repetitions=3):
    """Measure S then H, testing the committed version before the working tree for each backend."""
    return [(group, arm, case, repetition) for group in ('S', 'H') for arm in ('before', 'after')
            for case in BB1_QUICK_CASES for repetition in range(repetitions)]


def bb1_compare_snapshot(root, reuse=False):
    """Check out only inside the private clone. Freeze both versions before compilation so working-tree changes cannot affect the comparison."""
    from build_storage import source_layout
    manifest = root / 'comparison-plan.json'
    if manifest.exists():
        plan = read(manifest)
        require(plan['schema'] == BB1_COMPARE_SCHEMA, 'Not a commit comparison directory')
        for record in plan['sources'].values():
            require(source_files(Path(record['path'])) == record['source_files'], 'Frozen source changed. Use a new directory')
            require(source_layout(record['path'], record['source_files']) == record['source_layout'], 'Frozen source modes or links changed')
        if not reuse:
            head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
            current = source_files()
            require(head == plan['commit'] and current == plan['sources']['after']['source_files']
                    and source_layout(ROOT, current) == plan['sources']['after']['source_layout'],
                    'HEAD or current source changed. Use a new --directory or explicitly pass --reuse to remeasure old artifacts')
        return plan
    require(not reuse, '--reuse requires a comparison directory with completed builds. Omit --reuse on the first run')
    require(not root.exists() or not any(root.iterdir()), 'Nonempty directory has no comparison-plan.json. Use a new directory')
    root.mkdir(parents=True, exist_ok=True)
    sources = source_files()
    layout = source_layout(ROOT, sources)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    (root / 'working-tree.patch').write_bytes(subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=ROOT))
    (root / 'working-tree-status.txt').write_bytes(subprocess.check_output(['git', 'status', '--short'], cwd=ROOT))
    records = {}
    for arm in ('before', 'after'):
        folder = root / arm / 'source'; folder.parent.mkdir()
        with (folder.parent / 'snapshot.log').open('w') as log:
            subprocess.run(['git', 'clone', '--quiet', '--shared', '--no-checkout', str(ROOT), str(folder)],
                           stdout=log, stderr=subprocess.STDOUT, check=True)
            subprocess.run(['git', 'checkout', '--quiet', '--detach', commit], cwd=folder,
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        if arm == 'after':
            original = source_files(folder)
            original_layout = source_layout(folder, original)
            for name in original.keys() - sources.keys():
                (folder / name).unlink()
            for name, digest in sources.items():
                if original.get(name) == digest and original_layout.get(name) == layout[name]:
                    continue
                source, target = ROOT / name, folder / name
                require(source.resolve().is_relative_to(ROOT), 'external source symlink')
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.is_symlink():
                    target.unlink()
                # Fresh mtime is essential: copy2 can make Cargo reuse a binary built before an edit.
                if source.is_symlink():
                    require(not Path(os.readlink(source)).is_absolute(), 'Absolute source symlinks are not allowed in snapshots')
                    if target.exists():
                        target.unlink()
                    target.symlink_to(os.readlink(source))
                else:
                    shutil.copyfile(source, target)
                    shutil.copymode(source, target)
        frozen = source_files(folder)
        frozen_layout = source_layout(folder, frozen)
        if arm == 'after':
            require(frozen == sources and frozen_layout == layout, 'Working-tree snapshot differs from its inputs')
        records[arm] = {'path': str(folder), 'commit': commit, 'source_files': frozen,
                        'source_layout': frozen_layout, 'source_sha256': sha(encoded({'files': frozen, 'layout': frozen_layout}))}
    require(source_files() == sources and source_layout(ROOT, sources) == layout
            and subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() == commit,
            'Source or HEAD changed during capture. Retry in a new directory')
    from txplane_build_cache.context import resolve_context
    plan = {'schema': BB1_COMPARE_SCHEMA, 'commit': commit, 'sources': records,
            'cache_root': resolve_context(ROOT)['cache_root'],
            'created_at': datetime.now().astimezone().isoformat(timespec='seconds')}
    write_json(manifest, plan)
    return plan


@contextmanager
def bb1_compare_lease():
    """Wait for locks only before measurement starts. Never retry a failed transaction as lock contention."""
    announced = False
    while True:
        lease = exclusive()
        try:
            lease.__enter__()
            break
        except ValueError as error:
            if str(error) != 'another recorded build/perf measurement is active; run serially':
                raise
            if not announced:
                print('Waiting for the shared build/measurement lock…', flush=True); announced = True
            time.sleep(1)
    try:
        yield
    finally:
        lease.__exit__(*sys.exc_info())


def bb1_compare_verify_bundle(folder, group, source):
    record = read(folder / 'bundle.json')
    require(record['group'] == group and record['source_sha256'] == source['source_sha256'],
            'Cached build does not match the source or backend')
    require(record['files'] == {k:v for k,v in files_hashes(folder).items() if k != 'bundle.json'},
            'Cached artifacts or build evidence changed')
    assert_inputs(record['guests'], {'version': {group: record['driver']}})
    bb1_verify_product_driver(record['driver'], group)
    require(record['driver']['source_sha256'] == source['source_sha256'], 'driver/source mismatch')
    return record


def bb1_compare_build(root, arm, group, plan, reuse=False):
    """Build the Guest and release runner from their respective snapshots and copy all execution inputs to separate frozen directories."""
    source = plan['sources'][arm]
    folder = root / arm / 'artifacts' / group
    if (folder / 'bundle.json').is_file():
        print(f'Reuse {arm}/{group}: {folder}', flush=True)
        return bb1_compare_verify_bundle(folder, group, source)
    require(not reuse, f'--reuse is missing {arm}/{group} artifacts: {folder / "bundle.json"}')
    if folder.exists():
        # No sealed bundle means no artifact was admitted. Preserve failed logs;
        # source-owned component caches still avoid repeating completed builds.
        failed = root / arm / 'failed-builds' / (group + '-' + str(time.time_ns()))
        failed.parent.mkdir(parents=True, exist_ok=True)
        folder.rename(failed)
        print(f'Retaining interrupted build: {failed}', flush=True)
    folder.mkdir(parents=True)
    diagnose_environment()
    # Separate interpreter is required: imported build modules bind ROOT at import time.
    worker = '''"""Prepare Fib/d1 images and release binaries from frozen source for compare. Retry only builds on lock contention."""
import importlib.util, sys, time
from pathlib import Path
root = Path(sys.argv[1])
sys.path[:0] = [str(root / 'scripts'), str(root / 'experiments/support/runner')]
spec = importlib.util.spec_from_file_location('compare_quick', root / 'scripts/quick-perf.py')
quick = importlib.util.module_from_spec(spec); spec.loader.exec_module(quick)
from t6_scan import encoded
selected = [c for c in quick.cases() if c['id'] in ('fib-10', 'd1-separate-c8-b4')]
assert len(selected) == 2
while True:
    try:
        bundles, records, identity = quick.prepare_builds(selected, False, False, sys.argv[2])
        break
    except ValueError as error:
        message = str(error)
        busy = 'another recorded build/perf measurement is active; run serially'
        if ' build failed: ' in message:
            log = Path(message.split(' build failed: ', 1)[1])
            if log.is_relative_to(root / 'target') and log.is_file():
                message = log.read_text().strip().splitlines()[-1]
        if message not in (busy, 'ValueError: ' + busy):
            raise
        print('Waiting for the shared build/measurement lock. Reusing completed images without retrying transactions…', flush=True)
        time.sleep(2)
Path(sys.argv[3]).write_bytes(encoded({'bundles': {k:str(v) for k,v in bundles.items()},
    'records': records, 'source_identity': identity}))
'''
    (folder / 'build-worker.py').write_text(worker)
    print(f'Build {arm}/{group}: Kernel, Fib, d1 dependency images and uninstrumented release. Log: {folder / "prepare.log"}', flush=True)
    # Child builders acquire the shared activity lease themselves. Never keep
    # the later compiler lease while they wait for that earlier lease.
    with compiler_idle(wait=True):
        pass
    with (folder / 'prepare.log').open('w') as log:
        result = subprocess.run([sys.executable, '-B', '-c', worker, source['path'], GROUPS[group][1],
            str(folder / 'prepared.json')], cwd=source['path'],
            env=os.environ | {'TXPLANE_CACHE_ROOT': plan['cache_root']}, stdout=log, stderr=subprocess.STDOUT)
    require(result.returncode == 0, f'Build failed. See {folder / "prepare.log"}')
    require(source_files(Path(source['path'])) == source['source_files'], 'Build changed frozen source')
    prepared = read(folder / 'prepared.json')
    guests = {'bundles': {}, 'fib': {}}
    for batch, location in prepared['bundles'].items():
        destination = folder / 'guests' / batch
        shutil.copytree(Path(location) / 'handoff', destination / 'handoff')
        original = prepared['records'][batch]
        write_json(destination / 'original-build.json', original)
        guests['bundles'][batch] = {'path': str(destination), 'record': original,
            'frozen_guest_files': {k:v for k,v in original['files'].items() if k.startswith('handoff/')}}
    fib = prepared['records']['normal']['survey_fib']
    fib_folder = folder / 'guests/original-fib'; fib_folder.mkdir()
    shutil.copyfile(fib['bpa'], fib_folder / 'fib.bpa')
    shutil.copyfile(Path(fib['bpa']).parent / 'package.abi', fib_folder / 'package.abi')
    guests['fib'] = {**fib, 'bpa': str(fib_folder / 'fib.bpa')}
    original = prepared['records']['normal']['timing_driver']
    product = folder / 'build'; product.mkdir()
    for old, new in ((Path(original['path']), 'driver'),
                     (Path(original['path']).parent / 'cargo-messages.jsonl', 'cargo.jsonl'),
                     (Path(original['path']).parent / 'build.log', 'build.log')):
        shutil.copy2(old, product / new)
    write_json(product / 'original-build.json', original)
    driver = {'path': str(product / 'driver'), 'source_sha256': source['source_sha256'],
        'source_commit': source['commit'], 'features': original['resolved_features'],
        'driver_sha256': original['driver_sha256'], 'cargo_messages_sha256': original['cargo_messages_sha256'],
        'command': original['command'], 'diagnostic': False, 'profile': 'release',
        'build_environment': {'CARGO_PROFILE_RELEASE_LTO': 'true', 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1'},
        'capabilities': {group + ':' + k:v for k,v in original['capabilities'].items()}}
    write_json(product / 'build.json', driver)
    write_json(folder / 'guests.json', guests)
    record = {'group': group, 'source_sha256': source['source_sha256'], 'driver': driver, 'guests': guests,
              'files': files_hashes(folder)}
    write_json(folder / 'bundle.json', record)
    return bb1_compare_verify_bundle(folder, group, source)


def bb1_compare_content_hash(request):
    """Normalize only the two artifact paths with separate SHA-256 values. Guest identity comes from their contents."""
    value = deepcopy(request)
    for key in ('kernel', 'bpa'):
        require(value.get(key) and value.get(key + '_sha256'), f'missing {key} content identity')
        value[key] = '<content-addressed>'
    return input_hash(value)


def bb1_compare_statistics(rows, group, case, repetitions):
    selected = [r for r in rows if r['group'] == group and r['case'] == case]
    require([(r['arm'], r['repetition']) for r in selected] ==
            [(a, n) for a in ('before', 'after') for n in range(repetitions)], 'incomplete comparison samples')
    values = {a: [r['cohorts']['steady']['tps'] for r in selected if r['arm'] == a] for a in ('before', 'after')}
    require(all(type(v) in (int, float) and math.isfinite(v) and v > 0 for vs in values.values() for v in vs), 'invalid TPS')
    for arm in ('before', 'after'):
        subset = [r for r in selected if r['arm'] == arm]
        require(len({r['semantic_sha256'] for r in subset}) == 1 and
                len({r['content_sha256'] for r in subset}) == 1, 'Workload or inputs changed between repetitions of the same version')
    mean = {a: statistics.mean(v) for a,v in values.items()}
    return {'mean_tps': mean, 'per_process_tps': values, 'tps_change_percent': (mean['after'] / mean['before'] - 1) * 100,
        'mean_service_ms': {a: statistics.mean(statistics.mean(r['cohorts']['steady']['service_ns']) / 1e6
            for r in selected if r['arm'] == a) for a in ('before', 'after')},
        'inputs_identical': len({r['content_sha256'] for r in selected}) == 1,
        'semantics_identical': len({r['semantic_sha256'] for r in selected}) == 1,
        'accounting_identical': len({r['accounting_sha256'] for r in selected}) == 1}


def bb1_compare_notice(comparison, group, case):
    comparable = all(comparison[k] for k in ('inputs_identical', 'semantics_identical', 'accounting_identical'))
    outcome = ('TPS improved' if comparison['tps_change_percent'] > 0 else 'No TPS improvement observed') if comparable else 'Inputs or semantics differ. Compare complete versions only'
    print(f'{group}/{case}: HEAD {comparison["mean_tps"]["before"]:.3f} → working tree {comparison["mean_tps"]["after"]:.3f} TPS '
          f'({comparison["tps_change_percent"]:+.2f}%); {outcome}', flush=True)


def bb1_compare_run(args):
    require(args.cpu in os.sched_getaffinity(0), '--cpu is outside the allowed CPU set')
    require(args.repetitions > 0 and args.timeout > 0, 'repetitions and timeout must be positive')
    require(args.cases == ','.join(BB1_QUICK_CASES), 'compare supports only fib-10,d1-separate-c8-b4')
    require(Path(args.run).name == args.run and args.run not in ('.', '..'), '--run must be a single directory name')
    root = args.directory.resolve(); folder = root / args.run
    require(not folder.exists(), 'Run directory already exists. Choose a new --run to preserve prior results')
    resume = getattr(args, 'resume', False)
    require(not (args.reuse and resume), '--reuse and --resume are mutually exclusive')
    plan = bb1_compare_snapshot(root, args.reuse or resume)
    # --reuse must validate all four groups before starting any measurements.
    if args.reuse:
        for group in ('S', 'H'):
            for arm in ('before', 'after'):
                bb1_compare_verify_bundle(root / arm / 'artifacts' / group, group, plan['sources'][arm])
    folder.mkdir()
    config = {'schema': BB1_COMPARE_SCHEMA, 'sources': plan['sources'], 'commit': plan['commit'],
        'groups': ['S', 'H'], 'cases': list(BB1_QUICK_CASES), 'repetitions': args.repetitions, 'cpu': args.cpu,
        'timeout': args.timeout, 'reuse': args.reuse, 'resume': resume, 'bundles': {}, 'status': 'RUNNING',
        'created_at': datetime.now().astimezone().isoformat(timespec='seconds'), 'tool_sha256': sha(Path(__file__).read_bytes())}
    write_json(folder / 'parameters.json', config)
    quick = build_survey_module(); definitions = {c['id']:c for c in quick.cases() if c['id'] in BB1_QUICK_CASES}
    rows = []
    try:
        for group in ('S', 'H'):
            for arm in ('before', 'after'):
                bundle = bb1_compare_build(root, arm, group, plan, args.reuse)
                config['bundles'][group + ':' + arm] = str(root / arm / 'artifacts' / group)
                write_json(folder / 'parameters.json', config)
                with bb1_compare_lease(), compiler_idle(wait=True):
                    for case in BB1_QUICK_CASES:
                        for repetition in range(args.repetitions):
                            print(f'Timing {group}/{arm}/{case} {repetition + 1}/{args.repetitions}', flush=True)
                            sample = folder / 'raw' / group / arm / case / str(repetition)
                            captured = capture(quick, definitions[case], bundle['guests'], bundle['driver'], group,
                                               sample, args.cpu, args.timeout, repetition)
                            value = read(sample / 'sequence.json')
                            accounting = [[r['receipt']['native_instructions'], r['receipt']['gas_consumed']]
                                          for r in value['transactions'][1:]]
                            rows.append({**captured, 'arm': arm, 'case': case, 'repetition': repetition,
                                'content_sha256': bb1_compare_content_hash(read(sample / 'request.json')),
                                'accounting_sha256': sha(encoded(accounting))})
                            write_json(folder / 'timings.json', rows)
                        if arm == 'after':
                            bb1_compare_notice(bb1_compare_statistics(rows, group, case, args.repetitions), group, case)
                    bb1_compare_verify_bundle(root / arm / 'artifacts' / group, group, plan['sources'][arm])
        require(sha(Path(__file__).read_bytes()) == config['tool_sha256'], 'Tool changed during measurement')
        config['status'] = 'COMPLETED'
        write_json(folder / 'parameters.json', config)
        return bb1_compare_report(args)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        config.update(status='FAILED', error=str(error)); write_json(folder / 'parameters.json', config)
        (folder / 'summary.md').write_text(f'# Comparison incomplete\n\n{error}\n\nGenerated evidence retained. Partial samples cannot establish success.\n')
        raise


def bb1_compare_report(args):
    folder = args.directory.resolve() / args.run
    config, rows = read(folder / 'parameters.json'), read(folder / 'timings.json')
    require(config['schema'] == BB1_COMPARE_SCHEMA and config['status'] == 'COMPLETED'
            and config['groups'] == ['S', 'H'] and config['cases'] == list(BB1_QUICK_CASES), 'comparison incomplete')
    require([(r['group'], r['arm'], r['case'], r['repetition']) for r in rows] ==
            bb1_compare_schedule(config['repetitions']), 'comparison samples missing/duplicate/out of order')
    require(len({r['process_instance_id'] for r in rows}) == len(rows), 'reused measurement process')
    quick = build_survey_module(); definitions = {c['id']:c for c in quick.cases() if c['id'] in BB1_QUICK_CASES}
    bundles = {key: bb1_compare_verify_bundle(Path(path), key.split(':')[0], config['sources'][key.split(':')[1]])
               for key,path in config['bundles'].items()}
    for row in rows:
        sample = folder / 'raw' / row['group'] / row['arm'] / row['case'] / str(row['repetition'])
        require(Path(row['sample']) == sample, 'sample in wrong slot')
        bundle = bundles[row['group'] + ':' + row['arm']]
        bb1_verify_capture({k:v for k,v in row.items() if k not in
            ('arm', 'case', 'repetition', 'content_sha256', 'accounting_sha256')},
            bundle['driver'], bundle['guests'], quick, definitions[row['case']], config['cpu'], row['repetition'])
        value = read(sample / 'sequence.json')
        require(len(value['transactions']) == 9, 'expected deployment and eight calls')
        require(row['content_sha256'] == bb1_compare_content_hash(read(sample / 'request.json')), 'content identity changed')
        require(row['accounting_sha256'] == sha(encoded([[r['receipt']['native_instructions'], r['receipt']['gas_consumed']]
            for r in value['transactions'][1:]])), 'instruction/Gas evidence changed')
    comparisons = {g + ':' + c: bb1_compare_statistics(rows, g, c, config['repetitions'])
                   for g in ('S', 'H') for c in BB1_QUICK_CASES}
    comparable = all(c[k] for c in comparisons.values() for k in ('inputs_identical', 'semantics_identical', 'accounting_identical'))
    backend_equal = all(len({r['semantic_sha256'] for r in rows if r['arm'] == a and r['case'] == c}) == 1
                        for a in ('before', 'after') for c in BB1_QUICK_CASES)
    gain = all(comparisons['H:' + c]['tps_change_percent'] > 0 for c in BB1_QUICK_CASES)
    software_same = (bundles['S:before']['driver']['driver_sha256'] == bundles['S:after']['driver']['driver_sha256']
                     and all(comparisons['S:' + c]['inputs_identical'] for c in BB1_QUICK_CASES))
    s_regression = any(comparisons['S:' + c]['tps_change_percent'] < 0 for c in BB1_QUICK_CASES)
    decision = ('INPUT_OR_SEMANTIC_DIFFERENCE' if not comparable or not backend_equal else
                'REVIEW_SOFTWARE_REGRESSION' if s_regression and not software_same else
                'CANDIDATE_HOST_GAIN' if gain else 'NO_CONSISTENT_HOST_GAIN')
    result = {'schema': BB1_COMPARE_SCHEMA, 'comparisons': comparisons, 'decision': decision,
              'same_workload': comparable, 'backend_semantics_equal': backend_equal,
              'software_binary_and_inputs_identical': software_same, 'full_functional_gate': 'NOT_RUN',
              'performance_admission': 'NOT_RUN', 'analysis_tool_sha256': sha(Path(__file__).read_bytes())}
    lines = ['# HEAD vs. working tree: Fib/d1 performance', '', f'Generated: {datetime.now().astimezone().isoformat(timespec="seconds")}.',
        'This report uses the historical compare screen. For the current median thresholds, use p4 bb1 paired with nine initial pairs and eleven independent confirmation pairs.',
        f'Run time: {config["created_at"]}; baseline commit: `{config["commit"]}`; CPU {config["cpu"]}; per group: {config["repetitions"]} independent processes.',
        'Order: S/HEAD → S/working tree → H/HEAD → H/working tree. Each group runs Fib(10) then d1. TPS excludes builds.',
        'Each process makes eight calls after deployment. Steady covers calls 4–8 including gaps. TPS is mean per-process throughput. Higher is better.', '',
        '| Backend/scenario | HEAD TPS | Working-tree TPS | TPS change | HEAD ms/tx | Working-tree ms/tx | Identical inputs | Matching results/gas/instructions |',
        '| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |']
    for key,c in comparisons.items():
        lines.append(f'| {key} | {c["mean_tps"]["before"]:.3f} | {c["mean_tps"]["after"]:.3f} | {c["tps_change_percent"]:+.2f}% | '
            f'{c["mean_service_ms"]["before"]:.4f} | {c["mean_service_ms"]["after"]:.4f} | '
            f'{c["inputs_identical"]} | {c["semantics_identical"] and c["accounting_identical"]} |')
    lines += ['', f'Screen result: **{decision}**. Mean TPS increased in both H scenarios: {gain}.',
        f'S binaries and execution inputs identical: {software_same}; same-version S/H workload evidence agrees: {backend_equal}.',
        'TPS change = (working-tree TPS / HEAD TPS − 1) × 100%. Positive means faster.',
        'Runs are grouped by version and may have builds between groups. Small changes in this sequential screen need independent confirmation.',
        'If inputs, outcomes, gas or instructions differ, the result compares complete versions. It cannot isolate MMU effects at a fixed workload.',
        'Executable hashes may differ due to build paths alone. Investigate a decrease in S throughput.',
        'Only Fib/d1 were measured, without instrumentation. Other scenarios, full functional tests and A/A were skipped. CPU settings were preserved.', '',
        '| Version/backend | Source SHA-256 | Executable SHA-256 | Frozen artifact directory |', '| --- | --- | --- | --- |']
    for key,bundle in bundles.items():
        lines.append(f'| {key} | {bundle["source_sha256"]} | {bundle["driver"]["driver_sha256"]} | {config["bundles"][key]} |')
    reuse_number = 1
    while (args.directory / f'compare-{reuse_number:02d}').exists():
        reuse_number += 1
    reuse_run = f'compare-{reuse_number:02d}'
    lines += ['', '`before/source` contains HEAD and `after/source` contains the initial working-tree snapshot, including relevant uncommitted inputs.',
        '`before/artifacts/{S,H}`, `after/artifacts/{S,H}` each contain the executable, Kernel, BPA, dependency images and build evidence.',
        '`comparison.json` contains per-process TPS. `timings.json` and `raw/` retain requests, commands, receipts and instruction/gas counts.',
        'To remeasure the saved binaries and images without compiling or including subsequent edits:', '```bash',
        f'python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 compare --directory {args.directory} --run {reuse_run} --cpu {config["cpu"]} --reuse',
        '```', 'To regenerate only the report:', '```bash',
        f'python3 -B scripts/diagnostics/host_mmu_p.py p4 bb1 report --directory {args.directory} --run {args.run}', '```']
    write_json(folder / 'comparison.json', result)
    (folder / 'summary.md').write_text('\n'.join(lines) + '\n')
    print(decision, folder / 'summary.md', flush=True)
    return 0


BB1_PAIRED_SCHEMA = 'txplane.host-mmu.bb1-paired.v1'


def bb1_paired_schedule(pairs, start_after=False, baseline_only=False):
    """Alternate AB/BA independently for each backend and scenario. A baseline run measures only before."""
    return [(g, c, n, a) for g in ('S', 'H') for c in BB1_QUICK_CASES for n in range(pairs)
            for a in (('before',) if baseline_only else
                      (('after', 'before') if bool(n % 2) != start_after else ('before', 'after')))]


def bb1_paired_tools():
    return {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in
            [Path(__file__), ROOT / 'scripts/quick-perf.py', ROOT / 'scripts/performance/quick_perf_driver.py',
             *sorted(SUPPORT.glob('*.py'))]}


def bb1_paired_inputs(root, plan, experiment, baseline_only=False, create=False, fixed_host=False):
    """Reuse frozen builds and fixed contracts. Select the Kernel according to the experiment without modifying the original bundle."""
    arms = ('before',) if baseline_only else ('before', 'after')
    bundles = {g + ':' + a: bb1_compare_verify_bundle(root / a / 'artifacts' / g, g, plan['sources'][a])
               for g in ('S', 'H') for a in arms}
    if fixed_host:
        require(experiment == 'guest-work', 'fixed-host is available only for guest-work')
        if not baseline_only:
            before, after = (plan['sources'][a]['source_files'] for a in ('before','after'))
            changed = {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)}
            require(all(p.startswith(('kernel/', 'docs/', 'vm/scripts/')) or p in ('scripts/diagnostics/host_mmu_p.py', 'scripts/tests/test_host_mmu_p.py')
                        or (p.startswith('common/txplane_abi/releases/') and p.endswith('/abi-lock.toml')) for p in changed),
                    'Non-Kernel product source differs between fixed-host arms. The comparison cannot isolate Kernel changes')
    anchor = bundles['S:before']['guests']
    original_drivers = {g:bundles[g + ':before']['driver'] for g in ('S', 'H')}
    for arm in arms:
        folder = root / 'paired-inputs' / experiment / arm; manifest = folder / 'selection.json'
        origins = {k: sha((root / k.split(':')[1] / 'artifacts' / k.split(':')[0] / 'bundle.json').read_bytes())
                   for k in bundles if k == 'S:before' or k.split(':')[1] == arm}
        if create and not manifest.exists():
            require(not folder.exists(), 'An unfrozen input selection directory already exists:' + str(folder))
            folder.mkdir(parents=True)
            fibdir = folder / 'fib'; fibdir.mkdir()
            for name in ('fib.bpa', 'package.abi'):
                shutil.copyfile(Path(anchor['fib']['bpa']).parent / name, fibdir / name)
            guests = {'bundles': {}, 'fib': {**anchor['fib'], 'bpa': str(fibdir / 'fib.bpa')}}
            kernel_arm = arm if experiment == 'guest-work' else 'before'
            own = bundles['S:' + kernel_arm]['guests']
            for batch, item in anchor['bundles'].items():
                destination = folder / batch
                shutil.copytree(Path(item['path']) / 'handoff', destination / 'handoff')
                kernel = Path(own['bundles'][batch]['path']) / 'handoff/kernel.elf'
                shutil.copyfile(kernel, destination / 'handoff/kernel.elf')
                metadata = read(destination / 'handoff/manifest.json')
                metadata['files']['kernel.elf'] = {'sha256': sha(kernel.read_bytes()), 'size': kernel.stat().st_size}
                write_json(destination / 'handoff/manifest.json', metadata)
                hashes = files_hashes(destination)
                record = deepcopy(own['bundles'][batch]['record'])
                record.update(kernel_sha256=sha(kernel.read_bytes()), files=hashes)
                guests['bundles'][batch] = {'path': str(destination), 'record': record, 'frozen_guest_files': hashes}
            write_json(manifest, {'experiment': experiment, 'arm': arm, 'origins': origins,
                                  'guests': guests, 'files': files_hashes(folder)})
        selected = read(manifest)
        require(selected['experiment'] == experiment and selected['arm'] == arm
                and selected['origins'] == origins, 'Input selection differs from the frozen build identity')
        require(selected['files'] == {k:v for k,v in files_hashes(folder).items() if k != 'selection.json'},
                'Frozen contract or Kernel selection changed')
        for batch, item in selected['guests']['bundles'].items():
            if experiment == 'guest-work':
                own = [Path(bundles[g + ':' + arm]['guests']['bundles'][batch]['path']) / 'handoff/kernel.elf'
                       for g in ('S', 'H')]
                require(len({sha(p.read_bytes()) for p in own}) == 1
                        and sha((Path(item['path']) / 'handoff/kernel.elf').read_bytes()) == sha(own[0].read_bytes()),
                        'Same-version S/H Kernels differ, or the selected Kernel does not belong to this build')
        for group in ('S', 'H'):
            b = bundles[group + ':' + arm]
            b = {**b, 'guests': selected['guests'], 'driver':original_drivers[group] if fixed_host else b['driver'],
                 'selection': {'path': str(manifest), 'sha256': sha(manifest.read_bytes())}}
            assert_inputs(b['guests'], {'version': {group: b['driver']}})
            bundles[group + ':' + arm] = b
    return bundles


def bb1_paired_business(value):
    if isinstance(value, dict):
        return {k: bb1_paired_business(v) for k,v in value.items() if k not in ('native_instructions', 'gas_consumed')}
    if isinstance(value, list):
        return [bb1_paired_business(v) for v in value]
    return value


def bb1_paired_workload(request, experiment):
    value = deepcopy(request)
    if experiment == 'guest-work':
        value.pop('kernel_sha256')
    for field in ('kernel', 'bpa'):
        value.pop(field)
    return input_hash(value)


def bb1_paired_accounting(raw, case):
    rows = raw['transactions'][1:]
    require(len(rows) == 8, 'Expected eight calls after deployment')
    result = [[r['receipt']['native_instructions'], r['receipt']['gas_consumed']] for r in rows]
    require(all(type(n) is int and n > 0 for pair in result for n in pair), 'Invalid instruction or gas count')
    if case == 'fib-10':
        require(all(r['receipt']['returned_hex'] == '' and r['receipt']['events_hex'] ==
                    [b'Fibonacci 10 is 55\n'.hex()] for r in rows), 'Incorrect Fib(10) output')
        before, after = raw['gas_before'], raw['gas_after']
        require(all(r['fee_settlement'] == {'fee_amount': r['receipt']['gas_consumed'],
                    'gas_object_id': before['id'], 'gas_used': r['receipt']['gas_consumed']} for r in rows),
                'Fib fee does not match actual gas used')
        require({k:v for k,v in before.items() if k not in ('balance', 'version')} ==
                {k:v for k,v in after.items() if k not in ('balance', 'version')} and
                after['balance'] == before['balance'] - sum(n[1] for n in result) and
                after['version'] == before['version'] + 8, 'Incorrect Fib fee object balance, identity or version')
    return result


def bb1_paired_verify(config, rows, bundles, quick, complete=True):
    expected = bb1_paired_schedule(config['pairs'], config['start_after'], config['baseline_only'])
    require([(r['group'], r['case'], r['pair'], r['arm']) for r in rows] == expected[:len(rows)]
            and (not complete or len(rows) == len(expected)), 'Paired samples are missing, duplicated or out of order')
    definitions = {c['id']:c for c in quick.cases()}; seen = set(); business = {}; account = {}; semantics = {}; inputs = {}
    for row in rows:
        group, case, arm = row['group'], row['case'], row['arm']; cap = row['capture']
        bundle = bundles[group + ':' + arm]; sample = Path(config['directory']) / 'raw' / group / case / str(row['pair']) / arm
        require(Path(cap['sample']) == sample, 'Raw sample is outside the expected location')
        bb1_verify_capture(cap, bundle['driver'], bundle['guests'], quick, definitions[case], config['cpu'], row['pair'])
        require(cap['process_instance_id'] not in seen, 'Process reused'); seen.add(cap['process_instance_id'])
        raw, request = read(sample / 'sequence.json'), read(sample / 'request.json')
        value = bb1_paired_business(quick.comparable_business(definitions[case], raw))
        require(business.setdefault(case, value) == value, 'Workload outcomes differ across versions or S/H')
        counts = bb1_paired_accounting(raw, case)
        key = (arm, case) if config['experiment'] == 'guest-work' else case
        require(account.setdefault(key, counts) == counts, 'Same-version S/H counts differ, or a host-only change altered instructions or gas')
        require(semantics.setdefault((arm, case), cap['semantic_sha256']) == cap['semantic_sha256'], 'Same-version S/H semantic digests differ')
        workload = bb1_paired_workload(request, config['experiment'])
        require(inputs.setdefault((group, case), workload) == workload, 'Workload inputs differ beyond the permitted Kernel change')
        require(row['accounting'] == counts and row['business_sha256'] == sha(encoded(value))
                and row['workload_sha256'] == workload, 'Derived summary differs from raw evidence')


def bb1_paired_statistics(rows, group, case, baseline_only=False):
    selected = sorted((r for r in rows if (r['group'], r['case']) == (group, case)), key=lambda r:r['pair'])
    arms = ('before',) if baseline_only else ('before', 'after')
    values = {a: [r['capture']['cohorts']['steady']['tps'] for r in selected if r['arm'] == a] for a in arms}
    require(all(v and all(type(n) in (int, float) and math.isfinite(n) and n > 0 for n in v) for v in values.values())
            and len({len(v) for v in values.values()}) == 1, 'Invalid or missing TPS samples')
    median = {a:statistics.median(v) for a,v in values.items()}; mean = {a:statistics.mean(v) for a,v in values.items()}
    result = {'median_tps': median, 'mean_tps': mean, 'per_process_tps': values,
              'accounting': {a:next(r['accounting'] for r in selected if r['arm'] == a) for a in arms}}
    if not baseline_only:
        deltas = [(b/a - 1)*100 for a,b in zip(values['before'], values['after'])]
        result.update(median_percent=(median['after']/median['before']-1)*100,
                      mean_percent=(mean['after']/mean['before']-1)*100, pair_percent=deltas,
                      slow_pairs=[{'pair':i, 'before_tps':values['before'][i], 'after_tps':values['after'][i], 'percent':v}
                                  for i,v in enumerate(deltas) if v < 0])
    return result


def bb1_paired_decision(comparisons, experiment, initial=None):
    eligible = {key for key,c in comparisons.items() if c['median_percent'] >= 1
                and (experiment == 'guest-work' or key.startswith('H:'))}
    regressions = [key for key,c in comparisons.items() if c['median_percent'] < 0]
    confirmed = eligible & set(initial['qualifying_combinations']) if initial is not None else eligible
    passed = bool(confirmed) and not regressions and (initial is None or initial['decision'] == 'CANDIDATE_GAIN')
    return {'decision': ('CONFIRMED_GAIN' if initial is not None else 'CANDIDATE_GAIN') if passed else 'NO_GAIN',
            'qualifying_combinations': sorted(eligible), 'confirmed_combinations': sorted(confirmed) if initial else [],
            'regressions': regressions, 'mean_regressions': [k for k,c in comparisons.items() if c['mean_percent'] < 0]}


def bb1_paired_report(args):
    root = args.directory.resolve(); folder = root / args.run; config = read(folder / 'parameters.json')
    require(config['schema'] == BB1_PAIRED_SCHEMA and config['status'] == 'COMPLETED', 'Paired measurement incomplete')
    require(config['tools'] == bb1_paired_tools(), 'Analysis tool changed. Recompute with the measurement version')
    plan = bb1_compare_snapshot(root, reuse=True)
    require(config['sources'] == {a:plan['sources'][a]['source_sha256'] for a in config['sources']}, 'Frozen source identity changed')
    bundles = bb1_paired_inputs(root, plan, config['experiment'], config['baseline_only'], fixed_host=config['fixed_host'])
    require(config['identities'] == {k:{'driver_sha256':v['driver']['driver_sha256'], 'selection':v['selection']}
                                   for k,v in bundles.items()}, 'Timed artifact identity changed')
    for item in config['validation_evidence']:
        require(sha(Path(item['path']).read_bytes()) == item['sha256'], 'Functional evidence changed')
    rows = read(folder / 'timings.json'); quick = build_survey_module()
    bb1_paired_verify(config, rows, bundles, quick)
    comparisons = {g + ':' + c:bb1_paired_statistics(rows, g, c, config['baseline_only'])
                   for g in ('S', 'H') for c in BB1_QUICK_CASES}
    initial = None
    if config['confirm'] is not None:
        linked = config['confirm']; earlier = root / linked['run']
        require(all(sha((earlier / name).read_bytes()) == digest for name,digest in linked['files'].items()), 'Initial measurement evidence changed')
        old = read(earlier / 'parameters.json')
        require(not old['baseline_only'] and old['confirm'] is None and old['status'] == 'COMPLETED'
                and old['cpu'] == config['cpu'] and old['identities'] == config['identities']
                and old['experiment'] == config['experiment'] and old['fixed_host'] == config['fixed_host']
                and old['tools'] == config['tools'] and old['sources'] == config['sources']
                and old['start_after'] != config['start_after'],
                'Confirmation must independently retest the same artifacts, CPU and experiment in reverse order')
        previous_rows = read(earlier / 'timings.json'); bb1_paired_verify(old, previous_rows, bundles, quick)
        require(not {r['capture']['process_instance_id'] for r in rows} &
                {r['capture']['process_instance_id'] for r in previous_rows}, 'Confirmation reused initial processes')
        initial = bb1_paired_decision({g + ':' + c:bb1_paired_statistics(previous_rows, g, c)
                                     for g in ('S', 'H') for c in BB1_QUICK_CASES}, config['experiment'])
    decision = {'decision':'BASELINE_ONLY'} if config['baseline_only'] else bb1_paired_decision(comparisons, config['experiment'], initial)
    result = {'schema':BB1_PAIRED_SCHEMA, 'comparisons':comparisons, **decision, 'business_gate':'PASS',
              'per_version_backend_accounting_gate':'PASS', 'full_functional_gate':'NOT_RUN_BY_THIS_TOOL',
              'permission_boundary_gate':'SEPARATE_VALIDATION_REQUIRED', 'count_change_reason':config['count_change_reason']}
    write_json(folder / 'comparison.json', result)
    lines = ['# Fib-10 / d1 paired measurements with frozen artifacts', '', f'Generated: {datetime.now().astimezone().isoformat(timespec="seconds")}; CPU {config["cpu"]}; baseline `{config["commit"]}`.',
             f'Experiment: {config["experiment"]}; per combination: {config["pairs"]} ' + ('before processes.' if config['baseline_only'] else 'independent process pairs, S then H, alternating AB/BA.'),
             f'Fixed host executable: {config["fixed_host"]} (when enabled, both arms use the before executable for their backend).',
             'Each process makes eight calls after deployment. TPS uses the full interval of calls 4–8 including gaps and excludes compilation/deployment. The gate uses medians. Means and all slow samples are retained.',
             f'Count changes: {config["count_change_reason"] or "host-only comparison, expects Guest instructions/Gas unchanged"}.', '',
             '| Backend/scenario | Before median TPS | After median TPS | Median change | Before mean TPS | After mean TPS | Mean change |',
             '| --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for key,c in comparisons.items():
        after = (f'{c["median_tps"]["after"]:.4f}', f'{c["median_percent"]:+.3f}%', f'{c["mean_tps"]["after"]:.4f}', f'{c["mean_percent"]:+.3f}%') if not config['baseline_only'] else ('—',)*4
        lines.append(f'| {key} | {c["median_tps"]["before"]:.4f} | {after[0]} | {after[1]} | {c["mean_tps"]["before"]:.4f} | {after[2]} | {after[3]} |')
    lines += ['', f'Result: **{decision["decision"]}**. A baseline run does not assess improvement. Screening is separate from full functional and performance acceptance.',
              'Shared optimizations require at least +1% median TPS in one of the four combinations and no drop in the others. Host optimizations require the gain on H and no measured drop on S. The same combination must qualify on confirmation.',
              'Identical S binaries do not waive a measured drop. Mean decreases are flagged below even when the median passes.',
              'Same-version S/H instruction counts, gas, workload and state digests agree. Fib fees were checked per transaction against actual gas. The d1 protocol emits no fee object to validate.',
              'Validate permissions, error precedence, call depth, out-of-gas and rollback separately. parameters.json records supporting files in validation_evidence.', '',
              '| Backend/scenario | Before TPS (all processes) | After TPS (all processes) | Pairs with a decrease (zero-based) |', '| --- | --- | --- | --- |']
    for key,c in comparisons.items():
        lines.append(f'| {key} | {", ".join(f"{v:.4f}" for v in c["per_process_tps"]["before"])} | '
                     f'{", ".join(f"{v:.4f}" for v in c["per_process_tps"].get("after", []))} | '
                     f'{", ".join(str(v["pair"]) for v in c.get("slow_pairs", []))} |')
    lines += ['', 'Combinations with a lower mean:' + ', '.join(decision.get('mean_regressions', [])),
              'raw/ contains receipts, commands and requests. See comparison.json for per-transaction instructions, gas and decreases by pair. parameters.json records frozen binaries and inputs.']
    (folder / 'summary.md').write_text('\n'.join(lines) + '\n')
    print(decision['decision'], folder / 'summary.md', flush=True)
    return 0


def bb1_paired_run(args):
    require(args.cpu in os.sched_getaffinity(0) and args.pairs > 0 and args.timeout > 0, 'Invalid CPU, pair count or timeout')
    require(args.cases == ','.join(BB1_QUICK_CASES), 'paired requires Fib-10 and d1')
    require(Path(args.run).name == args.run and args.run not in ('.', '..'), 'run must be a single directory name')
    require(not (args.baseline_only and args.confirm), 'Baseline collection cannot serve as a confirmation run')
    require(args.experiment != 'guest-work' or args.count_change_reason.strip(), 'guest-work requires an explanation of instruction/gas changes')
    root = args.directory.resolve(); folder = root / args.run; require(not folder.exists(), 'Choose a new run to preserve earlier samples')
    plan = bb1_compare_snapshot(root, reuse=True)
    bundles = bb1_paired_inputs(root, plan, args.experiment, args.baseline_only, create=True, fixed_host=args.fixed_host)
    config = {'schema':BB1_PAIRED_SCHEMA, 'directory':str(folder), 'status':'RUNNING', 'commit':plan['commit'],
              'created_at':datetime.now().astimezone().isoformat(timespec='seconds'), 'cpu':args.cpu, 'pairs':args.pairs,
              'timeout':args.timeout, 'baseline_only':args.baseline_only, 'experiment':args.experiment, 'fixed_host':args.fixed_host,
              'count_change_reason':args.count_change_reason, 'start_after':False, 'confirm':None,
              'sources':{a:plan['sources'][a]['source_sha256'] for a in (('before',) if args.baseline_only else ('before','after'))},
              'identities':{k:{'driver_sha256':v['driver']['driver_sha256'], 'selection':v['selection']} for k,v in bundles.items()},
              'tools':bb1_paired_tools(), 'validation_evidence':[
                  {'path':str(p.resolve()), 'sha256':sha(p.read_bytes())} for p in args.validation_evidence]}
    if args.confirm:
        require(Path(args.confirm).name == args.confirm and args.confirm not in ('.', '..', args.run), 'confirm must name a different single-level run')
        previous = root / args.confirm; old = read(previous / 'parameters.json')
        require(old['schema'] == BB1_PAIRED_SCHEMA and old['status'] == 'COMPLETED' and not old['baseline_only']
                and old['confirm'] is None and old['cpu'] == args.cpu and old['identities'] == config['identities']
                and old['experiment'] == args.experiment and old['fixed_host'] == args.fixed_host
                and old['tools'] == config['tools'] and old['sources'] == config['sources'],
                'Initial run incomplete or confirmation artifacts, CPU or experiment differ')
        config['start_after'] = not old['start_after']
        config['confirm'] = {'run':args.confirm, 'files':{name:sha((previous/name).read_bytes())
                                for name in ('parameters.json', 'timings.json', 'comparison.json')}}
    folder.mkdir(); write_json(folder / 'parameters.json', config); rows = []
    quick = build_survey_module(); definitions = {c['id']:c for c in quick.cases()}
    try:
        with bb1_compare_lease(), compiler_idle(wait=True):
            for group,case,pair,arm in bb1_paired_schedule(args.pairs, config['start_after'], args.baseline_only):
                print(f'Timing {group}/{case} {pair + 1}/{args.pairs} {arm}', flush=True)
                bundle = bundles[group + ':' + arm]; sample = folder / 'raw' / group / case / str(pair) / arm
                cap = capture(quick, definitions[case], bundle['guests'], bundle['driver'], group, sample, args.cpu, args.timeout, pair)
                raw, request = read(sample/'sequence.json'), read(sample/'request.json')
                rows.append({'group':group, 'case':case, 'pair':pair, 'arm':arm, 'capture':cap,
                             'accounting':bb1_paired_accounting(raw, case),
                             'business_sha256':sha(encoded(bb1_paired_business(quick.comparable_business(definitions[case], raw)))),
                             'workload_sha256':bb1_paired_workload(request, args.experiment)})
                write_json(folder / 'timings.json', rows)
                if not args.baseline_only and sum((r['group'],r['case']) == (group,case) for r in rows) == args.pairs * 2:
                    c = bb1_paired_statistics(rows, group, case)
                    print(f'{group}/{case}: median {c["median_tps"]["before"]:.4f} -> {c["median_tps"]["after"]:.4f} TPS '
                          f'({c["median_percent"]:+.3f}%); mean {c["mean_percent"]:+.3f}%; pending all four combinations and semantic revalidation', flush=True)
            bb1_paired_verify(config, rows, bundles, quick)
            bb1_paired_inputs(root, plan, args.experiment, args.baseline_only, fixed_host=args.fixed_host)
            require(config['tools'] == bb1_paired_tools(), 'Tool changed during measurement')
        config['status'] = 'COMPLETED'; write_json(folder / 'parameters.json', config)
        return bb1_paired_report(args)
    except BaseException as error:
        config.update(status='FAILED', error=str(error)); write_json(folder / 'parameters.json', config)
        (folder / 'summary.md').write_text(f'# Measurement incomplete\n\n{error}\n\nAll raw samples retained. Partial samples cannot establish a gain.\n')
        raise


def bb1_main(argv=None):
    parser = argparse.ArgumentParser(description=BB1_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('build','diagnose','profile','measure','report','quick','compare','paired'))
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--arm', choices=('before','after'), default='before')
    parser.add_argument('--guest-manifest', type=Path)
    parser.add_argument('--cargo-target', type=Path)
    parser.add_argument('--kinds', default='H,S,diagnostic')
    parser.add_argument('--cpu', type=int, default=10)
    parser.add_argument('--cases')
    parser.add_argument('--invocations', type=int, default=128)
    parser.add_argument('--sudo-perf', action='store_true')
    parser.add_argument('--pairs', type=int)
    parser.add_argument('--run')
    parser.add_argument('--timeout', type=int, default=180)
    parser.add_argument('--repetitions', type=int, default=3, help='Independent compare processes per version, backend and scenario (default: 3)')
    parser.add_argument('--reuse', action='store_true', help='Remeasure the two frozen compare versions and images without compiling or including later edits')
    parser.add_argument('--resume', action='store_true', help='Resume building both frozen source versions for compare. Keep failed logs and measure under a new --run')
    parser.add_argument('--experiment', choices=('host-only','guest-work'), default='host-only', help='paired: host-only fixes all Guest inputs. guest-work permits documented Kernel workload changes')
    parser.add_argument('--fixed-host', action='store_true', help='paired guest-work: verify identical non-Kernel product source and use the before S/H host binaries for both arms')
    parser.add_argument('--count-change-reason', default='', help='Required for paired guest-work: explain the source of instruction/gas changes')
    parser.add_argument('--baseline-only', action='store_true', help='paired: collect only before S/H Fib/d1 (default: three processes per group). No optimization verdict')
    parser.add_argument('--confirm', help='paired: independently confirm an initial run using the same artifacts in reverse starting order (default: eleven pairs)')
    parser.add_argument('--validation-evidence', type=Path, action='append', default=[], help='paired: attach separate functional validation evidence (repeatable). Its hash is recorded without claiming full acceptance')
    args = parser.parse_args(argv)
    args.cases = args.cases or (','.join(BB1_QUICK_CASES) if args.command in ('quick', 'compare', 'paired') else
                               ','.join(BB1_CASES[2:4] if args.command == 'profile' else BB1_DEFAULT_CASES))
    args.pairs = args.pairs if args.pairs is not None else ((3 if args.baseline_only else 11 if args.confirm else 9)
                    if args.command == 'paired' else 3 if args.command == 'quick' else 7)
    args.run = args.run or ('quick-fib-d1-01' if args.command == 'quick' else 'compare-01')
    try:
        return {'build':bb1_build,'diagnose':bb1_diagnose,'profile':bb1_profile,'measure':bb1_measure,
                'report':bb1_report,'quick':bb1_quick,'compare':bb1_compare_run,'paired':bb1_paired_run}[args.command](args)
    except BB1QuickSetupError as error:
        parser.exit(2, f'Error: {error}\n')
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        if args.command not in ('compare', 'paired'):
            raise
        parser.exit(2, f'{args.command} Failure: {error}\n')


STAGE_HANDLERS = {"p0": p0_main, "p1": p1_main, "p2": p2_main, "p3": p3_main, "p4": p4_main}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("stage", help="Stage: p0, p1, p2, p3 or p4")
    parser.add_argument("arguments", nargs=argparse.REMAINDER, help="Commands and arguments for the selected stage")
    args = parser.parse_args(argv)
    if args.stage not in STAGE_HANDLERS:
        parser.error(f"Phase {args.stage!r} is not implemented. Available stages: {', '.join(STAGE_HANDLERS)}")
    result = STAGE_HANDLERS[args.stage](args.arguments)
    return 0 if result is None else result


if __name__ == "__main__":
    sys.exit(main())
