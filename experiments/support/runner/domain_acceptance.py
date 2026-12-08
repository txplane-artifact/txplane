"""E03 engineering evidence gate; scientific dependencies remain separate.

This module consumes actual command logs and the sealed source build. It does
not accept a caller-provided PASS flag, run another benchmark, or copy compiler
caches. The existing Stable V1 checker owns its non-overlapping T1--T10 scopes.
"""
import csv
import hashlib
import io
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

from build_storage import source_identity as identity, source_layout, verify_provenance
from t6_scan import encoded, read, require, sha, write_new

SCHEMA = "txplane.domain-engineering-acceptance.v2"
LEGACY_SCHEMA = "txplane.domain-engineering-acceptance.v1"
REUSE_SCHEMA = "txplane.domain-engineering-acceptance.v3"
STRICT_SCHEMA = "txplane.domain-engineering-acceptance.v4"
STRICT_APPLICABILITY_SCHEMA = "txplane.domain-strict-applicability.v1"
STAGES = ("t1-t8", "components", "t9", "t10")
CHECKER = "vm/scripts/e2e-txplane-stable-v1.sh"
CHECK_ONLY = {"ledger-interface", "workspace-default", "workspace-runtime"}
COMPONENTS = {"abi-identity", "gate-oracles", "chain-default", "chain-runtime", "vm-library", "vm-contracts",
              "host-call", "kernel-abi", "kernel-unit", "sdk-host", "sdk-runtime"} | CHECK_ONLY
LEGACY_TEST_KINDS = {"runner", "e02", "protocol", "allocator"}
TEST_KINDS = LEGACY_TEST_KINDS | {"domain"}


def check_matrix_profile(meta):
    require(meta.get("profile") in ("quick", "paper") and meta.get("full_matrix") is True,
            "engineering acceptance requires a complete quick or paper matrix")


def complete_pairs(summary, plan):
    from domain_workloads import comparison_pairs
    expected = {left + "::" + right for left, right in comparison_pairs(plan)}
    comparisons = summary.get("paired_comparisons", {})
    if not expected or set(comparisons) != expected:
        return False
    for name in expected:
        wall = comparisons[name].get("wall_ns", {})
        delta = wall.get("delta", {})
        bounds = delta.get("ci95")
        if (wall.get("status") != "paired-ci-available" or wall.get("independent_pairs") != plan["blocks"]
                or [row.get("block_id") for row in wall.get("pairs", ())] != list(range(plan["blocks"]))
                or not isinstance(bounds, list) or len(bounds) != 2
                or not all(type(x) in (int, float) and math.isfinite(x) for x in [delta.get("estimate"), *bounds])
                or bounds[0] > bounds[1]):
            return False
    return True


def completion(summary, contract, plan):
    """Separate E03's own acceptance from unbound cross-experiment evidence.

    Only the collector calls this after recomputing raw and engineering proof.
    An external claim needs its own validating consumer, never a supplied PASS.
    """
    expected = {case["id"] for case in plan["cases"] if case["factor"] == "deployment"}
    probes = summary.get("probe_calibration", {})
    probe_valid = bool(expected) and set(probes) == expected and all(
        row.get("status") == "valid" and row.get("semantic_equivalence", {}).get("status") == "PASS"
        for row in probes.values())
    canonical = set(plan.get("performance_aliases", {}).values())
    paper = plan.get("profile") == summary.get("profile") == "paper"
    revised = plan.get("sampling_revision",1) >= 2
    statistics_reason = "every canonical cell has the frozen valid block/sample population; numerical thresholds are advisory"
    def complete_distribution(row):
        from domain_statistics import complete_population
        if plan.get("sampling_revision") == 3:
            from domain_statistics import descriptive_p95_present
            if not descriptive_p95_present(row):
                return False
        count,blocks=plan["measured_transactions"],plan["blocks"]
        population_allowed = blocks == 20 and count in (50, 100) if revised else blocks >= 20 and count == 500
        return population_allowed and complete_population(row, blocks, count)
    statistics_valid = paper and bool(canonical) and all(
        complete_distribution(summary.get("statistics", {}).get(cell, {})) for cell in canonical)
    if plan.get("sampling_revision") == 3:
        statistics_valid = statistics_valid and complete_pairs(summary, plan)
        statistics_reason = "all frozen block populations and paired wall-time differences with 95% CI; p95 is descriptive"
    stopping_valid = paper and summary.get("stopping", {}).get("action") == "stop-valid"
    timing_pending = []
    for cell in sorted(canonical):
        calibration = summary.get("timing_calibration", {}).get(cell + "::performance::off", {})
        for metric in ("service", "process_cpu"):
            status = calibration.get(metric, {}).get("status", "missing")
            if status != "resolved":
                timing_pending.append(dict(case_id=cell, metric=metric, status=status))
    if not canonical:
        timing_pending.append(dict(reason="missing canonical performance population"))
    if not paper:
        timing_pending.append(dict(reason="timing resolution qualification requires paper profile"))
    timing_valid = not timing_pending
    # A measured duration below the clock-resolution threshold stays explicitly
    # unresolved, but does not prevent completion. Missing/invalid clocks still do.
    timing_complete = all(row.get("status") == "requires-legal-batching-or-coarser-stage" for row in timing_pending)
    pending = []
    for valid, reason in ((summary.get("matrix_complete") is True, "complete required matrix and independent oracle"),
                          (summary.get("engineering_complete") is True, "current source strict regression, affected tests and clean replay"),
                          (statistics_valid, statistics_reason),
                          (stopping_valid, "valid terminal decision under the frozen stopping policy"),
                          (timing_complete, "all canonical performance off service and CPU clocks have valid calibration evidence"),
                          (probe_valid, "all deployment cells have off/count/trace full receipt equivalence")):
        if not valid:
            pending.append(reason)
    dependencies = {
        "C2": dict(status="blocked-external", required_atoms=["EA-E04-PATH", "EA-E04-COVER", "EA-E04-ATTACK", "EA-E04-EFFECT"],
                   reason="no compatible E04 complete mediation and effect-exit proof bound to this run"),
        "H0": dict(status="unbound-evidence", required_atoms=["E01 complete functional gate"],
                   reason="E01 and strict regression are reusable inputs; source, suite, artifact and scope binding still required"),
        "H1": dict(status="blocked-external", required_atoms=["E04 complete enforcement coverage"],
                   reason="E03 selected boundary cases do not replace the closed-world path inventory and coverage denominator"),
        "H5": dict(status="partial-e03", required_atoms=["EA-E06-STAGES", "EA-E07-COST-CLEANUP"],
                   reason="P1-Cost also requires E06/E07; E03 statistics and probe evidence cover E03 only"),
        "H6-S": dict(status="partial-e03", required_atoms=["E08-A domain-workload cache equivalence", "E08-B domain-workload reset histories", "E08-D domain-workload probe equivalence"],
                     reason="E03 recovery and probe evidence are scoped inputs; W-SMOKE results do not establish the E03 cache/history matrix"),
    }
    require(set(contract["science_gate"]) == set(dependencies), "unsupported scientific dependency contract")
    artifact = dict(gate="H6-A", status="partial-reproduction",
                    required=["independent clean-environment source rebuild and timed MWE",
                              "complete environment/dependency lock and resource accounting",
                              "immutable long-term release archive"],
                    reason="local relocated raw replay is necessary but does not certify the complete Artifact gate")
    statistics_qualified = statistics_valid and (revised or all(
        summary["statistics"][cell].get("status") == "qualified" for cell in canonical))
    return dict(e03_complete=not pending, e03_pending=pending, statistical_qualified=statistics_qualified,
                statistical_qualification_scope=(statistics_reason if revised else "frozen wall_ns sample, CI and drift requirements across every canonical cell; timing resolution, CPU and other metric qualifications are separate"),
                timing_resolution_qualified=timing_valid, timing_resolution_pending=timing_pending,
                probe_semantics_qualified=probe_valid, scientific_blockers=dependencies,
                artifact_blockers=artifact, science_pass=False, artifact_ready=False, paper_candidate=False)


def _hash(path):
    from real_evidence import stream_digest
    with Path(path).open("rb") as stream:
        return stream_digest(stream)


def _fields(text, prefix):
    lines = [line for line in text.splitlines() if line.startswith(prefix)]
    require(len(lines) == 1, "missing/duplicate acceptance summary")
    pairs = [word.split("=", 1) for word in lines[0].split()[1:] if "=" in word]
    require(len({k for k, _ in pairs}) == len(pairs), "duplicate summary field")
    return dict(pairs)


def check_tests(text, kind):
    """Reject successful exits containing no executed tests or ignored tests."""
    if kind in ("runner", "e02", "gate-oracles"):
        rows = re.findall(r"^Ran (\d+) tests? in [^\n]+$", text, re.MULTILINE)
        # Match all four regressions in Stable V1 components_checks.
        count = 4 if kind == "gate-oracles" else 1
        require(len(rows) == count and all(int(n) > 0 for n in rows)
                and len(re.findall(r"^OK$", text, re.MULTILINE)) == count
                and not re.search(r"^(FAILED|ERROR:|FAIL:|OK \()", text, re.MULTILINE),
                "test evidence missing, failed, zero-test or skipped")
        return dict(passed=sum(map(int, rows)), failed=0, ignored=0, suites=count)
    rows = re.findall(r"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored;", text, re.MULTILINE)
    require(rows and all(status == "ok" and failed == "0" and (ignored == "0" or kind == "strict-component")
                         for status, _, failed, ignored in rows)
            and sum(int(passed) for _, passed, _, _ in rows) > 0, "Cargo evidence missing, failed, zero-test or ignored")
    return dict(passed=sum(int(row[1]) for row in rows), failed=0, ignored=sum(int(row[3]) for row in rows), suites=len(rows))


def check_test_command(kind, argv):
    require(isinstance(argv, list) and argv and all(isinstance(v, str) for v in argv), "missing executed test command")
    if kind in ("runner", "e02"):
        directory = "experiments/support/runner/tests" if kind == "runner" else "experiments/e02-authorization/tests"
        args = argv[2:] if argv[1:2] == ["-B"] else argv[1:]
        require(Path(argv[0]).name.startswith("python") and args[:3] == ["-m", "unittest", "discover"],
                "test command does not run unittest discovery")
        args, seen = args[3:], set()
        while args:
            arg, args = args[0], args[1:]
            if arg in ("-s", "-p"):
                require(arg not in seen and args and args[0] == (directory if arg == "-s" else "test_*.py"),
                        "test selection omits required cases")
                seen.add(arg)
                args = args[1:]
            else:
                require(arg in ("-v", "--verbose", "-q", "--quiet", "-b", "--buffer", "-c", "--catch"),
                        "filtered or unsupported test selection")
        require("-s" in seen, "test command does not cover the complete affected suite")
    else:
        require(Path(argv[0]).name == "cargo" and argv[1:2] == ["test"], "not a Cargo test command")
        require(kind in {"protocol", "allocator", "domain"}, "unknown Rust acceptance surface")
        selector = {"protocol": "workloads::protocol", "domain": "workloads::domain_sequence::tests",
                    "allocator": "observed_allocator_highwater_counts_owned_extents_and_resets"}[kind]
        package = "riscv32_vm" if kind == "allocator" else "txplane-chain"
        args, seen = argv[2:], set()
        while args:
            arg, args = args[0], args[1:]
            if arg == "--":
                # Output flags do not change which tests run. Extra positional
                # selectors, --exact and all spellings of --skip are rejected.
                require(all(value in ("--nocapture", "--show-output") for value in args), "filtered Rust test selection")
                break
            if arg in ("-p", "--features"):
                require(arg not in seen and args, "duplicate/missing Cargo acceptance option")
                require(args[0] == package if arg == "-p" else "workload-measurement" in args[0].replace(",", " ").split(),
                        "wrong Rust package or probes were not enabled")
                seen.add(arg)
                args = args[1:]
            elif arg == selector:
                require(arg not in seen, "duplicate Rust selector")
                seen.add(arg)
            else:
                require(arg in ("--offline", "--locked", "--lib", "--release", "-q", "--quiet"), "filtered or unsupported Rust test selection")
        require({"-p", "--features", selector} <= seen, "wrong Rust acceptance surface")


def check_source(source, bundle, *, reuse=None):
    """Validate exact source bytes; a separate source checkout is not required."""
    source, bundle = Path(source), Path(bundle)
    expected = read(bundle / "source-files.json")
    provenance = verify_provenance(bundle) if (bundle / "source.json").exists() else None
    if reuse is not None:
        from acceptance_reuse import snapshot, source_record, verify
        require(provenance is not None and provenance['files'] == expected,
                "reuse requires complete original source provenance")
        require(reuse.get('applicability_scope', 'all') in ('all','E03'), 'E03 reuse requires its own measurement scope')
        verify(reuse, original=provenance)
        checked = snapshot(source)
        require(checked in (reuse['original'], reuse['validation']), "unassessed validation source")
        return dict(source_files=expected, source_files_sha256=_hash(bundle / "source-files.json"),
                    validation_commit=checked['base_commit'], measurement_commit=provenance['base_commit'],
                    checked_source=source_record(checked), reuse=reuse,
                    build_snapshot_commit=read(bundle / "build.json")["source_commit"],
                    equivalence="unchanged measured system/workloads; separate maintenance validation source")
    # Current builds seal internal link targets, modes and dereferenced bytes.
    # Legacy bundles do not bind link layout and must still reject links.
    if provenance is None:
        require(not any((source / name).is_symlink() for name in expected), "validation source contains symlinks")
    actual = identity(source)
    require(actual == expected, "strict validation source differs from the sealed build")
    if provenance is not None:
        require(provenance["files"] == expected, "source provenance differs from the sealed build")
        require(source_layout(source, actual) == provenance["layout"], "strict source modes/links differ from the build")
    commit = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    return dict(source_files=actual, source_files_sha256=_hash(bundle / "source-files.json"),
                validation_commit=commit, build_snapshot_commit=(read(bundle / "build.json").get("snapshot_commit") or read(bundle / "build.json")["source_commit"]),
                **(dict(measurement_commit=provenance['base_commit']) if provenance is not None else {}),
                equivalence="exact source file set and bytes; validation Git commit may differ")


def check_strict(directory, checker):
    directory = Path(directory)
    top = _fields((directory / "summary.txt").read_text(), "TXPLANE_E2E_SUMMARY ")
    expected = dict(scope="stable-v1-t1-t10", mode="run", status="PASS", suite_id="7", source_strict="1",
                    candidate="1", suite_frozen="0", stages_fail="0")
    require(all(top.get(k) == v for k, v in expected.items()), "not an actual complete strict Stable V1 acceptance")
    timings = list(csv.DictReader(io.StringIO((directory / "timings.tsv").read_text()), delimiter="\t"))
    modern = "stable_kind" in top
    if modern:
        require(top.get("stable_kind") == "final" and top.get("t9_performance") == top.get("stable_final") == "PASS",
                "strict final performance did not pass")
    require([row["stage"] for row in timings] == (["prepare", *STAGES] if modern else list(STAGES))
            and all(row["exit"] == "0" and row["seconds"].isdigit() for row in timings), "strict stages missing/failed/reordered")
    for name in ["source-changes.txt"] + [f"source-after-{stage}.txt" for stage in STAGES]:
        require((directory / name).is_file() and (directory / name).stat().st_size == 0, "strict source changed during acceptance")
    provenance = dict(line.split("=", 1) for line in (directory / "provenance.txt").read_text().splitlines())
    require(provenance.get("source_strict") == "1" and provenance.get("suite_id") == "7"
            and provenance.get("release_state") == "candidate" and len(provenance.get("source_commit", "")) == 40,
            "strict source provenance missing")
    environment = dict(os.environ, TXPLANE_STRICT_SOURCE="1", PYTHONDONTWRITEBYTECODE="1")
    for stage in STAGES:
        # Reuse the frozen production validator, including T9's 45+10 counters.
        result = subprocess.run(["bash", "-c", 'source "$1"; check_stage_summary "$2" "$3" 0 run',
                                 "acceptance", str(Path(checker).resolve()), stage, str((directory / f"{stage}.log").resolve())],
                                env=environment, capture_output=True, text=True, timeout=30)
        require(result.returncode == 0, f"strict child {stage} failed independent summary validation: {result.stderr[-1000:]}")
    components = {path.stem.removeprefix("component-"): path for path in directory.glob("component-*.log")}
    require(set(components) == COMPONENTS, "component evidence logs missing/extra")
    cargo_kind = "strict-component" if modern else "cargo"
    tests = {name: check_tests(path.read_text(), "gate-oracles" if name == "gate-oracles" else cargo_kind)
             for name, path in components.items() if name not in CHECK_ONLY}
    return dict(summary=top, provenance=provenance, component_tests=tests)


def check_replay(text, expected_cases, expected_sequences):
    values = []
    import json
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and "matrix_complete" in row:
            values.append(row)
    require(len(values) == 1, "missing/duplicate offline replay result")
    row = values[0]
    require(row.get("matrix_complete") is True and row.get("failures") == []
            and row.get("verified_cases") == expected_cases and row.get("verified_sequences") == expected_sequences,
            "offline replay was incomplete or failed")
    return row


def _inventory(directory):
    result = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), "acceptance evidence contains symlink")
        if path.is_file() and path != directory / "record.json":
            result[path.relative_to(directory).as_posix()] = _hash(path)
    return result


def execution_files(run):
    """The terminal execution and checkpoint decisions are immutable inputs."""
    run = Path(run)
    paths = [run / "execution.json"] + list((run / "checkpoints").rglob("*"))
    require(all(path.is_file() and not path.is_symlink() for path in paths),
            "missing or unsafe execution evidence")
    return {path.relative_to(run).as_posix(): _hash(path) for path in sorted(paths)}


def execution_coverage(run):
    """Count the complete terminal prefix; collect separately recomputes its raw."""
    from domain_experiment import CHECKPOINT_SCHEMA, checkpoint_prefix, paper_checkpoints
    run = Path(run)
    meta, plan, timeline = (read(run / name) for name in ("run.json", "config/plan.json", "config/schedule.json"))
    require(meta["plan_sha256"] == _hash(run / "config/plan.json")
            and meta["schedule_sha256"] == _hash(run / "config/schedule.json"), "acceptance frozen coverage changed")
    files = execution_files(run)
    execution = read(run / "execution.json")
    protocol = meta.get("checkpoint_protocol")
    require(protocol in (None, CHECKPOINT_SCHEMA), "unknown acceptance checkpoint protocol")
    if protocol is not None:
        require(meta["profile"] == "paper" and meta["policy_sha256"] == _hash(run / "config/policy.json"),
                "acceptance checkpoint policy changed")
        points = paper_checkpoints(read(run / "config/policy.json")["block_checkpoints"], "paper")
        blocks = execution.get("completed_blocks")
        require(execution.get("schema") == protocol and type(blocks) is int and blocks in points
                and execution.get("maximum_blocks") == plan["blocks"] == points[-1],
                "acceptance terminal checkpoint changed")
        required = [point for point in points if point <= blocks]
        names = {"execution.json"} | {f"checkpoints/{point}{suffix}.json"
                                     for point in required for suffix in ("", "-execution")}
        require(set(files) == names, "acceptance checkpoint evidence missing/extra")
        records = {}
        for point in required:
            _, prefix = checkpoint_prefix(plan, timeline, point)
            state = read(run / "checkpoints" / f"{point}-execution.json")
            require(state == dict(schema=protocol, completed_attempts=len(prefix), failures=[], cancelled=False,
                                  completed_blocks=point, maximum_blocks=plan["blocks"]),
                    "acceptance checkpoint coverage incomplete")
            path = run / "checkpoints" / f"{point}.json"
            record = read(path)
            require(record.get("schema") == protocol and record.get("blocks") == point
                    and record.get("maximum_blocks") == plan["blocks"] and record.get("completed_attempts") == len(prefix)
                    and record.get("policy_sha256") == meta["policy_sha256"]
                    and record.get("schedule_sha256") == sha(encoded(timeline))
                    and record.get("prefix_schedule_sha256") == sha(encoded(prefix)), "acceptance checkpoint prefix changed")
            decision = record["decision"]
            require((decision.get("action") == "extend-fixed-batch" and decision.get("next_checkpoint") == points[points.index(point) + 1])
                    if point != blocks else (decision.get("action") in ("stop-valid", "stop-diagnostic")
                                             and decision.get("next_checkpoint") is None),
                    "acceptance checkpoint decision is not a complete terminal prefix")
            records[str(point)] = _hash(path)
        require(execution.get("checkpoint_records") == records, "acceptance checkpoint bindings changed")
        _, timeline = checkpoint_prefix(plan, timeline, blocks)
    else:
        require(set(files) == {"execution.json"}, "unexpected acceptance checkpoint evidence")
    require(execution.get("completed_attempts") == len(timeline) and execution.get("failures") == []
            and execution.get("cancelled") is False, "acceptance execution coverage incomplete")
    return len(timeline), files


def check_export(archive, run, bundle):
    """Require the portable package to contain these exact immutable inputs."""
    expected = {"build/" + name: digest for name, digest in read(bundle / "build.json")["files"].items()}
    expected["build/build.json"] = _hash(bundle / "build.json")
    expected["run/run.json"] = _hash(run / "run.json")
    expected.update({"run/" + name: digest for name, digest in execution_files(run).items()})
    for directory in (run / "raw", run / "config"):
        for path in directory.rglob("*"):
            if path.is_file():
                expected["run/" + path.relative_to(run).as_posix()] = _hash(path)
    expected["run/config/build-reference.json"] = sha(encoded(dict(schema="txplane.domain-tradeoff.build-reference.v1",
        path="../../build", build_sha256=_hash(bundle / "build.json"))))
    found, names = {}, set()
    with tarfile.open(archive, "r:gz") as stream:
        for entry in stream:
            path = Path(entry.name)
            require(not path.is_absolute() and ".." not in path.parts and (entry.isfile() or entry.isdir()),
                    "unsafe exported evidence entry")
            require(entry.name not in names, "duplicate export entry")
            names.add(entry.name)
            if entry.isfile():
                from real_evidence import stream_digest
                digest = stream_digest(stream.extractfile(entry))
                if entry.name in expected:
                    found[entry.name] = digest
                elif entry.name.startswith(("build/", "run/raw/", "run/config/", "run/checkpoints/")):
                    raise ValueError("unplanned exported proof file")
    require(found == expected and "verify.py" in names, "export omitted or changed immutable evidence")
    return sha(encoded(found))


def retain_reused_strict(strict_results, validation, commit, *, source_files=None):
    """Keep the original run name and native child evidence for offline checks."""
    from control_strict import _verify_commit
    from strict_artifacts import RETENTION_DIR
    strict_results, validation = Path(strict_results), Path(validation)
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', strict_results.name), 'invalid original strict run name')
    original = _verify_commit(strict_results, commit, source_files=source_files)
    native = validation / 'strict-original' / strict_results.name
    native.mkdir(parents=True)
    for path in strict_results.iterdir():
        if path.is_file() and path.suffix in ('.log', '.txt', '.tsv', '.json'):
            require(not path.is_symlink(), 'linked strict evidence cannot be retained')
            shutil.copy2(path, native / path.name)
    for name in ('foundation-results', 't6-t8-results', 't9-results', 't10-results', RETENTION_DIR):
        subprocess.run(['cp', '--archive', '--reflink=auto', '--', str(strict_results / name), str(native / name)], check=True)
    # T9 can retain a measured configured BPA under the run's tmp directory.
    for row in read(strict_results / RETENTION_DIR / 'manifest.json')['records']:
        relative = Path(row['retained_path'])
        require(not relative.is_absolute() and '..' not in relative.parts, 'invalid retained artifact path')
        target = native / relative
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(strict_results / relative, target)
    require(_verify_commit(native, commit, source_files=source_files) == original, 'retained strict evidence differs')
    write_new(validation / 'strict-reuse.json', dict(run_name=strict_results.name, verification=original))


def verify_reused_strict(validation, commit, *, source_files=None):
    from control_strict import _verify_commit
    validation = Path(validation)
    retained = read(validation / 'strict-reuse.json')
    name = retained['run_name']
    require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', name), 'invalid retained strict run name')
    original = _verify_commit(validation / 'strict-original' / name, commit, source_files=source_files)
    require(original == retained['verification'],
            'original T1-T10 evidence changed')
    return original


def verify_strict_applicability(validation, bundle):
    """Recheck a third-source strict original without its checkout or Git DB."""
    from acceptance_reuse import verify, source_record, digest
    value = read(Path(validation) / 'strict-applicability.json')
    require(value.get('schema') == STRICT_APPLICABILITY_SCHEMA, 'unknown strict applicability record')
    verified = value['verification']
    proof = verified['reuse_assessment']
    require(proof.get('applicability_scope', 'all') in ('all', 'strict-t1-t10'),
            'strict applicability requires the complete strict-suite scope')
    verify(proof)
    measured = verify_provenance(bundle)
    require(proof['validation'] == source_record(measured)
            and value['measurement_commit'] == measured['base_commit']
            and value['strict_commit'] == proof['original']['base_commit'],
            'strict applicability source pair differs')
    original = verify_reused_strict(validation, value['strict_commit'], source_files=measured['files'])
    require(verified == dict(original, validation_source_commit=measured['base_commit'],
                reuse_assessment_sha256=digest(proof), reuse_assessment=proof,
                evidence_disposition='reused unchanged'),
            'strict applicability or original child verification changed')
    return value['strict_commit']


def capture(run, bundle, strict_results, tests, replay, *, return_summary=False, source_dir=None, reuse=None):
    """Seal actual results only after strict source, every log and replay pass.

    tests maps runner/e02/protocol/allocator/domain to {log, argv, returncode, source}.
    replay supplies {log, returncode, export, export_sha256}; its log is the output of
    verify.py in a separately unpacked, self-contained domain_experiment export.
    """
    run, bundle, strict_results = map(lambda p: Path(p).resolve(), (run, bundle, strict_results))
    from domain_build import check_build
    check_build(bundle)
    require(set(tests) == TEST_KINDS, "affected test coverage incomplete")
    meta = read(run / "run.json")
    # Recompute from immutable raw; a hand-edited derived status is not evidence.
    from domain_experiment import collect
    summary = collect(run)
    check_matrix_profile(meta)
    require(summary["matrix_complete"] is True and not summary["failures"],
            "engineering capture requires a complete real matrix")
    require(meta["build_sha256"] == _hash(bundle / "build.json"), "acceptance uses another build")
    sequences, terminal_files = execution_coverage(run)
    require(sequences == summary["expected_sequences"], "acceptance terminal coverage differs from collected raw")
    source_dir = Path(source_dir).resolve() if source_dir is not None else strict_results / "source"
    source = check_source(source_dir, bundle, reuse=reuse)
    if reuse is not None:
        require(source['checked_source'] == reuse['validation'], "reuse capture requires the assessed validation checkout")
    strict = check_strict(strict_results, source_dir / CHECKER)
    measurement_commit = source.get('measurement_commit', source['validation_commit'])
    strict_commit = strict["provenance"]["source_commit"]
    strict_applicability = None
    if strict_commit != measurement_commit:
        from control_strict import verify_build
        verified = verify_build(strict_results, bundle, source_repo=source_dir)
        require(verified['source_commit'] == strict_commit
                and verified['validation_source_commit'] == measurement_commit,
                'strict applicability source pair differs')
        strict_applicability = dict(schema=STRICT_APPLICABILITY_SCHEMA,
            strict_commit=strict_commit, measurement_commit=measurement_commit, verification=verified)
    validation = run / "validation"
    require(not (validation / "record.json").exists(), "acceptance record is immutable")
    checked_tests = {}
    checked_sources = {str(source_dir.resolve()): source}
    for name, row in tests.items():
        require(row["returncode"] == 0, "affected test command failed")
        test_source = str(Path(row["source"]).resolve())
        if test_source not in checked_sources:
            checked_sources[test_source] = check_source(Path(test_source), bundle, reuse=reuse)
        if reuse is not None:
            from acceptance_reuse import check_test_origin
            check_test_origin(reuse, name, checked_sources[test_source]['checked_source'])
        check_test_command(name, row["argv"])
        checked_tests[name] = check_tests(Path(row["log"]).read_text(), name)
    require(replay["returncode"] == 0 and isinstance(replay["export_sha256"], str)
            and re.fullmatch("[0-9a-f]{64}", replay["export_sha256"]), "offline replay command failed/missing export identity")
    require(_hash(Path(replay["export"])) == replay["export_sha256"], "replayed export hash changed")
    export_proof = check_export(Path(replay["export"]), run, bundle)
    replay_result = check_replay(Path(replay["log"]).read_text(), summary["required_cases"], summary["expected_sequences"])
    retain_reused_strict(strict_results, validation, strict_commit, source_files=source["source_files"])
    (validation / "strict").mkdir()
    for path in strict_results.iterdir():
        if path.is_file() and (path.suffix in (".log", ".txt", ".tsv")):
            shutil.copy2(path, validation / "strict" / path.name)
    if strict_applicability is not None:
        write_new(validation / 'strict-applicability.json', strict_applicability)
    shutil.copy2(source_dir / CHECKER, validation / "strict-checker.sh")
    write_new(validation / "source-proof.json", source)
    (validation / "tests").mkdir()
    for name, row in tests.items():
        shutil.copy2(row["log"], validation / "tests" / f"{name}.log")
    shutil.copy2(replay["log"], validation / "replay.log")
    record = dict(schema=REUSE_SCHEMA if reuse is not None else STRICT_SCHEMA, run_id=meta["run_id"], run_sha256=_hash(run / "run.json"),
        build_sha256=_hash(bundle / "build.json"), source_files_sha256=_hash(bundle / "source-files.json"),
        expected_cases=summary["required_cases"], expected_sequences=summary["expected_sequences"],
        execution_files=terminal_files,
        tests={name: dict(argv=row["argv"], returncode=row["returncode"], counts=checked_tests[name],
                          source_files_sha256=source["source_files_sha256"]) for name, row in tests.items()},
        replay=dict(export_sha256=replay["export_sha256"], returncode=0, result=replay_result,
                    immutable_inputs_sha256=export_proof,
                    scope=f"clean isolated source build and full real {meta['profile']} matrix; independent offline exported raw replay; not another performance population"),
        files=_inventory(validation), scientific_qualification="separate C2/H0/H1/H5/H6-S/E08 gates")
    if strict_applicability is not None:
        record['strict_applicability_sha256'] = _hash(validation / 'strict-applicability.json')
    if reuse is not None:
        for name, row in tests.items():
            checked = checked_sources[str(Path(row['source']).resolve())]['checked_source']
            record['tests'][name]['source_commit'] = checked['base_commit']
        record['replay']['scope'] = ('Original sealed artifacts and raw population; independently replayed with '
                                     'a retained maintenance validator and original T1-T10 evidence; no new sampling')
    write_new(validation / "record.json", record)
    quality = optional(run, bundle)
    if not return_summary:
        return quality
    # collect() already replayed every receipt above. Only the engineering
    # proof changed since that independent replay.
    plan = read(run / "config/plan.json")
    if meta.get("checkpoint_protocol"):
        plan["blocks"] = read(run / "execution.json")["completed_blocks"]
    summary["engineering_validation"] = quality
    summary["engineering_pending"] = quality["pending"]
    summary["engineering_complete"] = summary["matrix_complete"] and quality["engineering_complete"]
    summary.update(completion(summary, read(bundle / "contract.json"), plan))
    return summary


def optional(run, bundle):
    """Revalidate sealed proof; absent evidence remains pending, never PASS."""
    run, bundle = Path(run), Path(bundle)
    validation = run / "validation"
    if not (validation / "record.json").exists():
        return dict(engineering_complete=False, status="pending",
                    pending=["strict T1-T10 regression", "affected runner/E02/Rust tests", "clean export replay"])
    record = read(validation / "record.json")
    meta = read(run / "run.json")
    require(record["schema"] in (SCHEMA, LEGACY_SCHEMA, REUSE_SCHEMA, STRICT_SCHEMA) and record["run_id"] == meta["run_id"]
            and record["run_sha256"] == _hash(run / "run.json")
            and record["build_sha256"] == meta["build_sha256"] == _hash(bundle / "build.json")
            and record["source_files_sha256"] == _hash(bundle / "source-files.json"), "acceptance source/run/build binding changed")
    require(record["files"] == _inventory(validation), "acceptance proof file checksum changed")
    legacy = record["schema"] == LEGACY_SCHEMA
    if legacy:
        sequences = len(read(run / "config/schedule.json"))
    else:
        sequences, terminal_files = execution_coverage(run)
        require(record.get("execution_files") == terminal_files, "acceptance execution proof changed")
    require(record["expected_cases"] == len(read(run / "config/plan.json")["cases"])
            and record["expected_sequences"] == sequences, "acceptance coverage changed")
    source = read(validation / "source-proof.json")
    require(source["source_files"] == read(bundle / "source-files.json")
            and source["source_files_sha256"] == record["source_files_sha256"]
            and source["source_files"].get(CHECKER) == _hash(validation / "strict-checker.sh"), "acceptance source proof changed")
    strict = check_strict(validation / "strict", validation / "strict-checker.sh")
    reuse = source.get('reuse') if record['schema'] == REUSE_SCHEMA else None
    if record['schema'] == REUSE_SCHEMA:
        from acceptance_reuse import verify, check_test_origin
        verify(reuse, original=verify_provenance(bundle))
        require(source['checked_source'] == reuse['validation']
                and source['validation_commit'] == reuse['validation']['base_commit']
                and source['measurement_commit'] == reuse['original']['base_commit'], "reuse source proof changed")
    if 'measurement_commit' in source:
        require(source['measurement_commit'] == verify_provenance(bundle)['base_commit'],
                'strict applicability names another measurement source')
    strict_commit = source.get('measurement_commit', source['validation_commit'])
    applicability = validation / 'strict-applicability.json'
    require(applicability.exists() == ('strict_applicability_sha256' in record),
            'unbound strict applicability evidence')
    if applicability.exists():
        require(_hash(applicability) == record['strict_applicability_sha256'], 'strict applicability evidence changed')
        strict_commit = verify_strict_applicability(validation, bundle)
    elif reuse is not None or record['schema'] == STRICT_SCHEMA:
        verify_reused_strict(validation, strict_commit, source_files=source['source_files'])
    require(strict["provenance"]["source_commit"] == strict_commit, "strict validation commit mismatch")
    require(not legacy or read(bundle / "build.json").get("recipe") == "domain-stable-v1-release-v1",
            "new build requires current engineering coverage, including cold-sequence tests")
    require(set(record["tests"]) == (LEGACY_TEST_KINDS if legacy else TEST_KINDS), "affected test scopes missing")
    for name, row in record["tests"].items():
        if reuse is not None:
            origins = [s for s in (reuse['original'], reuse['validation']) if s['base_commit'] == row.get('source_commit')]
            require(origins, "test origin is outside reuse proof")
            check_test_origin(reuse, name, origins[-1])
        check_test_command(name, row["argv"])
        require(row["returncode"] == 0 and row["source_files_sha256"] == record["source_files_sha256"]
                and row["counts"] == check_tests((validation / "tests" / f"{name}.log").read_text(), name),
                "affected test evidence changed")
    require(record["replay"]["returncode"] == 0 and record["replay"]["result"] == check_replay(
        (validation / "replay.log").read_text(), record["expected_cases"], record["expected_sequences"]), "export replay changed")
    check_matrix_profile(meta)
    return dict(engineering_complete=True, status="validated", pending=[], record_sha256=_hash(validation / "record.json"),
                scope=record["replay"]["scope"], science_pass=False)


def main(argv=None):
    """Bind existing real logs; never turn a command exit or supplied flag into PASS."""
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "verify"))
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--strict-results", type=Path)
    parser.add_argument("--evidence", type=Path, help="JSON containing tests and replay records with their executed commands and logs")
    args = parser.parse_args(argv)
    if args.action == "capture":
        if args.strict_results is None or args.evidence is None:
            parser.error("capture requires --strict-results and --evidence")
        evidence = read(args.evidence)
        result = capture(args.run, args.bundle, args.strict_results, evidence["tests"], evidence["replay"])
    else:
        if args.strict_results is not None or args.evidence is not None:
            parser.error("verify reads the run's sealed evidence only")
        from domain_experiment import context, collect
        run = args.run.resolve()
        _, bundle, _, _ = context(run)
        require(bundle.resolve() == args.bundle.resolve(), "specified acceptance bundle differs from the run reference")
        summary = collect(run)
        result = dict(summary["engineering_validation"], engineering_complete=summary["engineering_complete"],
                      matrix_complete=summary["matrix_complete"], e03_complete=summary["e03_complete"],
                      e03_pending=summary["e03_pending"])
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result["engineering_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
