"""Install the tracked report extension into the existing canonical comparator.

Run from any cwd; relative arguments are rooted at this repository. Always keep
the prior installed tools and a reviewable diff in a new dated experiment.
"""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[2]
MARKER = "# TXPLANE_GENERIC_REPORT_V1"


def adapt(source):
    if MARKER in source:
        return source
    def replace(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError("Comparator changed; review integration anchor: " + old[:90])
        source = source.replace(old, new)
    replace("    args=parser.parse_args()", '''    # TXPLANE_GENERIC_REPORT_V1
    parser.add_argument('--report-only', action='store_true', help='Resume offline costs/chart checks/docs; no rebuild, measurements or redraw.')
    parser.add_argument('--report-output', type=Path, help='New report directory; defaults to DIRECTORY/workflow-report.')
    parser.add_argument('--preparation-timing', type=Path, help='Optional separate preparation started_at/finished_at JSON.')
    parser.add_argument('--reviewed-plots', metavar='REVIEWER', help='With --report-only: attest that both current PNGs were visually inspected.')
    parser.add_argument('--append-document', type=Path, action='append', default=[], help='After explicit visual review, append the generated block idempotently to an existing Markdown file.')
    args=parser.parse_args()''')
    replace("sequences=('commit_mapping',))", "sequences=('commit_mapping','append_document'))\n    normalize_cli_paths(args, __file__, ('report_output','preparation_timing'))")
    replace("    if args.inspect_arm:\n", '''    require(not args.report_only or not (args.plots_only or args.inspect_arm or args.inspect_backend), 'Report mode cannot inspect/redraw')
    require(not args.reviewed_plots or args.report_only, '--reviewed-plots requires --report-only')
    require(not args.append_document or args.reviewed_plots, '--append-document requires explicit visual review')
    if args.inspect_arm:
''')
    replace("    OUT=args.directory.resolve()", '''    OUT=args.directory.resolve()
    report_output=args.report_output or OUT/'workflow-report'
    if args.report_only:
        from perf_comparison_report import report, review_and_fill
        if args.reviewed_plots:
            result=review_and_fill(report_output,args.reviewed_plots,args.append_document)
        else:
            result=report(args.input or OUT/'comparison/comparison.json',report_output,preparation_timing=args.preparation_timing)
        print(json.dumps(result,ensure_ascii=False));return''')
    anchor = "    print(json.dumps(dict(status='DATA_VALIDATED',aggregate=result['aggregate']"
    replace(anchor, "    from perf_comparison_report import report\n    report_result=report(OUT/'comparison/comparison.json',report_output,preparation_timing=args.preparation_timing)\n    print(json.dumps(report_result,ensure_ascii=False))\n" + anchor)
    return source


def adapt_cpu_priming(source):
    """Admit the recorded exec wrapper without relaxing driver identity checks."""
    marker = "# TXPLANE_CPU_PRIMING_V1"
    if marker in source:
        return source
    old = '            check_file(command["argv"][3], command["driver_sha256"])'
    new = (
        '            # TXPLANE_CPU_PRIMING_V1\n'
        '            actual_argv = checker.driver_command(command, diagnostic, report) if command.get("cpu_prime_ms", 0) else command["argv"]\n'
        '            if command.get("cpu_prime_ms", 0):\n'
        '                check_file(command["argv"][4], command["priming_script_sha256"])\n'
        '                check_file(diagnostic / "cpu-priming.json", file_hash(diagnostic / "cpu-priming.json"))\n'
        '            check_file(actual_argv[3], command["driver_sha256"])'
    )
    if source.count(old) != 1:
        raise ValueError("Comparator changed; review CPU priming anchor")
    source = source.replace(old, new)
    # Match the path check independently of its localized diagnostic.
    path_check = '                require(Path(command["argv"][3]).resolve() == Path(report["timing_build"]["path"]).resolve()'
    pattern = re.escape(path_check) + r', "[^"\n]*"\)$'
    replacement = (
        '                actual_argv = checker.driver_command(command, raw, report) if command.get("cpu_prime_ms", 0) else command["argv"]\n'
        '                if command.get("cpu_prime_ms", 0):\n'
        '                    check_file(command["argv"][4], command["priming_script_sha256"])\n'
        '                    check_file(raw / "cpu-priming.json", file_hash(raw / "cpu-priming.json"))\n'
        '                require(Path(actual_argv[3]).resolve() == Path(report["timing_build"]["path"]).resolve(), "Timing executable path changed")'
    )
    source, count = re.subn("^" + pattern, lambda _: replacement, source, flags=re.MULTILINE)
    if count != 1:
        raise ValueError("Comparator changed; review CPU priming anchor")
    return source


def install(tools, archive):
    tools, archive = Path(tools), Path(archive)
    source = (tools / "compare_versions.py").read_text()
    adapted = adapt_cpu_priming(adapt(source))
    helper = Path(__file__).with_name("perf_comparison_report.py")
    # Calculate everything before writing; a failed anchor must leave tools alone.
    compile(adapted, str(tools / "compare_versions.py"), "exec")
    compile(helper.read_text(), str(helper), "exec")
    backup = archive / "tools-before"
    backup.mkdir(parents=True, exist_ok=False)
    names = ("compare_versions.py", "perf_comparison_report.py", "provenance.json", "compare_versions.diff")
    for name in names:
        if (tools / name).exists():
            shutil.copy2(tools / name, backup / name)
    (tools / "compare_versions.py").write_text(adapted)
    shutil.copy2(helper, tools / helper.name)
    diff = "".join(difflib.unified_diff(source.splitlines(True), adapted.splitlines(True),
                                     fromfile="before/compare_versions.py", tofile="after/compare_versions.py"))
    (archive / "report-integration.diff").write_text(diff)
    digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    provenance = json.loads((tools / "provenance.json").read_text())
    provenance["generic_report_adaptation"] = {"backup": str(backup.resolve()),
        "previous_provenance_sha256": digest(backup / "provenance.json"),
        "diff": str((archive / "report-integration.diff").resolve()),
        "diff_sha256": digest(archive / "report-integration.diff"),
        "installed_sha256": {name: digest(tools / name) for name in ("compare_versions.py", helper.name)},
        "tracked_source": str(helper), "scope": "Offline cost analysis, numeric chart verification and explicit reviewed document append"}
    provenance.setdefault("tool_sha256", {}).update(provenance["generic_report_adaptation"]["installed_sha256"])
    (tools / "provenance.json").write_text(json.dumps(provenance, ensure_ascii=False, indent=2) + "\n")
    # Keep the canonical cumulative diff as well as this installation's delta.
    original = provenance.get("original_path")
    if original and Path(original).is_file():
        (tools / "compare_versions.diff").write_text("".join(difflib.unified_diff(
            Path(original).read_text().splitlines(True), adapted.splitlines(True), fromfile=original, tofile="tools/compare_versions.py")))
    return provenance["generic_report_adaptation"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, default=Path("target/Txplane-perf-record/tools"))
    parser.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args()
    resolved = lambda p: p if p.is_absolute() else ROOT / p
    print(json.dumps(install(resolved(args.tools), resolved(args.archive)), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
