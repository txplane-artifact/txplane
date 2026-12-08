"""OPT-012 R12: reproducible RQ5 scope table, with optional sealed E05 evidence.

This exports documentation, not three alternative implementations or a benchmark.
No saved PASS, working-tree equality, or physical line count is a development diff.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from build_storage import record_source, seal_inputs, source_identity, source_layout, verify_inputs, verify_provenance
from e05_func import BOUNDARIES, LOC_SOURCES, structural_snapshot, validate_structure
from e05_experiment import inventory, read, require, write

SCHEMA = "txplane.rq5.scope.v1"
REVIEWED_SOURCES = "experiments/e05-composition-evolution/rq5/reviewed-sources.json"
CASES = ("E05-EVOL-FUNC", "E05-EVOL-SEC")
HISTORY = dict(run_id="e05-paper-20261014-review-fixes",
               source_commit="718b5eaaf676dec9cbe01381acfee5d9611f5248", source_dirty=True,
               source_patch_sha256="00aa2e8bc8298006ea3fcc4b96c5a3fe9007024674ddd466218fa5fd6cce1513",
               reported_by_commit="204007a13f8c0e2e9f20c7297038b7b0bd111ec1",
               status="NOT_SUPPLIED", scope="historical report only; raw not verified by this export")
COLUMNS = (
    ("approach", "method"), ("implementation", "Implementation/Evidence Status"),
    ("semantic_changes", "Add semantic codes/settings"), ("runtime_boundary", "Existing runtime boundaries"),
    ("user_privilege", "Regular Contract Privilege Interface"), ("node_release", "Node software release coupling"),
    ("replay", "Responsibility for historical replaying"), ("sloc", "Module SLOC"),
    ("change_loc", "Development Changes LOC"), ("cost", "Time taken for alternative route"),
)


def frozen_e05(directory):
    """Dispatch to the batch's own oracle; a current oracle cannot reinterpret old raw."""
    directory = Path(directory)
    metadata = read(directory / "run.json")
    source = verify_provenance(directory)
    require(type(source["dirty"]) is bool and source["dirty"] == bool((directory / "source.patch").read_bytes()),
            "E05 dirty identity differs from its original source patch")
    verify_inputs(directory / "replay", metadata["replay_inputs"])
    script = directory / "replay/experiments/support/runner/e05_experiment.py"
    result = subprocess.run([sys.executable, "-B", str(script), "verify", str(directory)],
                            text=True, capture_output=True, timeout=600)
    require(result.returncode == 0, f"E05 frozen verifier did not pass: {result.stdout[-2000:]} {result.stderr[-2000:]}")
    summary = json.loads(result.stdout)
    require(summary.get("schema") == "txplane.e05.summary.v1" and
            all(summary.get("cases", {}).get(case, {}).get("status") == "PASS" for case in CASES),
            "RQ5 requires independently verified FUNCTION and SECURITY cases")
    require(summary.get("source_commit") == source["base_commit"] and
            summary.get("source_dirty") == source["dirty"] and
            summary.get("source_patch_sha256") == source["patch_sha256"],
            "E05 frozen summary differs from original source identity")
    return summary


def module_sizes(directory, structure):
    """Count the two case-study implementations from their frozen source bytes."""
    from r13_production import check_cloc, count_cloc
    tool = directory / "tools/cloc"
    if not tool.exists():
        return {}
    check_cloc(tool)
    with tempfile.TemporaryDirectory(prefix="e05-module-sloc-") as tmp:
        tree = Path(tmp) / "source"
        paths = []
        for row in structure["sources"]:
            if row["category"] in ("function-module", "security-module"):
                path = row["path"]
                target = tree / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(bytes.fromhex(row["current_hex"]))
                paths.append(path)
        return count_cloc(tree, tool.resolve(), paths)


def table(directory):
    """Derive every cell from the frozen source and optional raw; no repository reads."""
    directory = Path(directory)
    source = verify_provenance(directory)
    require(type(source["dirty"]) is bool and source["dirty"] == bool((directory / "source.patch").read_bytes()),
            "RQ5 dirty identity differs from source patch")
    require(read(directory / "method.json") == METHOD, "RQ5 method/limitations changed")
    context = read(directory / "context.json")
    structure = read(directory / "structural.json")
    validate_structure(structure, require_artifacts=False)
    require(structure["baseline_commit"] == source["base_commit"] and all(
        r["current_sha256"] == source["files"].get(r["path"]) for r in structure["sources"]),
        "RQ5 structure differs from source provenance")
    reviewed = read(directory / "reviewed-sources.json")
    require(inventory_file(directory / "reviewed-sources.json") == source["files"].get(REVIEWED_SOURCES) and
            reviewed.get("schema") == "txplane.rq5.reviewed-sources.v1" and
            reviewed.get("table_schema") == SCHEMA and reviewed.get("files") == {
                r["path"]: r["current_sha256"] for r in structure["sources"]},
            "RQ5 reviewed source changed; review the table claims and version the source lock")
    evidence = {}
    for row in structure["sources"]:
        evidence[row["category"]] = dict(kind="source", path=row["path"],
            sha256=row["current_sha256"], snapshot="structural.json",
            selector=f"sources[category={row['category']}].current_hex")
    evidence["provenance"] = dict(kind="source-identity", path="source.json",
                                  sha256=inventory_file(directory / "source.json"))
    evidence["limitations"] = dict(kind="method", path="method.json",
                                   sha256=inventory_file(directory / "method.json"))
    paper_base = context.get("paper_base")
    sloc = module_sizes(directory, structure)
    if sloc:
        evidence["module-counter"] = dict(kind="cloc-2.04", path="tools/cloc", sha256=inventory_file(directory / "tools/cloc"))
    summary = None
    if (directory / "e05").exists():
        summary = frozen_e05(directory / "e05")
        executed = verify_provenance(directory / "e05")
        require(all(executed["files"].get(r["path"]) == r["current_sha256"] for r in structure["sources"]),
                "RQ5 source boundaries/modules differ from executed E05")
        for case in CASES:
            case_root = directory / "e05/raw" / case
            raw_paths = (sorted(case_root.glob("seed-*/result.json")) if case == "E05-EVOL-FUNC"
                         else sorted(case_root.glob("*.raw.json")))
            require(raw_paths, f"RQ5 {case} raw result files missing")
            evidence[case] = dict(kind="verified-execution", path=f"e05/raw/{case}",
                record=f"e05/records/{case}.json", sha256=inventory_file(directory / "e05/records" / (case + ".json")),
                checks=summary["cases"][case], source_commit=executed["base_commit"],
                source_dirty=executed["dirty"], source_patch_sha256=executed["patch_sha256"],
                raw=[dict(path=p.relative_to(directory).as_posix(), sha256=inventory_file(p)) for p in raw_paths],
                selectors=(["proposals", "activations", "typed_abi", "transactions", "replay"]
                           if case == "E05-EVOL-FUNC" else
                           ["proposal_hex", "artifact_hex", "activations", "activation_pairs", "transactions", "replay"]),
                selector_scope="admission-rejected variants have no activation/replay; see independent case checks")
        evidence["artifacts"] = dict(kind="executed-artifacts", path="e05/build/evolution/manifest.json",
            sha256=inventory_file(directory / "e05/build/evolution/manifest.json"),
            files=read(directory / "e05/build/evolution/manifest.json")["files"])
    if paper_base is not None:
        require(isinstance(paper_base, str) and len(paper_base) == 40 and
                all(c in "0123456789abcdef" for c in paper_base), "PAPER_BASE needs a full commit SHA")
        require(summary is not None and not source["dirty"] and source["base_commit"] == paper_base and
                not executed["dirty"] and executed["base_commit"] == paper_base,
                "PAPER_BASE requires clean matching source and executed E05 evidence")
        require(summary.get("profile") == "paper" and summary.get("seeds") == [0, 1, 2],
                "PAPER_BASE requires the verified E05 paper seed population")
        require(all(LOC_SOURCES[k] in sloc for k in ("function-module", "security-module")),
                "PAPER_BASE requires a count of both implemented modules from the E05 snapshot")
    history = dict(HISTORY)
    if summary and summary["run_id"] == HISTORY["run_id"]:
        history.update(status="VERIFIED_WITH_FROZEN_ORACLE", scope="original identity retained")

    def cell(value, *refs):
        require(refs and all(ref in evidence for ref in refs), "RQ5 cell lacks a source")
        return dict(value=value, evidence=list(refs))

    def actual(case, kind):
        refs = (case,) if summary else (kind + "-driver",)
        return cell("Actual implementation; sealed raw, reviewed" if summary else
                    "Actual implementation; this form only checks the source code. No evidence of current execution is provided", *refs)

    def size(category):
        row = sloc.get(LOC_SOURCES[category])
        return cell(f"{row['code']} (cloc 2.04, the source files of the module have been sealed)", category, "module-counter") if row else cell(
            "N/A: This draft does not count module SLOC", "limitations", category)

    def actual_refs(case, *fallback):
        return (case, *fallback, "artifacts") if summary else fallback

    func = dict(id="function-module", evidence_kind="implemented", cells=dict(
        approach=cell("TxPlane FUNCTION module + additional governance (Merkle verification))", "function-module"),
        implementation=actual("E05-EVOL-FUNC", "function"),
        semantic_changes=cell("New Merkle module, KCALL 100 service binding, error directory, and profile; GOV4 proposal activated at height 10; 96 B requests, 1 B typed results",
            *actual_refs("E05-EVOL-FUNC", "function-module", "function-driver", "user-guest")),
        runtime_boundary=cell("Reuses existing KCALL dispatch, module loading and the SHA-256 HCALL. This example adds no ISA or ordinary USER HCALL. Previously implemented Kernel and ABI costs still apply",
            "function-dispatch", "kernel-dispatch", "host-handler", "function-module"),
        user_privilege=cell("USER requests the operation through the existing KCALL, with no governance write privilege or direct privileged HCALL. An independent negative case covers an illegal HCALL",
            *actual_refs("E05-EVOL-FUNC", "user-guest", "call-gate", "function-driver")),
        node_release=cell("In this example, switching profiles within the same driver/Kernel artifact does not require additional binary replacements for the nodes. It is necessary to deploy the module and manage its activation. Adding a new universal host service may still require node deployment",
            *actual_refs("E05-EVOL-FUNC", "function-driver", "governance-guest")),
        replay=cell("Retain the old transaction bytes, old configurations/settings, module artifacts, and fee rules. After the new configurations are enabled, use the original historical state to replay the process. Verify the typed results, status, and Gas/fees separately",
            *actual_refs("E05-EVOL-FUNC", "function-driver")),
        sloc=size("function-module"),
        change_loc=cell("N/A: No commits or patches before/after function development; HEAD equals the working directory, only performing identity checks", "provenance", "limitations"),
        cost=cell("N/A: This table does not compare performance across three routes; module loading micro-measurements does not replace route development time", "limitations")))
    sec = dict(id="security-module", evidence_kind="implemented", cells=dict(
        approach=cell("Adding binding for TxPlane SECURITY (constrained by CALL_ENTER parameter))", "security-module"),
        implementation=actual("E05-EVOL-SEC", "security"),
        semantic_changes=cell("Add/select the SECURITY module, error directory, and system CALL_ENTER binding; the GOV4 proposal is activated at a height of 10, and the allowed set can only be narrowed down",
            *actual_refs("E05-EVOL-SEC", "security-module", "security-driver")),
        runtime_boundary=cell("Reuses security-event dispatch, governance and loading. Adds no ISA or ordinary USER HCALL. Replacement, deactivation and dynamic membership are outside this implementation",
            "security-dispatch", "security-driver", "governance-guest"),
        user_privilege=cell("Ordinary contracts cannot bind/disable system hooks or obtain governance rights on their own; KernelFault, policy rejection, and OOG are determined separately",
            *actual_refs("E05-EVOL-SEC", "security-driver", "call-gate")),
        node_release=cell("This example is added through module artifacts and governance configurations, using the same driver/Kernel. Existing events and ABI are prerequisites, and cannot be generalized to any semantics without the support of the Host",
            *actual_refs("E05-EVOL-SEC", "security-driver", "security-dispatch")),
        replay=cell("Retain the v1/v2 profile, modules, and typed inputs/decisions at their original heights. After the new configuration is enabled, it will resume from the old state. Independent checks are performed for allowed sets, costs, and atomicity of failures",
            *actual_refs("E05-EVOL-SEC", "security-driver")),
        sloc=size("security-module"),
        change_loc=cell("N/A: No clear functional development diff; no new lines added to the shared ABI include/governing infrastructure", "limitations", "security-abi-include"),
        cost=cell("N/A: No comparison of three-way performance", "limitations")))
    opcode = dict(id="new-opcode", evidence_kind="counterfactual", cells=dict(
        approach=cell("New interpreter opcode", "decoder", "interpreter"),
        implementation=cell("Structured counterfactuals; unmeasured, not implemented", "limitations"),
        semantic_changes=cell("It is necessary to define the instruction encoding, validation rules, and Merkle operation semantics, and modify the instructions generated on the calling side", "decoder", "interpreter", "user-guest"),
        runtime_boundary=cell("It requires supporting decoding/pred decoding, execution branches, handling illegal instructions, and Gas billing", "decoder", "interpreter", "instruction-gas"),
        user_privilege=cell("It is necessary to define the available range of USER instructions; adding a new instruction does not equate to granting governance or Host privileges", "interpreter", "call-gate"),
        node_release=cell("The interpreter software has been updated. The verification nodes must release compatible implementations and coordinate the activation of the updated version", "decoder", "interpreter"),
        replay=cell("It is necessary to retain the semantics/versions of the old instructions and billing rules for historical selection. This strategy has not been implemented or verified in this round", "interpreter", "instruction-gas", "limitations"),
        sloc=cell("N/A: Not implemented", "limitations"), change_loc=cell("N/A: Not implemented; unmeasured", "limitations"),
        cost=cell("Unmeasured: No implemented man-hours, delays, or TPS", "limitations")))
    host = dict(id="native-hcall", evidence_kind="counterfactual", cells=dict(
        approach=cell("Extend the native Host ABI", "ordinary-hcall-abi", "host-handler"),
        implementation=cell("Structured counterfactuals; unmeasured, not implemented", "limitations"),
        semantic_changes=cell("It is necessary to add ABI/registration, Host handler, parameter/result layout, and call-side glue", "ordinary-hcall-abi", "host-handler", "user-guest"),
        runtime_boundary=cell("It is necessary to implement handler, address/length verification, permission gates, and HCALL surcharges; it cannot be limited to business functions only", "host-handler", "call-gate", "instruction-gas"),
        user_privilege=cell("Direct USER calls require an explicit call-gate extension. A Kernel-only service keeps USER calls on the KCALL path and grants no additional USER privileges", "call-gate", "ordinary-hcall-abi"),
        node_release=cell("Host ABI or handler changes require a node binary release, including for a Kernel-only service", "host-handler", "ordinary-hcall-abi"),
        replay=cell("It is necessary to save/select the historical ABI, handler semantics, and cost versions; this strategy has not been implemented or verified in this round", "host-handler", "call-gate", "limitations"),
        sloc=cell("N/A: Not implemented", "limitations"), change_loc=cell("N/A: Not implemented; unmeasured", "limitations"),
        cost=cell("Unmeasured: No implemented man-hours, delays, or TPS", "limitations")))
    return dict(schema=SCHEMA, source_commit=source["base_commit"], source_dirty=source["dirty"],
        source_patch_sha256=source["patch_sha256"], status="EVIDENCE_BOUND" if summary else "SOURCE_DRAFT",
        execution_run_id=summary["run_id"] if summary else None, history=history,
        paper_base=paper_base, paper_base_status="MATCHED" if paper_base else "NOT_DESIGNATED",
        science_pass=False,
        rows=[func, sec, opcode, host], evidence=evidence, limitations=read(directory / "method.json"))


def inventory_file(path):
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def render(value):
    """CSV and paper table share the exact same ordered cells and reference IDs."""
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(["schema", "row_id", "evidence_kind", *[key for key, _ in COLUMNS],
                     *[key + "_sources" for key, _ in COLUMNS]])
    for row in value["rows"]:
        cells = row["cells"]
        writer.writerow([SCHEMA, row["id"], row["evidence_kind"],
            *[cells[key]["value"] for key, _ in COLUMNS],
            *[";".join(cells[key]["evidence"]) for key, _ in COLUMNS]])
    md = ["# RQ5 Change Scope Comparison Table (R12 / v1))", "",
          f"Status of evidence: `{value['status']}`; dirty=`{str(value['source_dirty']).lower()}`; The identity of the source code content is as follows: [source.json](source.json).",
          "", "This table compares the extended location, permission boundaries, and release coupling; do not infer that development is faster, safer, or more performant based on this table.",
          "SOURCE_DRAFT only checks the frozen source code; EVIDENCE_BOUND includes the FUNC/SEC raw data obtained from the original frozen oracle.",
          "rq5.json records the boundary source revision separately from the complete source identity of the execution batch. Historical results retain their original revision.",
          f"PAPER_BASE: `{value['paper_base_status']}`.", ""]
    for kind, title in (("implemented", "Actual implementation (eligibility can be seen in the status column))"), ("counterfactual", "Structural counterfactual (unachieved))")):
        md += [f"## {title}", "", "| " + " | ".join(label for _, label in COLUMNS) + " |",
               "| " + " | ".join("---" for _ in COLUMNS) + " |"]
        for row in value["rows"]:
            if row["evidence_kind"] == kind:
                md.append("| " + " | ".join(row["cells"][key]["value"].replace("|", "\\|") + " " +
                    "".join(f"[{ref}](#{ref})" for ref in row["cells"][key]["evidence"]) for key, _ in COLUMNS) + " |")
        md.append("")
    md += ["## Source and caliber", "", "The method details are as follows: [method.json](method.json); For complete pixel-by-pixel mapping, artifact identity, and Oracle checks, please refer to [rq5.json](rq5.json).", ""]
    for key, ref in value["evidence"].items():
        md += [f'<a id="{key}"></a>', "", f"- `{key}`: `{ref['path']}`; SHA-256 `{ref['sha256']}`."]
    md += ["", *["- " + line for line in value["limitations"]["limitations"]], "",
           "Historical package `e05-paper-20261014-review-fixes` Status: `" + value["history"]["status"] + "; The original dirty identity remains retained.", ""]
    return {"rq5.csv": stream.getvalue(), "rq5.md": "\n".join(md),
            "rq5.json": json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n"}


METHOD = dict(schema="txplane.rq5.method.v1", requirements=dict(
    delivered_path="method.json"), limitations=[
    "The equality of the HEAD/workplace hash only indicates that the boundary file has not been changed during this execution. It does not prove that there has been no change in the development of this function.",
    "Without a defined functional baseline, final commit and reviewable patch, added, deleted and modified LOC are unavailable. Total file length does not measure the size of a change.",
    "E05 includes two example modules that are individually counted with the fixed cloc 2.04. The uncounted drafts are marked as N/A. The Merkle source file contains fault/OOG probes; it is not purely business-related or involves precise TCB size calculations.",
    "This table retains the costs associated with existing Kernel, ABI, governance, loading, and general Host services. The reuse of SHA-256 in this example does not mean that all new semantics will never require Host support.",
    "FUNCTION only allows adding KCALL, SECURITY only allows adding CALL_ENTER binding; does not support any substitutions, deactivations, dynamic members, or general combination algebras introduced by this table.",
    "The opcode/native Host ABI is a theoretical structure without any implementation, time complexity, LOC, latency, or TPS measurements. The USER adjustable and Kernel-only permissions are discussed separately.",
    "After the final PAPER_BASE is frozen, it must be re-exported and the source code, artifact, and governance/replay evidence must be verified. The partial E05 passes, but no global C3/C4 or paper_ready is granted.",
])


def export(root, output, *, run=None, cloc=None, paper_base=None):
    root, output = Path(root).resolve(), Path(output).resolve()
    require(not output.exists(), "RQ5 destination exists; use a new directory")
    if run is not None:
        run = Path(run).resolve()
        require(not output.is_relative_to(run), "RQ5 output cannot be inside its E05 input")
        read(run / "run.json")
        verify_provenance(run)
        inventory(run)  # Reject links before copying evidence.
    output.mkdir(parents=True)
    source = record_source(root, output)
    write(output / "structural.json", structural_snapshot(root))
    write(output / "method.json", METHOD)
    write(output / "context.json", dict(paper_base=paper_base))
    shutil.copyfile(root / REVIEWED_SOURCES, output / "reviewed-sources.json")
    names = [n for n in source["files"] if n.startswith("experiments/support/runner/") and n.endswith(".py")]
    frozen = seal_inputs(root, output / "replay", names, source["files"])
    if run is not None:
        shutil.copytree(run, output / "e05")
    if cloc is not None or (paper_base is not None and run is not None):
        from r13_production import resolve_cloc
        (output / "tools").mkdir()
        shutil.copyfile(resolve_cloc(cloc), output / "tools/cloc")
    # Catch edits during snapshot construction, rather than mix source identities.
    require(source_identity(root) == source["files"] and source_layout(root, source["files"]) == source["layout"],
            "RQ5 source changed during export; retain output and use new ID")
    value = table(output)
    for name, content in render(value).items():
        (output / name).write_text(content)
    write(output / "seal.json", dict(schema="txplane.rq5.seal.v1", replay_inputs=frozen, files=inventory(output)))
    return value


def verify(directory):
    directory = Path(directory).resolve()
    seal = read(directory / "seal.json")
    require(seal.get("schema") == "txplane.rq5.seal.v1" and seal["files"] == {
        n: h for n, h in inventory(directory).items() if n != "seal.json"}, "RQ5 delivery inventory changed")
    verify_inputs(directory / "replay", seal["replay_inputs"])
    value = table(directory)
    # Reconstruct the original JSON bytes when verifying an older sealed table.
    recorded = read(directory / "rq5.json")
    if recorded.get("paper_ready") is False:
        value["paper_ready"] = recorded["paper_ready"]
    require(all((directory / name).read_text() == content for name, content in render(value).items()),
            "RQ5 regenerated table differs")
    return dict(status="PASS", schema=SCHEMA, table_status=value["status"],
                source_commit=value["source_commit"], rows=len(value["rows"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    create = commands.add_parser("export")
    create.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3])
    create.add_argument("--output", type=Path, required=True)
    create.add_argument("--run", type=Path, help="complete sealed E05 batch; copied once for portable verification")
    create.add_argument("--cloc", type=Path, help="count E05 module files with a local pinned cloc 2.04")
    create.add_argument("--paper-base", help="final full SHA; verifies the clean E05 run and counts both module files")
    check = commands.add_parser("verify")
    check.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "verify":
            result = verify(args.directory)
        else:
            value = export(args.root, args.output, run=args.run, cloc=args.cloc, paper_base=args.paper_base)
            result = dict(status="EXPORTED", table_status=value["status"], output=str(args.output), rows=len(value["rows"]))
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        print(json.dumps(dict(status="FAIL", error=str(error)), ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
