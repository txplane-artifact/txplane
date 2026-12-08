#!/usr/bin/env python3
"""Archive, replay and calibrate one serial transaction workload using E06."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments/support/runner"))
from e06_calibration import capture, collect, put
from e06_edges import build_map, digest
from e06_boundaries import check_sparse_driver
from e06_phase_replay import direct, explain


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    b = sub.add_parser("business", help="profile the frozen E09 application ledgers with E06")
    b.add_argument("action", choices=("plan", "build", "baseline", "diagnose", "compare", "review"))
    b.add_argument("--output", type=Path, required=True)
    b.add_argument("--inputs", type=Path, help="E09 artifact parent containing E09-<case>/manifest.json")
    b.add_argument("--symbols", type=Path)
    b.add_argument("--cpu", type=int)
    b.add_argument("--blocks", type=int, default=7)
    b.add_argument("--version", choices=("before", "after"))
    b.add_argument("--cache", type=Path, help="shared Cargo target directory for matched builds")
    b.add_argument("--role", action="append", choices=("production", "sparse", "fine", "oracle"))
    b.add_argument("--publication", type=Path)
    b = sub.add_parser("kiosk-sdk", help="isolate guest TxContext calls on the same Kiosk ledger and Host")
    b.add_argument("action", choices=("plan", "build", "baseline", "diagnose", "compare", "review"))
    b.add_argument("--output", type=Path, required=True, help="a new child of the business run directory")
    b.add_argument("--cache", type=Path)
    b.add_argument("--version", choices=("before", "after"))
    b.add_argument("--publication", type=Path)
    b = sub.add_parser("panel", help="explain matched quick-perf workload sequences")
    b.add_argument(
        "action",
        choices=("plan", "guests", "build", "baseline", "diagnose", "compare", "recovery", "review", "show"),
    )
    b.add_argument("--output", type=Path, required=True)
    b.add_argument("--suite", choices=("market-shape", "domain-payment"), default="market-shape")
    b.add_argument("--sdk-base", help="baseline SDK Git revision for the two payment guests")
    b.add_argument("--recovery-bundle", type=Path, help="original E09-COIN-SPLIT-MERGE artifact directory")
    b.add_argument("--oracle-host", type=Path, help="E09 diagnostic driver directory with its build.json")
    for name in (
        "kernel",
        "symbols",
        "application",
        "shape",
        "publication",
        "t6",
        "business",
        "hosts",
        "sparse-host",
        "coin-guests",
        "cache",
    ):
        b.add_argument("--" + name, type=Path)
    b.add_argument("--cpu", type=int)
    b.add_argument("--blocks", type=int, default=7)
    b.add_argument("--version", choices=("before", "after"))
    b.add_argument(
        "--case",
        choices=(
            "market-swap-series-8",
            "imported-4-sequential-read",
            "imported-4-same-store",
            "d1-separate-c8-b4",
            "d2-partial-c8-b4",
            "business-coin-pay-change",
        ),
    )
    b.add_argument("--ordinal", type=int, default=8, help="0 for deployment, 1 through 8 for an invocation")
    b.add_argument(
        "--block", type=int, default=0, help="production block to display with the separate sparse replay"
    )
    m = sub.add_parser("business-plot", help="plot collected E09 and quick-perf panel tables")
    m.add_argument("directory", type=Path)
    b = sub.add_parser(
        "user-functions", help="replay guest calls and matching returns inside each actual frame"
    )
    b.add_argument("action", choices=("build", "run", "review"))
    b.add_argument("--output", type=Path, required=True, help="the business experiment root")
    b.add_argument("--cache", type=Path)
    b.add_argument("--publication", type=Path)
    m = sub.add_parser("map", help="bind same-build Kernel symbols to executed control edges")
    for name in ("kernel", "symbols", "output"):
        m.add_argument(name, type=Path)
    m = sub.add_parser("build-sparse", help="build only the diagnostic drivers for a frozen workload")
    m.add_argument("--output", type=Path, required=True)
    m.add_argument("--variant", action="append", help="repeat to select variants; default: all")
    m = sub.add_parser("profile", help="record an arbitrary BPA/entry or serial runner command")
    m.add_argument("--driver", type=Path, required=True)
    m.add_argument("--kernel", type=Path, required=True)
    m.add_argument("--symbols", type=Path, required=True)
    m.add_argument("--output", type=Path, required=True)
    m.add_argument("--mode", choices=("production", "sparse", "fine"), required=True)
    m.add_argument("--cpu", type=int)
    m.add_argument("args", nargs=argparse.REMAINDER)
    m = sub.add_parser("replay", help="inspect one ordinal in any run_next sidecar")
    m.add_argument("clocks", type=Path)
    m.add_argument("--edges", type=Path)
    m.add_argument("--ordinal", type=int, required=True)
    m.add_argument("--frame", type=int)
    m.add_argument("--phase")
    m = sub.add_parser("calibrate", help="fresh-process matched steady-state sequence calibration")
    for name in ("request", "kernel", "symbols", "stock", "production", "sparse", "output"):
        m.add_argument("--" + name, type=Path, required=True)
    m.add_argument("--protocol", choices=("t6-sequence", "workload-sequence"), required=True)
    m.add_argument("--cpu", type=int, required=True)
    m.add_argument("--blocks", type=int, default=24)
    m.add_argument("--role", default="measure")
    m = sub.add_parser("collect", help="recompute calibration from archived raw evidence")
    m.add_argument("directory", type=Path)
    m = sub.add_parser("plot", help="draw direct production times and locally calibrated mechanisms")
    m.add_argument("directory", type=Path)
    m = sub.add_parser(
        "case", help="explain a matched production/sparse/PC sequence, including module execution"
    )
    for name in ("request", "kernel", "symbols", "drivers", "output"):
        m.add_argument("--" + name, type=Path, required=True)
    m.add_argument(
        "--protocol",
        choices=("workload-sequence", "t6-sequence", "control-sequence", "coin-sequence"),
        required=True,
    )
    m.add_argument("--cpu", type=int, required=True)
    m.add_argument("--ordinal", type=int, help="highlight this transaction; default is the last")
    m.add_argument("--replay", action="store_true")
    for action in ("paper-run", "paper-collect"):
        m = sub.add_parser(action, help="collect or independently replay the E06 paper cohort")
        for name in ("build", "output"):
            m.add_argument("--" + name, type=Path, required=True)
        m.add_argument("--reference", type=Path, help="external diagnostics for replaying an existing reference-based cohort")
        if action == "paper-run":
            m.add_argument("--cpu", type=int, required=True)
            m.add_argument("--blocks", type=int, default=7)
            m.add_argument(
                "--sparse-tools",
                type=Path,
                help="call-site aware sparse builds for an older frozen reference",
            )
    m = sub.add_parser(
        "paper-plot", help="render separate production and diagnostic panels from collected tables"
    )
    m.add_argument("directory", type=Path)
    m = sub.add_parser("case-plot", help="plot actual KCALL, module and Host costs for one transaction")
    m.add_argument("directory", type=Path)
    m.add_argument("--case", default="workload")
    m.add_argument("--ordinal", type=int)
    m.add_argument("--title", help="display name for this workload")
    args = p.parse_args()
    if args.command == "user-functions":
        from e06_user_calls import execute

        if args.action == "build" and args.cache is None:
            p.error("user-functions build requires --cache")
        if args.action == "review" and args.publication is None:
            p.error("user-functions review requires --publication")
        execute(args)
        return
    if args.command == "business-plot":
        from e06_business_figure import render

        render(args.directory)
        return
    if args.command in ("business", "panel", "kiosk-sdk"):
        if args.action == "review" and args.publication is None:
            p.error("review requires --publication")
        if args.command != "panel" and args.action in ("build", "diagnose") and args.version is None:
            p.error(args.action + " requires --version")
    if args.command == "panel":
        import e06_panel

        e06_panel.execute(args)
        return
    if args.command == "kiosk-sdk":
        import e06_kiosk

        if args.action == "build" and args.cache is None:
            p.error("kiosk-sdk build requires --cache")
        e06_kiosk.execute(args)
        return
    if args.command == "business":
        import e06_business as business

        out = args.output.resolve()
        if args.action == "plan":
            if args.inputs is None or args.symbols is None or args.cpu is None:
                p.error("business plan needs --inputs, --symbols and --cpu")
            business.prepare(out, args.inputs.resolve(), args.symbols.resolve(), args.cpu, args.blocks)
        elif args.action == "build":
            if args.version is None or args.cache is None:
                p.error("business build needs --version and --cache")
            business.build(out, args.version, args.cache.resolve(), args.role or list(business.ROLES))
        else:
            business.execute(args)
        return
    if args.command == "build-sparse":
        from e06_r07_profile import VARIANTS, host_build
        from performance_host import exclusive

        variants = dict.fromkeys(args.variant or VARIANTS)
        if variants.keys() - VARIANTS.keys():
            p.error("supported sparse variants: " + ", ".join(VARIANTS))
        with exclusive():
            args.output.mkdir(parents=True, exist_ok=False)
            for variant in variants:
                host_build(args.output / variant / "sparse", variant, "sparse")
        return
    if args.command == "case-plot":
        from e06_paper_figure import draw_case

        draw_case(args.directory, args.case, args.ordinal, title=args.title)
        return
    if args.command == "case":
        from e06_publication import export
        from e06_r07_profile import capture as capture_modes, verify
        from performance_host import exclusive

        out = args.output.resolve()
        edges = out / "edges.json"
        args_for_modes = (
            out / "profiles",
            args.drivers.resolve(),
            "--" + args.protocol,
            json.loads(args.request.read_bytes()),
            args.symbols.resolve(),
            edges,
            args.cpu,
        )
        request = args_for_modes[3]
        kernel_hash = digest(args.kernel)
        requested_kernel = (
            request["artifacts"]["kernel"]["sha256"]
            if args.protocol == "control-sequence"
            else request["kernel_sha256"]
        )
        if requested_kernel != kernel_hash:
            p.error("request and selected Kernel differ")
        if not args.replay:
            with exclusive():
                out.mkdir(parents=True, exist_ok=False)
                put(edges, build_map(args.kernel, args.symbols))
                capture_modes(*args_for_modes)
        else:
            bound = json.loads(edges.read_bytes())
            if (bound["kernel_sha256"], bound["symbols_sha256"]) != (kernel_hash, digest(args.symbols)):
                p.error("map differs from this Kernel and symbols")
        rows = verify(*args_for_modes)
        ordinal = len(rows) - 1 if args.ordinal is None else args.ordinal
        if not 0 <= ordinal < len(rows):
            p.error("ordinal outside recorded sequence")
        export(out / "derived", {"workload": rows}, ordinals={"workload": ordinal})
        print(json.dumps(rows[ordinal]["accounting"], indent=2))
        return
    if args.command in ("paper-run", "paper-collect"):
        import e06_paper_run as paper

        result = (
            paper.run(args.build, args.reference, args.output, args.cpu, args.blocks, args.sparse_tools)
            if args.command == "paper-run"
            else paper.collect(args.build, args.reference, args.output)
        )
        print(json.dumps(result, indent=2))
        return
    if args.command == "paper-plot":
        from e06_paper_figure import draw

        draw(args.directory)
        return
    if args.command == "profile":
        import subprocess
        from execution_protocol import execution_environment

        out = args.output.resolve()
        out.mkdir(parents=True, exist_ok=False)
        put(out / "edges.json", build_map(args.kernel, args.symbols))
        argv = args.args[1:] if args.args[:1] == ["--"] else args.args
        if not argv:
            p.error("supply the original runner arguments after --")
        env = execution_environment()
        env["TXPLANE_E06_CLOCKS"] = str(out / "clocks.json")
        if args.mode == "sparse":
            env.update(TXPLANE_E06_MAP=str(out / "edges.json"), TXPLANE_E06_GROUP="all")
        if args.mode == "fine":
            env.update(
                TXPLANE_E06_FINE=str(out / "fine.jsonl"), TXPLANE_E06_SYMBOLS=str(args.symbols.resolve())
            )
        cmd = (["taskset", "-c", str(args.cpu)] if args.cpu is not None else []) + [
            str(args.driver.resolve()),
            *argv,
        ]
        with (out / "runner.log").open("w") as log:
            subprocess.run(cmd, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
        rows = json.loads((out / "clocks.json").read_bytes())
        if (
            not rows
            or ("sparse" in rows[0]) != (args.mode == "sparse")
            or (out / "fine.jsonl").exists() != (args.mode == "fine")
        ):
            raise ValueError("binary does not match selected measurement mode")
        if args.mode == "sparse":
            catalog = json.loads((out / "edges.json").read_bytes())
            for row in rows:
                check_sparse_driver(catalog, row["sparse"])
        put(
            out / "capture.json",
            dict(
                driver_sha256=digest(args.driver),
                clocks_sha256=digest(out / "clocks.json"),
                edge_sha256=digest(out / "edges.json"),
                mode=args.mode,
                argv=cmd,
                transactions=len(rows),
            ),
        )
        return
    if args.command == "map":
        put(args.output, build_map(args.kernel, args.symbols))
        return
    if args.command == "calibrate":
        result = capture(
            args.output,
            args.request,
            "--" + args.protocol,
            args.kernel,
            args.symbols,
            args.stock,
            args.production,
            args.sparse,
            args.cpu,
            args.blocks,
            args.role,
        )
    elif args.command == "collect":
        result = collect(args.directory)
    elif args.command == "plot":
        from e06_figure import plot

        plot(args.directory)
        return
    else:
        archive = args.clocks.with_name("capture.json")
        if archive.is_file():
            manifest = json.loads(archive.read_bytes())
            if "clocks_sha256" in manifest and digest(args.clocks) != manifest["clocks_sha256"]:
                p.error("the archived transaction clocks changed")
            if args.edges and digest(args.edges) != manifest["edge_sha256"]:
                p.error("the selected edge map differs from the one used by this capture")
        rows = json.loads(args.clocks.read_bytes())
        if not 0 <= args.ordinal < len(rows):
            p.error("ordinal is zero-based and must exist in the sidecar")
        row = rows[args.ordinal]
        evidence = (
            "sparse-diagnostic"
            if "sparse" in row
            else (
                "deep-diagnostic"
                if args.clocks.with_name("fine.jsonl").is_file()
                else "production-direct"
            )
        )
        result = {"clocks": direct(row), "evidence": evidence}
        if "sparse" in row:
            if not args.edges:
                p.error("sparse sidecar requires --edges")
            result["diagnostic"] = explain(row, json.loads(args.edges.read_bytes()))
            if args.frame is not None or args.phase:
                result["diagnostic"]["leaves"] = [
                    x
                    for x in result["diagnostic"]["leaves"]
                    if (args.frame is None or x["frame"] == args.frame)
                    and (not args.phase or args.phase in (x["phase"], x["comparison"]))
                ]
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
