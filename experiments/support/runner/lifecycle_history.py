#!/usr/bin/env python3
"""G5/G6 from frozen same-ledger evidence. Never rewrite a baseline or invent tails.

Archived validators own semantic admission; this tool owns conservative history
comparability and bounded min/max visual reduction. Every raw row is retained.
"""
import argparse
import csv
from html import escape
import json
import math
from pathlib import Path
import shutil
import subprocess
import sys

from long_run import file_sha
from t6_scan import encoded, read, require, sha, write_new

METRICS = ("service_ns", "rss_kib", "receipt_cache", "dedup_ids", "resident_domains",
           "hits", "misses", "evictions", "rebuilds")


def condition(plan, request, build):
    """Only Host driver/source is a version axis. Kernel/fixture changes break.

    Paths/attempt labels/repetition ordinals are not workload semantics.
    Unknown old provenance stays missing, not an inferred match.
    """
    config = dict(request["execution"]["configuration"])
    recipe = {k: v for k, v in request.items() if k not in
              ("execution", "bpa", "kernel", "schema", "mix", "residency")}
    for key, paths in (("mix", ("early_txar", "late_txar")),
                       ("residency", ("governance_bpa", "security_txar"))):
        if request.get(key): recipe[key] = {k:v for k,v in request[key].items() if k not in paths}
    return {"schema":"g6-host-driver-v1", "host":plan.get("host"), "cpu":plan.get("cpu"),
            "topology":plan.get("topology"), "configuration":config, "recipe":recipe,
            "host_build":build.get("host_build"), "build_environment":build.get("environment"),
            "toolchains_sha256":build.get("files",{}).get("toolchains.json"),
            "tail_policy":plan.get("tail_policy"), "statistic":"per-run-per-stratum-arithmetic-mean; no pooled tails"}


def differences(a, b, prefix=""):
    if isinstance(a, dict) and isinstance(b, dict):
        return [reason for key in sorted(a.keys() | b.keys())
                for reason in differences(a.get(key), b.get(key), prefix+key+".")]
    return [] if a == b else [prefix.rstrip(".")]


class Envelope:
    """Fixed-memory min/max display bins; never used for numerical statistics."""
    def __init__(self, positions, bins=512):
        self.positions = max(1,positions)
        self.width = max(1,math.ceil(self.positions/bins))
        self.bins = {}

    def add(self, tx, metrics, events):
        slot = (tx-1)//self.width
        bucket = self.bins.setdefault(slot, {"first":tx,"last":tx,"metrics":{},"events":{}})
        bucket["last"] = tx
        for key, value in metrics.items():
            if value is not None:
                pair = bucket["metrics"].setdefault(key,[value,value])
                pair[0],pair[1] = min(pair[0],value),max(pair[1],value)
        for event in events: bucket["events"][event] = bucket["events"].get(event,0)+1


def category(row, request, cache):
    if request.get("residency"):
        kind = "rebuild" if cache["rebuilds"] else "cold" if cache["builds"] else "hit" if cache["hits"] else "none"
        return ":".join((row["role"],row["module"],row["receipt"]["status"],kind))
    if row["role"] == "deploy": return "deploy"
    recovery = row.get("recovery_position")
    operation = row.get("operation","update")
    scheduled = row.get("scheduled_kind","update")
    label = (operation if row["receipt"]["status"] != "Committed" else
             "control-"+scheduled if scheduled != "update" else
             f"recovery-{recovery}" if recovery else "first" if row["transaction_id"] == 2 else "normal")
    return label+":"+row["receipt"]["status"]


def admit(plan_dir, run_dir):
    # Check before executing the local archived validator. This is local
    # reproducibility, not a sandbox for untrusted downloaded Python archives.
    checks = read(plan_dir/"checksums.json")
    for name, digest in checks.items():
        path = plan_dir/name
        require(not path.is_symlink() and path.resolve().is_relative_to(plan_dir) and path.is_file(), "unsafe/missing frozen input")
        require(file_sha(path) == digest, "frozen plan changed")
    require("tools/long_run.py" in checks, "no frozen semantic validator")
    result = subprocess.run([sys.executable,"-B",str(plan_dir/"tools/long_run.py"),"verify",
                             "--plan",str(plan_dir),"--output",str(run_dir)],capture_output=True,text=True,timeout=300)
    require(result.returncode == 0, "archived validation failed: "+result.stderr[-2000:])
    validated = json.loads(result.stdout)
    require(validated["status"] == "MEASUREMENTS_VALIDATED", "incomplete sequence")
    plan, request, build = (read(plan_dir/n) for n in ("plan.json","request.json","recorded-build.json"))
    supervisor = read(run_dir/"supervisor.json")
    require(supervisor["exit_code"] == 0 and not supervisor["interrupted"] and
            supervisor["plan_sha256"] == file_sha(plan_dir/"checksums.json"), "supervisor mismatch")
    require(supervisor["evidence"] == {n:file_sha(run_dir/"raw"/n) for n in ("summary.json","segments.jsonl")}, "result seal differs")
    require(supervisor["started_unix_ns"] < supervisor["ended_unix_ns"], "invalid run interval")
    if plan.get("host") is not None:
        require(supervisor.get("host") == plan["host"] and supervisor["cpu"] == plan["cpu"], "Host identity mismatch")
    return plan,request,build,supervisor


def observed_positions(summary, request):
    # A duration-limited run can finish well before its safety transaction cap.
    # Plot the verified observed range, not empty space up to that cap.
    return summary["completed_invocations"] + (2 if request.get("residency") else 1)


def extract(plan_dir, run_dir, directory, identifier, admitted):
    plan,request,build,supervisor = admitted
    directory.mkdir()
    # Keep complete raw evidence, not only the chart's display-reduced data.
    raw = directory/"raw"
    raw.mkdir()
    for name in ("request.json","summary.json","segments.jsonl"):
        shutil.copy2(run_dir/"raw"/name,raw/name)
    shutil.copy2(run_dir/"supervisor.json", directory/"supervisor.json")
    for name in ("plan.json","request.json","recorded-build.json","source-files.json","checksums.json"):
        shutil.copy2(plan_dir/name,directory/("plan-"+name))
    summary = read(raw/"summary.json")
    envelope = Envelope(observed_positions(summary, request))
    cache_oracle = None
    if request.get("residency"):
        from residency_run import CacheOracle
        cache_oracle = CacheOracle(request["residency"]["cache_entries"])
    totals, peak, count = {}, 0, 0
    with (directory/"transactions.tsv").open("x",newline="") as table, (directory/"events.tsv").open("x",newline="") as event_table:
        writer,event_writer=csv.writer(table,delimiter="\t"),csv.writer(event_table,delimiter="\t")
        writer.writerow(["tx","service_start_ns","category","status",*METRICS])
        event_writer.writerow(["tx","start_ns","end_ns","kind"])
        with (raw/"segments.jsonl").open() as manifest:
            for line in manifest:
                segment=json.loads(line)
                name=segment["file"]
                require(Path(name).name == name and not (run_dir/"raw"/name).is_symlink(), "invalid segment path")
                shutil.copy2(run_dir/"raw"/name,raw/name)
                require(file_sha(raw/name)==segment["sha256"], "segment changed while copying")
                with (raw/name).open() as rows:
                    for line in rows:
                        row=json.loads(line); count+=1
                        receipt=row["receipt"]; tx=row["transaction_id"]
                        delta=cache_oracle.accept(row["cache"]) if cache_oracle else None
                        label=category(row,request,delta)
                        duration=row["service_end_ns"]-row["service_start_ns"]
                        rss=row["process_rss_kib"]; peak=max(peak,rss)
                        metrics={"service_ns":duration,"rss_kib":rss,
                            "receipt_cache":row["runner_history_counts_before_archive"][0],
                            "dedup_ids":row["runner_history_counts_before_archive"][1],
                            "resident_domains":row["cache"]["resident_entries"] if delta else None,
                            **{k:delta[k] if delta else None for k in ("hits","misses","evictions","rebuilds")}}
                        events=[]
                        if receipt["status"] != "Committed": events.append("failure:"+row.get("operation",receipt.get("raw_status","Rejected")))
                        elif row.get("scheduled_kind","update") not in ("update","deploy"):
                            events.append("control-slot:"+row["scheduled_kind"])
                        if row.get("recovery_position"): events.append("recovery-"+str(row["recovery_position"]))
                        if delta and delta["evictions"]: events.append("eviction")
                        if delta and delta["rebuilds"]: events.append("rebuild")
                        if row["role"] in ("governance","scheduled-before-activation","activation-first","post-activation-first-normal"):
                            events.append(row["role"])
                        for event in events: event_writer.writerow([tx,row["service_start_ns"],row["service_end_ns"],event])
                        if row.get("activation"):
                            a=row["activation"]
                            event_writer.writerow([tx,a["start_ns"],a["end_ns"],"activation-barrier"])
                            events.append("activation-barrier")
                        envelope.add(tx,metrics,events)
                        writer.writerow([tx,row["service_start_ns"],label,receipt.get("raw_status",receipt["status"]),*[metrics[k] for k in METRICS]])
                        cell=totals.setdefault(label,{"count":0,"total_ns":0,"max_ns":0})
                        cell["count"]+=1; cell["total_ns"]+=duration; cell["max_ns"]=max(cell["max_ns"],duration)
    require(supervisor["evidence"]=={n:file_sha(raw/n) for n in ("summary.json","segments.jsonl")}, "copied seals differ")
    require(read(raw/"request.json")==request and file_sha(raw/"request.json")==summary["request_sha256"], "copied request changed")
    # No new tail calculation: means/maxima and every independent run retained.
    metrics={"peak_rss_kib":{"value":peak,"samples":count}}
    for label,value in totals.items():
        metrics[label+"/mean_ns"]={"value":value["total_ns"]/value["count"],"samples":value["count"]}
    result={"id":identifier,"valid":True,"started_unix_ns":supervisor["started_unix_ns"],
        "ended_unix_ns":supervisor["ended_unix_ns"],"plan":str(plan_dir),"run":str(run_dir),
        "source_commit":build["source_commit"],"source_dirty":build["source_dirty"],
        "source_files_sha256":build["source_files_sha256"],"driver_sha256":build["driver_sha256"],
        "version":build["source_commit"][:12]+"/"+build["source_files_sha256"][:12],
        "run_identity":sha(encoded(supervisor)),"condition":condition(plan,request,build),
        "metrics":metrics,"transactions":count,"elapsed_ns":summary["elapsed_ns"],"science_pass":False,
        "formal_p95_p99":"UNAVAILABLE; no new admission by plotting",
        "raw_retention":"complete copied raw rows; original plan/driver/source archive remain at linked paths"}
    write_new(directory/"record.json",result)
    render_g5(directory,envelope,identifier)
    return result


def render_g5(directory,envelope,title):
    panels=[("service_ns", "Service ns"),("rss_kib","Process RSS KiB"),("receipt_cache","Receipt cache entries"),
            ("dedup_ids","Dedup IDs retained"),("resident_domains","Domain templates"),
            ("hits","Domain hits / transaction"),("misses","Domain misses / transaction"),
            ("evictions","Domain evictions / transaction"),("rebuilds","Domain rebuilds / transaction")]
    svg=['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1100 1450"><rect width="1100" height="1450" fill="white"/>']
    x=lambda tx:180+880*(tx-1)/max(1,envelope.positions-1)
    for index,(metric,label) in enumerate(panels):
        y0=45+index*145; bottom=y0+100
        maximum=max((b["metrics"].get(metric,[0,0])[1] for b in envelope.bins.values()),default=0)
        present=any(metric in b["metrics"] for b in envelope.bins.values())
        svg.append(f'<text x="8" y="{y0}" font-size="13">{escape(label)}</text><text x="8" y="{y0+20}" font-size="12">{maximum if present else "not collected"}</text><path d="M180 {y0} V{bottom} H1060" fill="none" stroke="#888"/>')
        for bucket in envelope.bins.values():
            xpos=x((bucket["first"]+bucket["last"])/2)
            if bucket["events"]:
                tooltip=escape(str(bucket["events"]))
                svg.append(f'<path d="M{xpos:.2f} {y0} V{bottom}" stroke="#d97706" opacity=".22"><title>tx {bucket["first"]}-{bucket["last"]}: {tooltip}</title></path>')
            if metric not in bucket["metrics"]: continue
            low,high=bucket["metrics"][metric]
            y=lambda v:bottom-95*v/max(1,maximum)
            svg.append(f'<path d="M{xpos:.2f} {y(low):.2f} V{y(high):.2f}" stroke="#2563eb"><title>tx {bucket["first"]}-{bucket["last"]}: min {low}, max {high}</title></path><circle cx="{xpos:.2f}" cy="{y(high):.2f}" r="1.3" fill="#2563eb"/>')
        svg.append(f'<text x="180" y="{bottom+17}" font-size="11">1</text><text x="960" y="{bottom+17}" font-size="11">{envelope.positions} tx</text>')
    svg.append('</svg>')
    (directory/"g5.svg").write_text(''.join(svg))
    (directory/"index.html").write_text('<!doctype html><meta charset="utf-8"><h1>G5 '+escape(title)+'</h1>'
        '<p>Shared X: transaction ID. Blue: display-bin min/max (no smoothing); orange: events across all panels. '
        'Missing metrics are not zero. Formal p95/p99 unavailable. No inferred warmup or VM residency.</p>'
        f'<p>Display bucket width: {envelope.width} transactions. Every original peak is bounded by its displayed min/max.</p>'
        '<p><a href="transactions.tsv">Every transaction</a> · <a href="events.tsv">Exact event positions/times</a> · '
        '<a href="record.json">Provenance</a> · <a href="raw/segments.jsonl">Complete raw segment index</a></p>'
        '<object data="g5.svg" type="image/svg+xml" width="1100" height="1450"></object>')


def comparison_reasons(record, other, metric):
    if not record.get("valid") or not other.get("valid"): return ["missing-or-invalid-run"]
    reasons=differences(record["condition"],other["condition"])
    for key in ("host","cpu","topology","host_build","toolchains_sha256"):
        if record["condition"].get(key) is None or other["condition"].get(key) is None:
            reasons.append("missing-provenance:"+key)
    if metric not in record["metrics"] or metric not in other["metrics"]: reasons.append("missing-stratum")
    elif record["metrics"][metric]["samples"] != other["metrics"][metric]["samples"]: reasons.append("sample-count-differs")
    return sorted(set(reasons))


def history_points(records,baseline,metric):
    points=[]
    for index,record in enumerate(records):
        value=record.get("metrics",{}).get(metric,{}).get("value")
        reasons=comparison_reasons(record,baseline,metric)
        if record["id"] != baseline["id"] and record.get("valid") and baseline.get("valid") and (
                record["started_unix_ns"] < baseline["ended_unix_ns"] and
                baseline["started_unix_ns"] < record["ended_unix_ns"]):
            reasons.append("overlapping-baseline-run")
        previous=records[index-1] if index else None
        breaks=comparison_reasons(record,previous,metric) if previous else ["first-record"]
        if previous and record["started_unix_ns"] < previous.get("ended_unix_ns",previous["started_unix_ns"]):
            breaks.append("overlapping-runs")
        base=baseline.get("metrics",{}).get(metric,{}).get("value")
        points.append({"id":record["id"],"version":record.get("version"),"started_unix_ns":record["started_unix_ns"],
            "value":value,"samples":record.get("metrics",{}).get(metric,{}).get("samples"),
            "baseline_value":base,"relative_to_baseline_percent":(value/base-1)*100 if not reasons and base not in (None,0) else None,
            "baseline_reasons":reasons + (["zero-baseline"] if base==0 else []),
            "connect_previous":not breaks,"break_reasons":breaks})
    return points


def render_g6(output,records,baseline):
    metrics=sorted({m for r in records for m in r.get("metrics",{})})
    details=[]; report={}
    with (output/"g6.tsv").open("x",newline="") as handle:
        writer=csv.writer(handle,delimiter="\t")
        writer.writerow(["metric","run","version","value","samples","baseline","relative_percent","connect_previous","break_reasons","baseline_reasons"])
        for number,metric in enumerate(metrics):
            points=history_points(records,baseline,metric); report[metric]=points
            maximum=max((p["value"] for p in points if p["value"] is not None),default=1)
            svg=['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1100 260"><rect width="1100" height="260" fill="white"/><path d="M70 25 V200 H1060" stroke="#888" fill="none"/>']
            svg.append(f'<text x="70" y="16" font-size="12">G6 {escape(metric)} — per-run points; baseline {escape(baseline["id"])}</text>')
            prior=None
            for i,point in enumerate(points):
                writer.writerow([metric,point["id"],point["version"],point["value"],point["samples"],point["baseline_value"],
                    point["relative_to_baseline_percent"],point["connect_previous"],json.dumps(point["break_reasons"]),json.dumps(point["baseline_reasons"])])
                x=70+980*i/max(1,len(points)-1)
                svg.append(f'<text x="{x:.2f}" y="225" font-size="11">{i+1}</text>')
                if point["value"] is None:
                    svg.append(f'<text x="{x:.2f}" y="100" font-size="11">missing</text>'); prior=None; continue
                y=200-165*point["value"]/max(1,maximum)
                if point["connect_previous"] and prior:
                    svg.append(f'<path d="M{prior[0]:.2f} {prior[1]:.2f} L{x:.2f} {y:.2f}" stroke="#2563eb" fill="none"/>')
                elif i:
                    svg.append(f'<path d="M{x:.2f} 25 V200" stroke="#d97706" stroke-dasharray="3 4"><title>{escape(str(point["break_reasons"]))}</title></path>')
                color="#666" if point["id"]==baseline["id"] else "#2563eb"
                svg.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="4" fill="{color}"><title>{escape(json.dumps(point))}</title></circle>')
                prior=(x,y)
            svg.append(f'<text x="3" y="28" font-size="10">{maximum:.3g}</text></svg>')
            name=f'g6-{number:03}.svg'; (output/name).write_text(''.join(svg))
            details.append(f'<section><h2>{escape(metric)}</h2><object data="{name}" type="image/svg+xml" width="1100" height="260"></object></section>')
    write_new(output/"g6.json",report)
    labels=''.join(f'<li>{escape(r["id"])} — {escape(r.get("version","missing"))} — '
        f'{r["started_unix_ns"]} — <a href="runs/{r["id"]}/index.html">G5 / raw</a></li>' if r.get("valid") else
        f'<li>{escape(r["id"])} — missing: {escape(r["missing_reason"])}</li>' for r in records)
    (output/"index.html").write_text('<!doctype html><meta charset="utf-8"><h1>G5 / G6 lifecycle evidence</h1>'
        '<p>All runs shown in actual time order. One point per independent run; no best-run selection or pooled tails. '
        'X is ordinal, not elapsed time. Panels have separate units. Orange dashed lines: incomparable/missing data. '
        'Source snapshot hashes distinguish dirty builds with the same commit. Not a statistical benefit claim.</p>'
        '<p>Fixed baseline: '+escape(baseline["id"])+'. Relative values in <a href="g6.tsv">TSV</a>; positive means higher, not necessarily better. '
        'Kernel/fixture/recipe/Host/toolchain changes break host-driver comparisons.</p><ol>'+labels+'</ol>'+''.join(details))


def build_history(manifest_path,output):
    manifest=read(manifest_path)
    require(manifest.get("schema")=="txplane.lifecycle.history.v1", "history schema")
    entries=manifest["records"]
    require(1<=len(entries)<=128, "history requires 1..128 explicitly listed records")
    ids=[r["id"] for r in entries]
    require(len(set(ids))==len(ids) and all(i and len(i)<=100 and all(c.isalnum() or c in "-_" for c in i) for i in ids), "unsafe/duplicate run ID")
    paths=[]
    for item in entries:
        if "missing_reason" in item: continue
        for key in ("plan","run"):
            path=Path(item[key]); path=path if path.is_absolute() else manifest_path.parent/path
            item[key]=str(path.resolve()); paths.append(path.resolve())
    require(not output.exists() and not output.is_symlink() and
            not any(output.resolve().is_relative_to(p) or p.is_relative_to(output.resolve()) for p in paths) and
            not manifest_path.resolve().is_relative_to(output.resolve()), "new output outside evidence required")
    output.mkdir(parents=True); (output/"runs").mkdir()
    (output/"tools").mkdir()
    for source in sorted(Path(__file__).parent.glob("*.py")):
        shutil.copy2(source,output/"tools"/source.name)
    write_new(output/"generator.json",{"script_sha256":file_sha(Path(__file__)),"python":sys.version,
        "scope":"offline G5/G6; archived input validators retain their original semantics"})
    write_new(output/"history-input.json",manifest)
    records=[]; seen=set()
    for item in entries:
        if "missing_reason" in item:
            require(item["missing_reason"] and isinstance(item["started_unix_ns"],int), "missing record needs time and reason")
            records.append({"id":item["id"],"started_unix_ns":item["started_unix_ns"],
                            "missing_reason":item["missing_reason"],"valid":False}); continue
        plan_dir,run_dir=Path(item["plan"]),Path(item["run"])
        admitted=admit(plan_dir,run_dir)
        identity=sha(encoded(admitted[3]))
        require(identity not in seen, "duplicate independent run")
        seen.add(identity)
        records.append(extract(plan_dir,run_dir,output/"runs"/item["id"],item["id"],admitted))
    records.sort(key=lambda r:(r["started_unix_ns"],r["id"]))
    baseline=next((r for r in records if r["id"]==manifest["baseline"] and r["valid"]),None)
    require(baseline is not None, "baseline must name a verified record; never choose fastest automatically")
    render_g6(output,records,baseline)
    write_new(output/"history.json",{"schema":"txplane.lifecycle.history.report.v1","baseline":baseline["id"],"records":records,
        "version_axis":"host-driver-only","science_pass":False})
    # Streaming checksums, including complete copies of all raw segments.
    write_new(output/"checksums.json",{str(p.relative_to(output)):file_sha(p) for p in sorted(output.rglob("*")) if p.is_file()})
    return records


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    try:
        result=build_history(args.manifest.resolve(),args.output)
        print(f'G5/G6: {len(result)} records; fixed baseline; no formal tail claim')
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as error:
        parser.exit(2,f"lifecycle history: {error}\n")
