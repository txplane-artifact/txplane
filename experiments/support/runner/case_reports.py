"""Rebuild E08/E09 engineering tables from independently verified raw evidence."""
import csv
import io
import hashlib
import json
from pathlib import Path
import e09_cases
import probe_counts
from probe_counts import verify_counts


def table(run, name, rows):
    if not rows:
        raise ValueError("empty report: " + name)
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=list(rows[0]), delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    (run / "tables" / name).write_text(stream.getvalue())


def verified_samples(run, r):
    r.integrity(run)
    report = r.read(run / "derived/verification.json")
    r.require(report["status"] == "verified" and
              report["raw_checksums_sha256"] == r.digest(run / "checksums.json") and
              report["samples_sha256"] == r.digest(run / "derived/samples.json"), "report lineage changed")
    samples = []
    for verdict in report["verdicts"]:
        if verdict["status"] == "interrupted":
            continue
        r.require(verdict["status"] == "pass", "unverified sample in report")
        path = r.contained(run, verdict["sample"])
        r.require(path.parent == run.resolve() / "raw", "invalid report sample")
        samples.append((verdict, r.read(path / "result.json")))
    r.require(len(samples) == report["expected_samples"] == report["complete_samples"], "incomplete report")
    return report, samples


def application(raw, spec, sample):
    """Every operation is visible; only the declared off steady window yields TPS."""
    counter = raw["case_id"] == "E09-COUNTER"
    transactions, windows, probes = [], [], []
    variants = {v["probe"]: v for v in raw["variants"]}
    for probe, variant in variants.items():
        rows = variant["transactions"]
        if len(rows) != len(spec["steps"]):
            raise ValueError("operation inventory differs from frozen specification")
        steady = []
        for row, step in zip(rows, spec["steps"]):
            if row["name"] != step["name"]:
                raise ValueError("operation order differs from frozen specification")
            operation = "split-use-merge" if raw["case_id"] == "E09-COIN-SPLIT-MERGE" else "read" if counter and step["mode"] == 1 else "increment" if counter else "transfer"
            phase = ("negative" if step["expect"] != "commit" else "steady" if step["name"].startswith("steady-")
                     else "read" if operation == "read" else step["name"])
            rc = row["receipt"]
            elapsed = row["end_ns"] - row["start_ns"]
            if elapsed <= 0:
                raise ValueError("invalid operation timing")
            meters = (row.get("observation") or {}).get("meters", [])
            transactions.append(dict(sample=sample, seed=raw["seed"], iteration=raw["iteration"],
                case=raw["case_id"], probe=probe, name=step["name"], operation=operation, phase=phase,
                expected=step["expect"], status=rc["status"], elapsed_ns=elapsed, gas=rc["gas"],
                fee_amount=(rc["fee"] or {}).get("amount", 0),
                instructions=sum(meters[0]["instructions"]) if meters else None))
            if phase == "steady":
                steady.append(row)
        if not steady or any(row["receipt"]["status"] != "Committed" for row in steady):
            raise ValueError("steady sequence contains a rejection or is missing")
        start, end = variant["steady_start_ns"], variant["steady_end_ns"]
        if (start, end) != (steady[0]["start_ns"], steady[-1]["end_ns"]) or end <= start:
            raise ValueError("steady window does not match operations")
        window = end - start
        windows.append(dict(sample=sample, seed=raw["seed"], iteration=raw["iteration"], case=raw["case_id"],
            probe=probe, attempts=len(steady), committed=len(steady), steady_ns=window,
            success_tps=None, window_kind="diagnostic", service_median_ns=None,
            first_ns=rows[0]["end_ns"]-rows[0]["start_ns"], setup_ns=variant["setup_ns"],
            total_ns=variant["total_ns"], total_attempts=len(rows),
            total_committed=sum(row["receipt"]["status"] == "Committed" for row in rows),
            rejected=sum(row["receipt"]["status"] != "Committed" for row in rows)))
    for index,(plain, traced) in enumerate(zip(variants["off"]["transactions"], variants["trace"]["transactions"])):
        off = plain["end_ns"] - plain["start_ns"]
        trace = traced["end_ns"] - traced["start_ns"]
        probes.append(dict(sample=sample, seed=raw["seed"], iteration=raw["iteration"], case=raw["case_id"],
            name=plain["name"], off_ns=off, trace_ns=trace, delta_ns=trace-off, trace_over_off=trace/off))
        if 'count-only' in variants:
            row=variants['count-only']['transactions'][index]
            elapsed=row['end_ns']-row['start_ns']
            probes[-1].update(count_only_ns=elapsed,count_delta_ns=elapsed-off,count_over_off=elapsed/off)
    from e09_sequence_timing import verify as verify_timing
    checked=verify_timing(raw,spec)
    timed=raw['timed_sequence']
    windows.append(dict(sample=sample,seed=raw['seed'],iteration=raw['iteration'],case=raw['case_id'],
        probe='off',attempts=checked['attempts'],committed=checked['committed'],
        steady_ns=timed['steady_end_ns']-timed['steady_start_ns'],success_tps=checked['success_tps'],
        window_kind='timed',service_median_ns=checked['service_median_ns'],first_ns=checked['first_ns'],
        setup_ns=checked['setup_ns'],total_ns=checked['total_ns'],total_attempts=len(timed['transactions']),
        total_committed=len(timed['transactions']),rejected=0))
    return transactions, windows, probes


def application_consistency(raw, spec, sample):
    """E08-D application view, after the frozen independent business oracle passes."""
    modes=spec.get('probe_modes',['off','trace'])
    if [v['probe'] for v in raw['variants']] != modes:
        raise ValueError('application probe inventory differs from frozen modes')
    variants={v['probe']:v for v in raw['variants']}
    plain, traced = (variants[m] for m in ('off','trace'))
    if plain['observer_attached'] is not False or traced['observer_attached'] is not True:
        raise ValueError('application probe attachment differs')
    if plain['deployment'] != traced['deployment']:
        raise ValueError('application probe deployment differs')
    if len(plain['transactions']) != len(traced['transactions']) or len(plain['transactions']) != len(spec['steps']):
        raise ValueError('application probe step inventory differs')
    rows = []
    for off, trace, step in zip(plain['transactions'], traced['transactions'], spec['steps']):
        def projection(row):
            return {k:row[k] for k in ('name','before','after','transaction_bytes')} | {
                'receipt':{k:row['receipt'][k] for k in
                    ('status','transaction','gas','fee','changed','created','deleted','failure','events')}}
        semantic = projection(off)
        if semantic != projection(trace) or off['name'] != step['name']:
            raise ValueError('application probe semantic drift: '+step['name'])
        if off['observation'] is not None or not isinstance(trace['observation'], dict):
            raise ValueError('application probe observation differs')
        operation = 'split-use-merge' if raw['case_id']=='E09-COIN-SPLIT-MERGE' else 'transfer' if raw['case_id']=='E09-TRANSFER' else 'read' if step['mode']==1 else 'increment'
        meters = trace['observation']['meters']
        rows.append(dict(sample=sample, seed=raw['seed'], iteration=raw['iteration'],
            case=raw['case_id'], name=step['name'], operation=operation, expected=step['expect'],
            status=off['receipt']['status'], gas=off['receipt']['gas'], fee=off['receipt']['fee'],
            semantic_sha256=hashlib.sha256(json.dumps(semantic,sort_keys=True).encode()).hexdigest(),
            off_instructions=None, trace_instructions=sum(meters[0]['instructions']) if meters else None,
            counter_availability='trace' if meters else 'not-executed',
            off_ns=off['end_ns']-off['start_ns'], trace_ns=trace['end_ns']-trace['start_ns']))
    if 'count-only' in modes:
        counted=variants['count-only']
        if counted['observer_attached'] is not False or counted['controller_attached'] is not False:
            raise ValueError('count-only attached functional observer/controller')
        if counted['deployment']!=plain['deployment'] or len(counted['transactions'])!=len(rows):
            raise ValueError('count-only deployment/step inventory differs')
        for output, count, off in zip(rows,counted['transactions'],plain['transactions']):
            if projection(count)!=projection(off) or count['observation'] is not None:
                raise ValueError('count-only application semantics drift')
            output['count_only_ns']=count['end_ns']-count['start_ns']
            output['named_site_counts']=verify_counts(count['probe_counts'],count['receipt']['transaction'],
                executed=count['receipt']['gas']>0)
    return rows


def export(run, r):
    report, samples = verified_samples(run, r)
    config = r.read(run / "config/effective.json")
    case = config["case"]["id"]
    files = []
    metadata = dict(schema_version=1, case=case, science_pass=False, paper_candidate=False,
                    timing_scope="serial diagnostic; no concurrent/network throughput or causal speedup",
                    cpu_time="unavailable", peak_rss="unavailable", tail_quantiles="insufficient-samples",
                    count_only="not-supported", full_event_mode="not-separately-supported")
    (run / "tables").mkdir(exist_ok=True)
    if case in ("E09-TRANSFER", "E09-COUNTER", "E09-COIN-SPLIT-MERGE"):
        coin = case == "E09-COIN-SPLIT-MERGE"
        from e09_sampling import for_run
        spec = for_run(run,config)
        transactions, windows, probes, consistency = [], [], [], []
        if 'count-only' in spec.get('probe_modes',[]):
            metadata['count_only']='named-sites'
        for verdict, raw in samples:
            for scale in raw['scales'] if coin else [raw]:
                data=dict(scale,case_id=case,seed=raw['seed'],iteration=raw['iteration'])
                tx,win,probe=application(data,spec,verdict['sample'])
                pairs=application_consistency(data,spec,verdict['sample'])
                if coin:
                    for row in (*tx,*win,*probe,*pairs):row['rounds']=scale['rounds']
                transactions.extend(tx);windows.extend(win);probes.extend(probe);consistency.extend(pairs)
        r.write(run / 'tables/application-consistency.json', dict(
            schema_version=1, gate='E08-D', status='scoped-pass', case=case,
            scope='application probe pairs, frozen business and reset oracle verified',
            modes=spec.get('probe_modes',['off','trace']),
            missing_modes=[m for m in ('count-only','full-event') if m not in spec.get('probe_modes',[])],
            full_gate_pass=False, science_pass=False, paper_candidate=False, pairs=consistency))
        files.append('application-consistency.json')
        for name, rows in (("operations.tsv", transactions), ("windows.tsv", windows), ("probe-overhead.tsv", probes)):
            table(run, name, rows); files.append(name)
        measured = [w for w in windows if w["window_kind"] == "timed" and w["iteration"] >= 0]
        total_ns = sum(w["steady_ns"] for w in measured)
        total_committed = sum(w["committed"] for w in measured)
        metadata.update(timing_scope='native off batch includes encoding/submission, execution, commit and fees; separate run_next service latency; diagnostic readbacks and JSON excluded',
            measured_repetitions=len(measured), warmup_samples_excluded=True,
            committed=total_committed, steady_ns=total_ns,
            pooled_success_tps=total_committed*1e9/total_ns if total_ns and not coin else None,
            aggregation="sum(committed) / sum(steady_seconds); never average per-run TPS",
            operations=transactions, windows=windows, probe_overhead=probes)
        # Keep the previous application table interface for downstream consumers.
        performance = [dict(row,sample=v['sample']) for v,raw in samples if raw['iteration']>=0
                       for row in (v['performance_rows'] if coin else [v['performance']])]
        r.write(run / "tables/application.json", dict(scope=metadata["timing_scope"], samples=performance, science_pass=False))
        columns = ("attempts", "committed", "steady_seconds", "success_tps", "first_ns", "setup_ns", "total_ns")
        if coin:columns=('rounds',*columns,'service_median_ns')
        table(run, "application.tsv", [{k: row[k] for k in columns} for row in performance])
        files += ["application.json", "application.tsv"]
    elif case in e09_cases.SCENARIOS:
        rows = [dict(sample=v["sample"], **row) for v, _ in samples for row in v["operations"]]
        table(run, "operations.tsv", rows)
        files.append("operations.tsv")
        metadata.update(timing_scope="functional application sequence", count_only="named-sites")
    elif case == "E08-D":
        probes = []
        for verdict, raw in samples:
            for history in sorted({v["history"] for v in raw["variants"]}):
                variants = {v["variant"]: v for v in raw["variants"] if v["history"] == history}
                off, trace = (variants[m]["diagnostic_elapsed_ns"] for m in ("off", "trace"))
                probes.append(dict(sample=verdict["sample"], seed=raw["seed"], iteration=raw["iteration"],
                    history=history, off_ns=off, trace_ns=trace, delta_ns=trace-off, trace_over_off=trace/off))
                if 'count-only' in variants:
                    elapsed=variants['count-only']['diagnostic_elapsed_ns']
                    probes[-1].update(count_only_ns=elapsed,count_delta_ns=elapsed-off,count_over_off=elapsed/off)
        if probes and 'count_only_ns' in probes[0]:
            metadata['count_only']='named-sites'
        table(run, "probe-overhead.tsv", probes); files.append("probe-overhead.tsv")
        metadata.update(timing_scope="terminal + recovery sequence, including evidence capture; diagnostic only",
                        probe_overhead=probes, missing_workloads=["E04", "E06", "E07"])
    else:
        return
    r.write(run / "tables/engineering.json", metadata); files.append("engineering.json")
    r.write(run / "tables/engineering-lineage.json", dict(
        schema_version=1, verification_sha256=r.digest(run / "derived/verification.json"),
        raw_checksums_sha256=report["raw_checksums_sha256"], samples_sha256=report["samples_sha256"],
        generator_sha256=r.digest(Path(__file__)),
        generator_dependencies={"probe_counts.py":r.digest(Path(probe_counts.__file__)),
            **({name:r.digest(Path(__file__).with_name(name)) for name in ('e09_sequence_timing.py','e09_sampling.py','e09_admission.py')} if case.startswith('E09-') else {})},
        files={name: r.digest(run / "tables" / name) for name in files}))
    if case.startswith("E09-"):
        r.write(run / "tables/application-lineage.json", r.read(run / "tables/engineering-lineage.json"))
