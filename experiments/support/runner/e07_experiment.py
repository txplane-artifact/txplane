"""G1 lifecycle: compile-fixed cleanup pairs, sealed raw and offline verification."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import statistics
import sys
import time
import uuid

from build_storage import record_source, seal_inputs, source_identity, source_layout, verify_inputs, verify_provenance
from e05_experiment import inventory, read, require, write
from real_build import sha
import calibration_policy

CASE = "E07-COST-CLEANUP"
DIRECTORY = "experiments/e07-conditional-sharing"
POLICIES = {"full": "full-private-pages", "dirty": "dirty-pages"}
PROBES = ("off", "count", "trace")
PAGES = (0, 1, 16, 128)
PATHS = ("resident", "store")
CONTROL_SCENES = (("minimal", "store", 0), ("fib10", "store", 0),
                  ("private-reset", "resident", 16), ("private-reset", "store", 16))
REPORT_PLAN = "txplane.e07.plan.v4"


def replay_inputs(files):
    from e07_r06_contract import configuration_replay_inputs
    return {n:h for n,h in files.items() if n.startswith("experiments/support/runner/") and n.endswith(".py")
            or n.startswith(DIRECTORY + "/")} | configuration_replay_inputs(files)


def frozen_runtime(directory, metadata):
    """One hash-bound node configuration for all current-protocol arms.

    G1's native factory consumes the manifest through FrozenRuntimeConfig. The
    private-reset envelope predates a native configuration echo; this binding
    records the launch input, not an invented native attestation.
    """
    from runtime_manifest import bind_manifest
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts'))
    binding = bind_manifest(Path(directory) / 'runtime.json')
    require(binding['runtime_configuration'] == metadata['runtime_configuration'],
            'G1 frozen runtime configuration changed')
    return binding


def control_interval_use():
    from experiment_cargo import read_toml
    protocol = Path(__file__).resolve().parents[3] / DIRECTORY / 'experiment.toml'
    use = read_toml(protocol)['performance_comparisons']['interval_use']
    require(use == 'report-only', 'unknown R06 calibration interval policy')
    return use


def plan(profile, *, report_controls=True):
    require(profile in ("quick", "debug", "paper", "consistency"), "unknown cleanup profile")
    paper = profile == "paper"
    jobs = []
    def add(group, block, variants, path, pages, scenario="normal", workload="private-reset"):
        for variant in variants:
            timing = group in ("ablation", "gate-calibration")
            jobs.append(dict(id=f"{len(jobs):04}-{group}-{block}-{path}-{pages}-{scenario}-{workload}-{variant}",
                group=group, block=block, variant=variant, path=path, business_pages=pages,
                scenario=scenario, workload=workload,
                warmup_transactions=2 if paper and timing else 0,
                measured_transactions=100 if paper and timing else 1))
    for block in range(10 if paper else 1):
        order = ("full", "dirty") if block % 2 == 0 else ("dirty", "full")
        for path in PATHS:
            for pages in PAGES:
                add("ablation", block, [p + "-off" for p in order], path, pages)
        for workload, path, pages in CONTROL_SCENES:
            gate = ["clean", "dirty-off"]
            add("gate-calibration", block, gate if block % 2 == 0 else gate[::-1], path, pages, workload=workload)
    for path in PATHS:
        for pages in PAGES:
            for probe in ("count", "trace"):
                add("diagnostic", 0, [p + "-" + probe for p in POLICIES], path, pages)
        for scenario in ("user-fail", "oog", "fault"):
            for probe in PROBES:
                add("reset-negative", 0, [p + "-" + probe for p in POLICIES], path, 16, scenario)
    if profile == "consistency":
        # One observation per semantic cell; E08 owns these raw receipts.
        jobs = [job for job in jobs if job["group"] in ("ablation", "diagnostic", "reset-negative")]
    schedule = dict(schema="txplane.e07.plan.v3", case_id=CASE, profile=profile,
        workload_id="W-PRIVATE-RESET", business_data_pages=128, jobs=jobs,
        sampling=dict(independent_blocks=10 if paper else 1, cold=1, warmup=2 if paper else 0,
                      steady=100 if paper else 1, order="AB/BA", bootstrap_seed=0, bootstrap_replicates=10000,
                      bootstrap_unit="paired independent block median differences", confidence=.95),
        controls=dict(memory_backend="software-mmu", engine="serial", dirty_tracking=True,
            canonical_gas=True, restore_timing="before new View publication", artifact_cache="reuse",
            retention="existing production policy", user_artifact="identical across variants"),
        measurement=dict(raw_schema="txplane.private-reset.sequence.v2", calibration_samples=128,
            empty_loop_iterations=32, maximum_timer_fraction=.1, timer_correction="none",
            cpu_clock="CLOCK_THREAD_CPUTIME_ID", cpu_scope="synchronous service thread"),
        run_kind="production-real", fixture_kind="production-deploy", science_pass=False)
    if paper and report_controls:
        schedule.update(schema=REPORT_PLAN, calibration_interval_use=control_interval_use(),
                        calibration_policy=calibration_policy.policy(report_only=True))
    return schedule


def prepare(root, directory, profile, *, current_protocol=False, design_lock=None):
    from e07_build import prepare as build
    from performance_host import selected_cpu, topology
    root, directory = Path(root).resolve(), Path(directory).resolve()
    require(not directory.exists(), "G1 run already exists")
    metadata = plan(profile)
    directory.mkdir(parents=True)
    if current_protocol:
        metadata.setdefault('calibration_policy', calibration_policy.policy())
        sys.path.insert(0, str(root / 'scripts'))
        from txplane_config.integration import project
        from runtime_manifest import bind_manifest
        write(directory / 'runtime.json', project(root))
        metadata['runtime_configuration'] = bind_manifest(directory / 'runtime.json')['runtime_configuration']
    files = source_identity(root)
    source = record_source(root, directory, files)
    names = replay_inputs(files)
    metadata["replay_inputs"] = seal_inputs(root, directory / "replay", names, files)
    lock_path=design_lock or DIRECTORY+'/config/g1-design-source.json'
    require(not Path(lock_path).is_absolute() and '..' not in Path(lock_path).parts,'invalid G1 design lock path')
    lock = read(root / lock_path)
    if design_lock:metadata['design_lock_path']=lock_path
    from public_protocol import freeze
    freeze(root, lock, directory / "design")
    write(directory / "status.json", dict(state="building"))
    try:
        build(root, directory / "build", consistency=(profile == 'consistency'))
    except BaseException as error:
        write(directory / "status.json", dict(state="failed", phase="prepare", error=str(error)))
        raise
    require(source_identity(root) == files and source_layout(root, files) == source["layout"],
            "G1 source changed during prepare")
    cpu = selected_cpu()
    metadata.update(run_id=directory.name, source_commit=source["base_commit"],
        source_dirty=source["dirty"], source_patch_sha256=source["patch_sha256"], design=lock,
        cpu=cpu, host=dict(machine_id=sha(Path("/etc/machine-id")), topology=topology(cpu)))
    write(directory / "run.json", metadata)
    write(directory / "prepare.json", dict(schema="txplane.e07.prepare.v1", files={
        **{n: sha(directory / n) for n in ("run.json", "source.json", "source.patch")},
        **{"design/" + n: h for n, h in lock["documents"].items()},
        **({'runtime.json': sha(directory / 'runtime.json')} if current_protocol else {}),
        "build/manifest.json": sha(directory / "build/manifest.json")}))
    write(directory / "status.json", dict(state="prepared"))
    return metadata


def prepared(directory):
    from e07_build import check_build
    from science_acceptance import stage_record
    directory = Path(directory)
    seal = read(directory / "prepare.json")
    require(seal.get("schema") == "txplane.e07.prepare.v1", "invalid G1 prepare seal")
    require(all(not Path(n).is_absolute() and ".." not in Path(n).parts and sha(directory / n) == h
                for n, h in seal["files"].items()), "G1 prepared inputs changed")
    metadata = stage_record(read(directory / "run.json"))
    report_controls = metadata['schema'] == REPORT_PLAN
    if 'calibration_policy' in metadata:
        require(metadata['calibration_policy'] == calibration_policy.policy(report_only=report_controls),
                'G1 frozen calibration policy differs')
    expected = plan(metadata["profile"], report_controls=report_controls)
    require(all(metadata.get(k) == v for k, v in expected.items()), "G1 frozen schedule changed")
    source = verify_provenance(directory)
    require(metadata["replay_inputs"] == replay_inputs(source["files"]),
            "G1 replay verifier inputs differ from recorded source")
    require((metadata["source_commit"], metadata["source_patch_sha256"]) ==
            (source["base_commit"], source["patch_sha256"]), "G1 source identity differs")
    verify_inputs(directory / "replay", metadata["replay_inputs"])
    lock_path=metadata.get('design_lock_path',DIRECTORY+'/config/g1-design-source.json')
    require(not Path(lock_path).is_absolute() and '..' not in Path(lock_path).parts,'invalid frozen G1 design lock path')
    require(read(directory / "replay" / lock_path) == metadata["design"],
            "G1 frozen design lock differs from source")
    required_files = {"run.json", "source.json", "source.patch", "build/manifest.json"} | {
        "design/" + name for name in metadata["design"]["documents"]}
    if 'runtime_configuration' in metadata:
        required_files.add('runtime.json')
        frozen_runtime(directory, metadata)
    require(set(seal["files"]) == required_files and all(seal["files"]["design/"+n] == h
            for n,h in metadata["design"]["documents"].items()), "G1 prepared inventory/design binding differs")
    manifest = check_build(directory / "build")
    require((manifest.get("scope") == "consistency") == (metadata["profile"] == "consistency"),
            "cleanup build scope differs from the measured protocol")
    require(read(directory / "build/provenance/source.json") == source,
            "G1 run and build source identities differ")
    return metadata


def request_for(directory, job):
    directory = Path(directory).resolve()
    artifact = lambda name: dict(path=str(directory / "build/guest" / name), sha256=sha(directory / "build/guest" / name))
    return dict(schema="txplane.private-reset.request.v1", sequence_id=job["id"],
        bpa=artifact("private-reset.bpa"), kernel=artifact("kernel.elf"),
        **{k: job[k] for k in ("path", "workload", "business_pages", "warmup_transactions",
                                "measured_transactions", "scenario")})


def schedule_observation(output, job):
    """Read the native window without mixing reset recovery into steady costs."""
    raw = read(output / 'result.json')
    attempt = read(output / 'attempt.json')
    if job['group'] == 'reset-negative':
        require(job['scenario'] in ('user-fail', 'oog', 'fault'),
                'G1 unknown reset-negative scenario')
        role, count = 'recovery', 1
    else:
        require(job['scenario'] == 'normal', 'G1 unexpected abnormal timing scenario')
        role, count = 'measure', job['measured_transactions']
    values = [t['service_ns'] for t in raw['transactions'] if t['role'] == role]
    require(count > 0 and len(values) == count, 'G1 native window population differs: ' + role)
    return dict(variant=job['variant'], metric=statistics.median(values), metric_role=role,
                host_before=attempt['host_before'], host_after=attempt['host_after'])


def execute(root, directory, *, stage="all", admission=None):
    from e07_build import check_build
    from performance_host import exclusive, snapshot, check_snapshot
    from execution_protocol import execution_environment
    from process_budget import run as supervised
    directory, root = Path(directory).resolve(), Path(root).resolve()
    metadata = prepared(directory)
    require(stage in ('all','preflight','samples'), 'G1 unknown execution stage')
    current_paper=metadata['profile']=='paper' and 'runtime_configuration' in metadata
    require(stage=='all' or current_paper, 'G1 staged execution requires R06 paper protocol')
    require(not current_paper or stage!='all', 'G1 R06 paper requires preflight, admission, then samples')
    if stage=='samples':
        from e07_r06 import require_formal
        require_formal(directory,admission,'G1')
    selected=[j for j in metadata['jobs'] if stage=='all' or (j['group']=='ablation')==(stage=='samples')]
    source = verify_provenance(directory)
    require(source_identity(root) == source["files"] and source_layout(root, source["files"]) == source["layout"],
            "G1 source changed since prepare; create a fresh run")
    build = check_build(directory / "build")
    require(sha(Path("/etc/machine-id")) == metadata["host"]["machine_id"], "G1 host changed")
    cpu = metadata["cpu"]
    require(cpu in os.sched_getaffinity(0), "G1 frozen CPU unavailable")
    runtime = frozen_runtime(directory, metadata) if 'runtime_configuration' in metadata else None
    env = execution_environment(runtime_manifest=runtime['manifest_path'],
        runtime_manifest_sha256=runtime['manifest_sha256']) if runtime else execution_environment()
    write(directory / "status.json", dict(state="running"))
    from intra_execution import measurement_plan,measure,digest
    groups={}
    for job in selected:
        key=tuple(job[k] for k in ('group','block','path','business_pages','scenario','workload'))
        groups.setdefault(key,[]).append(job)
    units=list(groups.values())
    execution=measurement_plan('E07-G1-'+stage,units,dict(runner=sha(__file__),
        binaries={n:v['sha256'] for n,v in build['variants'].items()},
        guests={n:sha(directory/'build'/p) for n,p in build['guest']['artifacts'].items() if Path(n).suffix in ('.bpa','.elf','.txar')},
        runtime=metadata.get('runtime_configuration')),cpu,directory,
        strata=[digest({k:v for k,v in g[0].items() if k not in ('id','block','variant')}) for g in units],
        workers=1 if stage=='preflight' else None)
    def run_group(index,group,cpu):
        rows=[]
        for job in group:
            output = directory / "raw" / job["id"]
            record = directory / "records" / (job["id"] + ".json")
            if record.exists():
                saved = read(record)
                require(saved["files"] == inventory(output), "G1 saved raw changed")
                require(saved["state"] == "executed", "G1 failed sample retained; use a fresh run")
                rows.append(schedule_observation(output,job))
                continue
            require(not output.exists(), "G1 unfinished sample retained; use a fresh run")
            output.mkdir(parents=True)
            request = request_for(directory, job)
            write(output / "request.json", request)
            driver = directory / "build" / build["variants"][job["variant"]]["driver"]
            require(sha(driver) == build["variants"][job["variant"]]["sha256"], "G1 executable changed")
            argv = ["taskset", "-c", str(cpu), str(driver), "--private-reset-sequence",
                    str(output / "request.json"), str(output / "result.json")]
            before = snapshot(cpu)
            check_snapshot(execution["host"][str(cpu)], before)
            print(f"G1 RUN {job['id']}", flush=True)
            started = time.monotonic_ns()
            try:
                with (output / "stdout.log").open("x") as stdout, (output / "stderr.log").open("x") as stderr:
                    code, _, outcome = supervised(argv, cwd=root, env=env, stdout=stdout, stderr=stderr,
                                                   timeout=1800 if metadata["profile"] == "paper" else 300)
                after = snapshot(cpu)
                write(output / "attempt.json", dict(argv=argv, cpu=cpu, job=job,
                    driver_sha256=sha(driver), exit_code=code, outcome=outcome,
                    **({'runtime_manifest_sha256': runtime['manifest_sha256']} if runtime else {}),
                    elapsed_ns=time.monotonic_ns()-started, host_before=before, host_after=after))
                check_snapshot(execution["host"][str(cpu)], after)
                require(code == 0 and outcome == "finished", f"G1 sample failed; raw retained: {job['id']}")
                write(record, dict(state="executed", files=inventory(output)))
            except BaseException as error:
                write(record, dict(state="failed", error=f"{type(error).__name__}: {error}", files=inventory(output)))
                raise
            rows.append(schedule_observation(output,job))
        return rows
    try:
        measure(execution,run_group,directory,metrics=lambda rows:{r['variant']:r['metric'] for r in rows})
    except BaseException:
        write(directory/'status.json',dict(state='failed',reason='native group failed; retained evidence'))
        raise
    require(source_identity(root) == source["files"] and source_layout(root, source["files"]) == source["layout"],
            "G1 source changed during execution")
    write(directory / "status.json", dict(state="preflight-executed" if stage=="preflight" else "executed"))



def assess_controls(meta, comparisons, timer_qualified):
    if meta['schema'] == REPORT_PLAN:
        observed = [(r['group'], r['workload'], r['path'], r['business_pages']) for r in comparisons]
        scenes = {('gate-calibration', *scene) for scene in CONTROL_SCENES}
        blocks = list(range(meta['sampling']['independent_blocks']))
        require(len(observed) == len(scenes) and set(observed) == scenes and all(
            [p['block'] for p in r['pairs']] == blocks and r['change_percent']['independent_pairs'] == len(blocks)
            for r in comparisons), 'G1 incomplete control evidence')
        require(meta['calibration_policy'] == calibration_policy.policy(report_only=True), 'G1 frozen interval policy differs')
    return calibration_policy.assess(comparisons, meta['calibration_policy'], timer_qualified=timer_qualified)


def assigned_metadata(meta, schedules):
    jobs = {j['id']:j for j in meta['jobs']}
    assigned = {}
    for schedule in schedules:
        for unit, cpu in zip(schedule['units'], schedule['cpus']):
            own = dict(meta, cpu=cpu, host=dict(meta['host'], topology=schedule['host'][str(cpu)]))
            for job in unit:
                require(jobs.get(job['id']) == job and job['id'] not in assigned, 'G1 frozen CPU assignment differs')
                assigned[job['id']] = own
    return assigned


def verify_preflight(directory):
    """Recompute actual controls/probes before admitting any treatment samples."""
    from e07_build import check_build
    from e07_oracle import verify_sequence, verify_pairs
    from e07_stats import analyze
    from intra_execution import read_plan
    directory=Path(directory).resolve();meta=prepared(directory)
    require(meta['profile']=='paper' and 'runtime_configuration' in meta, 'G1 current paper preflight required')
    build=check_build(directory/'build');samples=[]
    schedule = read_plan(directory,'E07-G1-preflight')
    assigned = assigned_metadata(meta,[schedule] if schedule else [])
    for job in meta['jobs']:
        if job['group']=='ablation':continue
        output=directory/'raw'/job['id'];record=read(directory/'records'/(job['id']+'.json'))
        require(record['state']=='executed' and record['files']==inventory(output),
                'G1 incomplete or changed preflight evidence: ' + job['id'])
        samples.append(verify_sequence(output,job,build,assigned.get(job['id'],meta)))
    verify_pairs(samples)
    controls=[s for s in samples if s['job']['group'] == 'gate-calibration']
    chart=analyze(meta,controls)
    require(len(chart['comparisons'])==4 and all(len(c['pairs'])==10 for c in chart['comparisons']),
            'G1 control workload or block coverage missing')
    require(chart['timer_qualified'], 'G1 control clocks below calibration threshold')
    differences=[c for c in chart['comparisons'] if c['difference_detected']]
    if 'calibration_policy' in meta:
        return dict(assess_controls(meta, chart['comparisons'], chart['timer_qualified']),
                    sequences=len(samples), formal_sampling=False)
    return dict(status='HOLD' if differences else 'PASS',sequences=len(samples),comparisons=chart['comparisons'],
                timer_qualified=True,formal_sampling=False,
                limitation='same-source production driver and dirty-off paired controls')


def verify(directory):
    from e07_build import check_build
    from e07_oracle import verify_sequence, verify_pairs
    from e07_stats import analyze
    directory = Path(directory).resolve()
    metadata = prepared(directory)
    build = check_build(directory / "build")
    samples, incomplete = [], []
    from intra_execution import read_plan,formal
    schedules=[p for stage in ('all','preflight','samples') if (p:=read_plan(directory,'E07-G1-'+stage)) is not None]
    assigned = assigned_metadata(metadata, schedules)
    for job in metadata["jobs"]:
        record_path = directory / "records" / (job["id"] + ".json")
        output = directory / "raw" / job["id"]
        if not record_path.is_file():
            incomplete.append(job["id"])
            continue
        record = read(record_path)
        require(inventory(output) == record["files"], f"G1 raw inventory changed: {job['id']}")
        if record["state"] != "executed":
            incomplete.append(job["id"])
            continue
        samples.append(verify_sequence(output, job, build, assigned.get(job['id'],metadata)))
    pending = ["P1-Cost external C2/H0/H1/H5/H6-S acceptance"]
    if metadata["profile"] != "paper":
        pending.append("paper 10-block performance and clean regression qualification")
    if incomplete:
        pending.append("missing or failed required sequences")
    else:
        verify_pairs(samples)
    result = dict(schema="txplane.e07.summary.v1", case_id=CASE, run_id=metadata["run_id"],
        profile=metadata["profile"], source_commit=metadata["source_commit"],
        source_dirty=metadata["source_dirty"], source_patch_sha256=metadata["source_patch_sha256"],
        status="INCOMPLETE" if incomplete else "PASS", semantic_pass=not incomplete,
        executed_sequences=len(samples), expected_sequences=len(metadata["jobs"]), incomplete=incomplete,
        conformance={name:build['variants'][name]['conformance'] for name in ('clean','full-count','dirty-count')},
        science_pass=False, pending=pending,
        scope="G1 marginal recovery range; preserves dirty tracking and canonical Gas; no global P1-Cost credit")
    chart = analyze(metadata, samples) if not incomplete and metadata["profile"] != "consistency" else None
    result['timer_qualified']=bool(chart and chart['timer_qualified'])
    result['paper_sampling_qualified']=bool(all(formal(p) for p in schedules) and metadata['profile']=='paper' and chart and chart['timer_qualified'])
    if chart and not chart['timer_qualified']:
        result['pending'].append('transaction clocks below ten calibrated bracket costs')
    if result['paper_sampling_qualified']:
        differences = [r for r in chart["comparisons"] if r["group"] != "ablation" and r["difference_detected"]]
        if 'calibration_policy' in metadata:
            result['calibration'] = assess_controls(metadata,
                [r for r in chart['comparisons'] if r['group'] != 'ablation'], chart['timer_qualified'])
            result['clean_regression_qualified'] = result['calibration'].get(
                'same_source_equivalent', result['calibration']['status'] == 'PASS')
            result['pending'].extend(result['calibration']['reasons'])
        elif differences:
            result["pending"].append("clean/gate performance differences require attribution")
            result["clean_regression_qualified"] = False
        else:
            result["clean_regression_qualified"] = True
    else:
        result["clean_regression_qualified"] = False
    if 'calibration_policy' in metadata:
        from science_acceptance import result as science_result
        control_check = (dict(control_measurements_complete=result.get('calibration', {}).get('status') == 'PASS')
                         if metadata['schema'] == REPORT_PLAN else dict(same_source_controls=result['clean_regression_qualified']))
        result.update(science_result('G1 complete registered recovery-range matrix and paired effects', dict(
            complete_native_oracles=not incomplete,
            formal_sampling=result['paper_sampling_qualified'],
            **control_check,
            clean_source=metadata['source_dirty'] is False)))
    return result, chart


def collect(directory):
    from e07_plot_support import frozen_plot_environment
    directory = Path(directory).resolve()
    prepared(directory)
    script = directory / "replay/experiments/support/runner/e07_experiment.py"
    with frozen_plot_environment(directory, Path(__file__).resolve().parents[3]) as (environment, proof):
        process = subprocess.run([sys.executable, "-B", str(script), "collect", str(directory)],
                                 capture_output=True, text=True, timeout=600, env=environment)
        require(process.returncode in (0, 1, 2) and process.stdout.strip(), f"G1 frozen oracle failed: {process.stderr}")
        payload = json.loads(process.stdout)
        require(payload.get("summary", {}).get("schema") == "txplane.e07.summary.v1", f"G1 oracle failed: {payload}")
        result, chart = payload["summary"], payload["chart"]
        write(directory / "summary.json", result)
        if chart is not None and result.get('profile') == 'paper':
            write(directory / "statistics.json", chart)
        write(directory / "status.json", dict(state="verified" if result["status"] == "PASS" else "incomplete"))
        if result.get("status") == "PASS" and (directory / "derived/costs.tsv").is_file():
            # A fresh interpreter cannot reuse a newer plotting module already
            # imported by the caller. Both exports use the recorded bytes.
            export = 'from pathlib import Path; import sys; from experiment_hooks import export_g1_paper; export_g1_paper(Path(sys.argv[1]), Path(sys.argv[2]))'
            rendered = subprocess.run([sys.executable, "-B", "-c", export,
                                       str(directory / "derived"), str(directory / "paper")],
                                      cwd=environment['PYTHONPATH'], env=environment,
                                      capture_output=True, text=True, timeout=600)
            require(rendered.returncode == 0, 'G1 frozen plot export failed: ' + rendered.stderr)
        write(directory / 'plot-support.json', proof)
    return result


def lifecycle(args, runner):
    foreign = [name for name in ("stage_build", "stage_cell", "stage_noise_reference", "workload_build",
        "t6_build", "t6_cell", "t6_pilot_run", "baseline_run", "domain_build", "domain_pilot", "domain_workers",
        "domain_checkpoints", "domain_cell", "e06_archive", "e06_campaign", "additional_run_id") if getattr(args,name,None)]
    require(not foreign and getattr(args,"stage_comparison","probe")=="probe" and
            getattr(args,"e06_admission_level","formal")=="formal", "G1 rejects selectors for another workflow: "+", ".join(foreign))
    require(args.case in (None, CASE), "this G1 adapter implements E07-COST-CLEANUP only")
    require(not args.batch_id, "G1 uses --run-id")
    require(args.action in ("list", "prepare", "run", "all", "collect", "verify", "plot"), "unsupported G1 action")
    preview = plan(args.profile)
    if args.action == "list" or args.dry_run:
        print(json.dumps(dict(action=args.action, **preview), ensure_ascii=False, indent=2))
        return 0
    identity = args.run_id or "e07-g1-" + uuid.uuid4().hex[:12]
    require(runner.ID.fullmatch(identity), "invalid G1 run-id")
    directory = runner.run_path("E07", args.profile, identity)
    directory.parent.mkdir(parents=True, exist_ok=True)
    with runner.locked(directory.parent):
        if args.action in ("prepare", "run", "all"):
            if directory.exists():
                require(args.resume or args.skip_existing, "G1 run exists; use --resume or a new --run-id")
                saved = prepared(directory)
                require(saved["profile"] == args.profile, "G1 selection changed")
            else:
                require(not (args.resume or args.skip_existing), "G1 resume/reuse needs an existing explicit --run-id")
                prepare(runner.ROOT, directory, args.profile)
            if args.action == "prepare":
                print(json.dumps(dict(status="PREPARED", directory=str(directory))))
                return 0
            if not args.skip_existing:
                execute(runner.ROOT, directory)
        else:
            require(args.run_id, "saved G1 stages require --run-id")
        result = collect(directory)
    print(json.dumps(dict(directory=str(directory), **result), ensure_ascii=False, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("verify", "collect"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        summary, chart = verify(args.directory)
        if args.action == "collect" and chart:
            from e07_stats import render
            render(args.directory / "derived", read(args.directory / "run.json"), summary, chart)
        print(json.dumps(dict(summary=summary, chart=chart), ensure_ascii=False, sort_keys=True))
        raise SystemExit(0 if summary["status"] == "PASS" else 2)
    except (ValueError, KeyError, OSError, TypeError) as error:
        print(json.dumps(dict(status="FAIL", error=str(error))))
        raise SystemExit(1)
