"""Application coverage and offline reconstruction of the two E09 study outputs."""
import csv
from pathlib import Path

import e09_cases
from e01_build import sha
from e09_executor import read, write
import e09_holdout


def catalog():
    return {case: dict(contract=row["contract"], family=row["application"].get("contract_family", case),
                       category=row["application"]["category"],
                       description=row["application"]["description"], limits=row["known_failure"],
                       service=case in e09_cases.PRIMARY, continuous=row['application']['continuous_batch'],
                       registered_status=row["status"], spec_sha256=e09_cases.spec_digest(case))
            for case, row in e09_cases.CATALOG.items()}


def batch_evidence(batch):
    from case_reports import verified_samples
    import main as runner

    batch = Path(batch).resolve()
    plan = read(batch / "batch.json")
    summary = read(batch / "summary.json")
    if sha(batch / "batch.json") != read(batch / "batch-lock.json")["sha256"] or plan["batch_id"] != summary["batch_id"]:
        raise ValueError("application batch identity mismatch")
    result = {}
    for case in plan["cases"]:
        run_id = plan["binding"]["runs"][case]
        run = batch.parent.parent / run_id
        if run.resolve().parent != batch.parent.parent or not run.is_dir():
            raise ValueError("missing application run: " + run_id)
        config = read(run / "config/effective.json")
        if config["case"]["id"] != case or config["e09"] != plan["binding"]["cases"][case]:
            raise ValueError("application run belongs to another batch")
        spec = run / "config/inputs" / e09_cases.specification(case)
        manifest_path = batch / "artifacts" / case / "manifest.json"
        if sha(manifest_path) != config["e09"]["artifact_manifest_sha256"]:
            raise ValueError("application artifact changed: " + case)
        manifest = read(manifest_path)
        state = summary["cases"].get(case, {}).get("state", "not-run")
        row = dict(batch=plan["batch_id"], run_id=run_id, state=state, contract=config["case"]["contract"],
                   source_commit=manifest["source_commit"], kernel_sha256=manifest["artifacts"]["kernel.elf"],
                   backend=manifest["options"].get("memory_backend", manifest["options"].get("backend")), pgo=bool(manifest["options"].get("vm_pgo")),
                   spec_sha256=sha(spec), operations=[], batch_tps=[])
        if state == "verified":
            _, samples = verified_samples(run, runner)
            if not samples:
                raise ValueError("verified business case has no samples: " + case)
            row["operations"] = [s["name"] for s in read(spec)["steps"]]
            row["verification_sha256"] = sha(run / "derived/verification.json")
            if summary["cases"][case].get("formal_sampling"):
                from e09_admission import statistics
                stats = statistics(run, runner)
                if stats != read(batch / (case + "-statistics.json")):
                    raise ValueError("continuous-batch window changed: " + case)
                row["batch_tps"] = [dict(rounds=s["rounds"], estimate=s["block_success_tps"]["estimate"],
                                         scope=s["scope"]) for s in stats["rows"]]
        result[case] = row
    return result


def coverage(out, inputs, service=None):
    rows = []
    entries = inputs["catalog"]
    for case in sorted(entries, key=lambda case: (entries[case]["category"], entries[case].get("family", case), case)):
        meta = entries[case]
        evidence = [b[case] for b in inputs["batches"] if case in b]
        if case in inputs.get("functional_references", {}):
            evidence.append(inputs["functional_references"][case])
        if any(e["contract"] != meta["contract"] or e["spec_sha256"] != meta["spec_sha256"] for e in evidence):
            raise ValueError("application evidence has a different business version: " + case)
        measured = [r for r in (service or {}).get("rows", []) if r["case"] == case]
        passed = [e for e in evidence if e["state"] == "verified"]
        verified_ops = inputs.get("service_operations", {}).get(case, []) if measured else []
        ops = sorted(set(verified_ops).union(*(e["operations"] for e in passed)))
        state = "verified" if ops else (evidence[-1]["state"] if evidence else meta.get("registered_status", "pending"))
        if state == "ready":
            state = "pending"
        rows.append(dict(case=case, **meta, status=state, verified_operations=ops,
                         evidence_runs=[e["run_id"] for e in evidence],
                         evidence_sources=[{k:e.get(k) for k in ("run_id","source_commit","kernel_sha256","backend","pgo")} for e in evidence],
                         timed_operations={r["backend"]:r["primary_operations"] for r in measured},
                         service_ns={r["backend"]:r["median_service_ns"] for r in measured},
                         batch_tps=[x for e in passed for x in e["batch_tps"]]))
    families = {}
    for row in rows:
        if row["category"] != "baseline":
            families.setdefault(row.get("family", row["case"]), []).append(row["status"])
    counts = dict(registered=len(families), any_verified=sum("verified" in states for states in families.values()),
                  all_inputs_verified=sum(all(x == "verified" for x in states) for states in families.values()))
    write(out/"application-coverage.json", dict(study_id="E09-APP-FIT", study_sha256=inputs.get("study_sha256"),
        absolute_cost_role=inputs.get("study_definition", {}).get("absolute_cost_role","background"),
        independent_applications=counts, cases=rows))
    with (out/"application-coverage.tsv").open("w", newline="", encoding="utf-8") as f:
        writer=csv.writer(f,delimiter="\t")
        # Preserve the column when replaying historical inputs or their raw;
        # current APP-FIT has no independent batch-TPS obligation.
        legacy_tps = any(r.get('continuous') or r['batch_tps'] for r in rows)
        writer.writerow(["case","category","business","status","verified_operations","limits","software_service_ns","host_service_ns"]
                        + (["continuous_batch_tps"] if legacy_tps else []))
        for r in rows:
            writer.writerow([r["case"],r["category"],r["description"],r["status"],", ".join(r["verified_operations"]),
                             r["limits"],r["service_ns"].get("software-mmu"),r["service_ns"].get("host-mmu")]
                            + ([", ".join(f"{x['rounds']}: {x['estimate']}" if x["rounds"] else str(x["estimate"]) for x in r["batch_tps"])] if legacy_tps else []))
    if service:
        import sys as _sys
        plot_support = Path(__file__).resolve().parents[1] / "plot"
        if str(plot_support) not in _sys.path:
            _sys.path.insert(0, str(plot_support))
        from experiment_hooks import export_e09_apps_paper
        export_e09_apps_paper(out)


def functional_references(out, cases):
    evidence = {}
    for case in cases:
        artifact = out/'artifacts'/case
        manifest = read(artifact/'manifest.json')
        raw = Path('reference')/case/'result.json'
        evidence[case] = dict(run_id=raw.as_posix(), state='verified', contract=e09_cases.CATALOG[case]['contract'],
                              source_commit=manifest['source_commit'], kernel_sha256=manifest['artifacts']['kernel.elf'],
                              backend=manifest['options'].get('memory_backend'), pgo=bool(manifest['options'].get('vm_pgo')),
                              raw_sha256=sha(out/raw), verification_sha256=sha((out/raw).with_name('verification.json')),
                              spec_sha256=sha(artifact/'spec.json'),
                              operations=[s['name'] for s in read(artifact/'spec.json')['steps']], batch_tps=[])
    return evidence


def application(out, cases, service=None, batches=None, *, functional_only=()):
    path, definition = e09_cases.study("E09-APP-FIT")
    inputs = dict(catalog=catalog(), study_definition=definition, study_sha256=sha(path),
                  batches=[batch_evidence(b) for b in (batches or [])], service_operations={})
    if functional_only:
        inputs["functional_references"] = functional_references(out, functional_only)
    for case in cases if service else []:
        spec = read(out/"artifacts"/case/"spec.json")
        inputs["service_operations"][case] = [s["name"] for s in spec["steps"]]
    write(out/"application-inputs.json",inputs)
    coverage(out,inputs,service)


def recover_service(source):
    from e09_timing_oracle import verify, verify_reference

    derived = {"summary.json", "speedups.csv", "speedups.svg", "calibration.csv", "results.json",
               "application-coverage.json", "application-coverage.tsv"}
    sealed = read(source / "sealed-files.json")
    for name, h in sealed.items():
        if name in derived or name.startswith("paper/"):
            continue
        p = (source / name).resolve()
        if not p.is_relative_to(source) or sha(p) != h:
            raise ValueError("sealed service evidence changed: " + name)
    protocol = read(source / "protocol.json")
    prices = read(source / "prices.json")
    refs = {}
    for case in protocol["cases"] + protocol.get("functional_only", []):
        artifact = source / "artifacts" / case
        spec, manifest = read(artifact / "spec.json"), read(artifact / "manifest.json")
        reference = read(source / "reference" / case / "result.json")
        verdict = verify_reference(reference, case, spec, prices, manifest)
        if case in protocol.get("functional_only", []):
            directory = source/'reference'/case
            if case in e09_cases.SEQUENCE_CASES:
                from e09_sequence_timing import verify_native_pair
                verify_native_pair(directory, manifest, read(directory/'provenance.json'), reference)
            if verdict != read(directory/'verification.json'):
                raise ValueError("functional reference verdict changed: " + case)
        else:
            refs[case] = (spec, manifest, reference)
    records, processes = [], set()
    from intra_execution import read_plan
    from performance_host import check_snapshot
    schedules={p:read_plan(source,'E09-'+p) for p in {row[0] for row in protocol['order']}}
    for phase, block, backend, case, arm in protocol["order"]:
        directory = source / "raw" / f"{phase}-{block:02}-{backend}-{case}-{arm}"
        path = directory / "result.json"
        row = read(directory / "verification.json")
        call = read(directory / "invocation.json")
        schedule=schedules[phase]
        cpu=protocol['cpu'];host=protocol['topology']
        if schedule is not None:
            index=next(i for i,g in enumerate(schedule['units']) if [phase,block,backend,case,arm] in g)
            cpu=schedule['cpus'][index];host=schedule['host'][str(cpu)]
        if call['command'][:3]!=['taskset','-c',str(cpu)]:raise ValueError('E09 paired CPU differs')
        for side in ('host_before','host_after'):check_snapshot(host,row[side])
        binary = source / "builds" / backend
        if protocol["pgo"]:
            binary /= ("off" if protocol.get("calibration_only") or phase == "calibration" or arm == "A" else "on")
        driver_hash = sealed[(binary / "driver").relative_to(source).as_posix()]
        if (call["returncode"] != 0 or row["binary_sha256"] != driver_hash or
                path.relative_to(source).as_posix() != row["raw"] or sha(path) != row["raw_sha256"] or
                [row[k] for k in ("phase","block","backend","case","arm")] != [phase,block,backend,case,arm] or
                any((directory / n).stat().st_size for n in ("stdout","stderr"))):
            raise ValueError("invalid quiet native invocation: " + str(directory))
        if "process" in call:
            pid = tuple(call["process"][k] for k in ("boot_id","pid","start_ticks"))
            if pid in processes or call["binary_sha256"] != driver_hash:
                raise ValueError("process reused or wrong executable")
            processes.add(pid)
        checked = verify(read(path), case, *refs[case], backend)
        if any(row[k] != v for k,v in checked.items()):
            raise ValueError("cached operation projection differs from native receipts")
        records.append(dict(row, **checked))
    return protocol, records


def combine_holdouts(batches):
    """Each independent collection block belongs to one sealed batch and one host."""
    first = batches[0][0]
    controls = ("study_sha256", "executor_sha256", "host", "topology", "cpu", "backends", "blocks",
                "execution_mode", "warmups", "calibration_only", "calibration_blocks", "bootstrap_draws", "seed", "smoke", "window", "arm_policy")
    if len(batches) > 1 and first.get("calibration_only"):
        raise ValueError("report each off/off pilot separately")
    if len(batches) > 1 and not first.get("host"):
        raise ValueError("combining batches requires a recorded measurement host")
    cases, entries, order, records, family_batch = [], {}, [], [], {}
    tuned = {name for _, cohort, _ in batches for name in cohort["tuning_cases"]}
    tuned_members = {tuple(sorted(entry["members"])) for _, cohort, _ in batches for name,entry in cohort["cases"].items()
                     if name in tuned or (entry["exclusion"] or "").startswith("used for tuning")}
    for batch, (protocol, cohort, observations) in enumerate(batches):
        if not protocol["pgo"] or any(protocol.get(k) != first.get(k) for k in controls):
            raise ValueError("holdout reports must share the frozen executor, host and sampling protocol")
        for case in protocol["cases"]:
            entry = cohort["cases"][case]
            family = entry["family"]
            if case in entries or family_batch.setdefault(family, batch) != batch:
                raise ValueError("duplicate contract across batches; collect all variants of a contract together")
            if ({case, family, *entry.get("training_aliases", [])} & tuned or tuple(sorted(entry["members"])) in tuned_members):
                raise ValueError("contract used for tuning in a selected batch: " + case)
            entries[case] = entry
            cases.append(case)
        order.extend(protocol["order"])
        records.extend(observations)
    if len({entry["kernel_image_sha256"] for entry in entries.values()}) != 1:
        raise ValueError("holdout inputs have different executable Kernel images")
    combined = dict(first, cases=cases, order=order)
    return e09_holdout.summarize(records, {"cases":entries}, combined, family_batch)


def replay(sources, out, batches=None):
    from e09_timing import summarize

    first = sources[0]
    if (first / "batch.json").is_file():
        if len(sources) != 1:
            raise ValueError("supply further application batches via --application-batch")
        frozen = first / "application-inputs.json"
        inputs = read(frozen) if frozen.is_file() else dict(catalog=catalog(), service_operations={})
        inputs["batches"] = [batch_evidence(b) for b in [first, *(batches or [])]]
        coverage(out, inputs)
        write(out / "replay.json", dict(study_id="E09-APP-FIT", batch=first.name))
        return
    holdouts, provenance = [], []
    for source in sources:
        protocol, records = recover_service(source)
        provenance.append(dict(source_seal=sha(source/"sealed-files.json"), records=len(records)))
        if protocol["pgo"]:
            if batches:
                raise ValueError("--application-batch belongs to E09-APP-FIT")
            if sha(source/"cohort.json") != protocol["cohort_sha256"] or sha(source/"executor.json") != protocol["executor_sha256"]:
                raise ValueError("frozen cohort or executor differs")
            cohort = read(source/"cohort.json")
            for case in protocol["cases"]:
                kernel = source/"artifacts"/case/"kernel.elf"
                entry = cohort["cases"][case]
                image = e09_holdout.kernel_image_sha256(kernel)
                if sha(kernel) != entry["kernel_sha256"] or entry.get("kernel_image_sha256", image) != image:
                    raise ValueError("frozen Kernel differs from the recorded holdout input")
                entry["kernel_image_sha256"] = image
            holdouts.append((protocol, cohort, records))
        else:
            if len(sources) != 1:
                raise ValueError("only independent holdout collections support repeated --report")
            result = dict(rows=summarize(records, protocol["cases"], protocol["backends"], protocol["primary_operations"]))
            if "execution_mode" in protocol:
                result.update(execution_mode=protocol["execution_mode"],formal_sampling_eligible=protocol["execution_mode"]=="normal")
            inputs = read(source/"application-inputs.json")
            if "functional_only" in protocol and inputs.get("functional_references") != functional_references(source, protocol["functional_only"]):
                raise ValueError("functional coverage differs from the native reference")
            inputs["batches"].extend(batch_evidence(b) for b in batches or [])
            coverage(out, inputs, result)
    if holdouts:
        e09_holdout.publish(out, combine_holdouts(holdouts))
    write(out/"replay.json", dict(study_id=protocol["study_id"], sources=provenance,
                                  **({"execution_mode":protocol["execution_mode"],"formal_sampling_eligible":protocol["execution_mode"]=="normal"} if "execution_mode" in protocol else {}),
                                  records=sum(p["records"] for p in provenance)))
