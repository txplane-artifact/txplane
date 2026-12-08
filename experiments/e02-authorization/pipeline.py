"""E02 implementation of the shared experiment lifecycle (not a second CLI)."""
import argparse
from contextlib import nullcontext
from datetime import datetime,timezone
import fcntl
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time
import traceback
import uuid

from contract import CONTRACT,CONDITIONS,PROTOCOL_ADAPTER,manifest,matrix
from build import (DESIGN_IDENTITY_SCHEMA,artifact_directory,build,dump,read,sha,prepare_source,source_inputs,
                   verify_source,verify_artifacts)
from build_storage import source_identity
from oracle import EvidenceError,digest,evaluate,evidence,differences
from c1_scope import source_audit as audit, scope_ledger
from r01_protocol import identity as protocol_identity, validate_watches


def name(case,condition):
    return case["id"]+"."+condition


def tasks(spec):
    return [dict(case=c,condition=k) for c in spec["cases"] for k in spec["conditions"]]


def expected_tasks(spec):
    rows = tasks(spec)
    wanted = {name(t["case"], t["condition"]) for t in rows}
    evidence(len(rows) == len(wanted) > 0, "zero/duplicate samples")
    return rows, wanted


def validate_protocol(batch,proof):
    protocol=protocol_identity(read(batch/"build-options.json"))
    validate_watches(proof["watches"],protocol)


def precursor_case_for(case):
    precursor = next(c for c in matrix() if c["id"] == case["layout"] + ".read-borrow").copy()
    precursor["length"] = case["length"]
    if "trace_level" in case:
        precursor["trace_level"] = case["trace_level"]
    return precursor


def seal_record(batch,task):
    key=name(task["case"],task["condition"]);raw_path=batch/"raw"/(key+".json")
    raw=read(raw_path)
    evidence(raw["batch"]==batch.name and raw["condition"]==task["condition"],"cross-batch/condition raw")
    evidence(Path(raw["diagnostics_log"]).name==raw["diagnostics_log"],"unsafe diagnostics path")
    suffix = "-lineage" if task["case"].get("trace_level") == "lineage" else ""
    proof_name=f"deployment-{task['case']['layout']}-{task['case']['length']}{suffix}.json"
    proof=read(batch/"raw"/proof_name)
    _,artifacts=verify_artifact_binding(batch)
    evidence(proof["kernel_sha256"]==artifacts["files"]["kernel.elf"] and proof["bpa_sha256"]==artifacts["files"]["workload.bpa"],"wrong deployed artifacts")
    validate_protocol(batch,proof)
    verdict=evaluate(task["case"],raw,proof)
    if task["condition"]=="history":
        evidence(raw["precursor"],"history condition has no precursor transaction")
        precursor_case=precursor_case_for(task["case"])
        prior={**raw,"case":precursor_case,"execution":raw["precursor"],"mutation":None}
        verdict["precursor"]=evaluate(precursor_case,prior,proof)
        evidence(raw["engines_before"][0]==1 and raw["engines_before"][1]==0,"precursor did not use a new real engine")
        if raw["execution"]["observations"]["termination"]:
            evidence(raw["engines_after"][1]>raw["engines_before"][1],"history target did not actually reuse engine")
        if verdict["precursor"]["status"]!="pass":
            verdict["status"]="counterexample";verdict["errors"].append("precursor violates its independent model")
    seal=dict(contract=CONTRACT,batch=batch.name,id=key,task_sha256=digest(task),
              source_sha256=sha(batch/"source.json"),artifacts_sha256=sha(batch/"artifacts.json"),
              raw_sha256=sha(raw_path),deployment=proof_name,deployment_sha256=sha(batch/"raw"/proof_name),
              diagnostics=raw["diagnostics_log"],diagnostics_sha256=sha(batch/"raw"/raw["diagnostics_log"]),
              oracle=verdict)
    dump(batch/"records"/(key+".json"),seal)
    return verdict


def verify_artifact_binding(batch):
    # Full artifact hashes at phase boundaries; immutable manifest binding on
    # each record. Avoid rehashing megabytes of identical ELF per sample.
    binding=read(batch/"artifacts.json");cache=artifact_directory(batch)
    evidence(sha(cache/"manifest.json")==binding["sha256"],"artifact manifest changed")
    return cache,read(cache/"manifest.json")


def load_record(batch,task,recheck=False):
    key=name(task["case"],task["condition"]);record=read(batch/"records"/(key+".json"))
    evidence(record["contract"]==CONTRACT and record["batch"]==batch.name and record["id"]==key,"foreign record")
    evidence(record["task_sha256"]==digest(task),"case declaration changed")
    for n,k in (("source.json","source_sha256"),("artifacts.json","artifacts_sha256")):
        evidence(sha(batch/n)==record[k],f"{n} changed")
    path=batch/"raw"/(key+".json");proof_path=batch/"raw"/record["deployment"]
    evidence(sha(path)==record["raw_sha256"] and sha(proof_path)==record["deployment_sha256"],"raw/deployment tampered")
    raw=read(path);proof=read(proof_path)
    validate_protocol(batch,proof)
    evidence(Path(record["diagnostics"]).name==record["diagnostics"] and sha(batch/"raw"/record["diagnostics"])==record["diagnostics_sha256"],"diagnostics log changed")
    evidence(raw["batch"]==batch.name and raw["case"]==task["case"] and raw["condition"]==task["condition"],"raw identity mismatch")
    if recheck:
        recomputed=evaluate(task["case"],raw,proof)
        previous={k:v for k,v in record["oracle"].items() if k!="precursor"}
        # Re-evaluate the precursor as well; never trust a stored verdict.
        if task["condition"]=="history":
            c=precursor_case_for(task["case"])
            prec=evaluate(c,{**raw,"case":c,"execution":raw["precursor"],"mutation":None},proof)
            evidence(prec==record["oracle"]["precursor"],"precursor verdict changed")
            evidence(raw["engines_before"]==[1,0],"missing new precursor engine")
            if raw["execution"]["observations"]["termination"]:
                evidence(raw["engines_after"][1]>raw["engines_before"][1],"missing engine reuse")
            if prec["status"]!="pass":
                recomputed["status"]="counterexample";recomputed["errors"].append("precursor violates its independent model")
        evidence(recomputed==previous,"stored oracle verdict changed")
    return record,raw


def verify(batch,offline=False):
    begin=time.monotonic();verify_source(batch);verify_artifacts(batch)
    index=read(batch/"batch.json");spec=read(batch/"contract.json")
    identity_file = batch / 'design/E02-identity.json'
    legacy_revision = not identity_file.is_file() or read(identity_file).get('schema') != DESIGN_IDENTITY_SCHEMA
    expected = manifest(index["profile"], index["selection"], legacy_revision=legacy_revision)
    evidence(index["contract"] == CONTRACT and spec == expected, "contract inventory changed")
    for f,h in index["frozen"].items():
        evidence(sha(batch/f)==h,"frozen batch metadata changed: "+f)
    expected,wanted=expected_tasks(spec)
    actual={p.stem for p in (batch/"records").glob("*.json")}
    evidence(actual==wanted,f"missing/extra records: {sorted(wanted-actual)} / {sorted(actual-wanted)}")
    raw_names={p.stem for p in (batch/"raw").glob("*.json") if not p.name.startswith("deployment-")}
    evidence(raw_names==wanted,"missing/duplicate/extra raw samples")
    records={};raws={}
    for t in expected:
        key=name(t["case"],t["condition"]);records[key],raws[key]=load_record(batch,t,recheck=offline)
    replay=[];pairs=[];controls=[]
    for c in spec["cases"]:
        first=records[name(c,"fresh")]["oracle"]["canonical"]
        for condition in spec["conditions"][1:]:
            other=records[name(c,condition)]["oracle"]["canonical"]
            diff=differences(first,other)
            replay.append(dict(id=c["id"]+"/"+condition,status="counterexample" if diff else "pass",differences=diff,
                               references=[name(c,"fresh"),name(c,condition)]))
    for pair in sorted({c["pair"] for c in spec["cases"] if c["pair"]}):
        members=[c for c in spec["cases"] if c["pair"]==pair]
        if len(members)!=2:
            continue # selected diagnostics cannot claim complete coverage
        left,right=sorted(members,key=lambda c:c["layout"])
        for condition in spec["conditions"]:
            a,b=(records[name(c,condition)]["oracle"] for c in (left,right))
            ca,cb=a["metrics"].get("controls"),b["metrics"].get("controls")
            evidence(ca is not None and cb is not None,"cross-layout input controls missing")
            # One BPA contains both predeclared entries. Only the selected entry
            # and native-source representation differ, not the table/code/profile.
            delta=differences(ca,cb)
            controls.append(dict(id=pair+"/"+condition,status="counterexample" if delta else "pass",differences=delta))
            diff=differences(a["equivalence"],b["equivalence"])
            if a["equivalence"] is None or b["equivalence"] is None or a["status"]!="pass" or b["status"]!="pass":
                diff.append(dict(field="/native_validation",bind=a["status"],object=b["status"]))
            strict=differences(a["canonical"],b["canonical"])
            fees=[r["metrics"].get("fees",{}) for r in (a,b)]
            pairs.append(dict(id=pair+"/"+condition,scope=left["comparison"],
                              status="counterexample" if diff else "pass",differences=diff,
                              strict_transaction_status="counterexample" if strict else "pass",raw_differences=strict,
                              accounting=dict(policy_equal=not delta,
                                  bind_gas=a["canonical"]["gas"],object_gas=b["canonical"]["gas"],
                                  gas_delta=b["canonical"]["gas"]-a["canonical"]["gas"],
                                  bind_components=fees[0],object_components=fees[1]),
                              references=[name(left,condition),name(right,condition)]))
    source_audit=audit(source_inputs(batch))
    native=all(r["oracle"]["status"]=="pass" for r in records.values())
    repeat_ok=all(r["status"]=="pass" for r in replay)
    control_ok=all(r["status"]=="pass" for r in controls)
    c1=native and repeat_ok and control_ok and all(r["status"]=="pass" for r in pairs) and source_audit["no_layout_permission_branch_in_audited_scope"]
    complete=spec["complete_matrix"] and len(pairs)==len({c["pair"] for c in spec["cases"] if c["pair"]})*len(spec["conditions"])
    # All observations are valid; a disproven expectation remains an explicit
    # semantic counterexample, not a missing/infra exception or a forged PASS.
    scope = scope_ledger(source_audit, records, raws)
    remaining = [row["id"] for row in scope["obligations"] if row["status"] != "PASS"]
    family = next(row for row in scope["obligations"] if row["id"] == "C1-FAMILY")
    focused = index["selection"] == "E02-FAMILY"
    def catalog_result(ids):
        expected = {name(case, condition) for case in matrix() if case["id"] in ids
                    for condition in spec["conditions"]}
        observed = set(records) & expected
        selected_pairs = [r for r in pairs if r["references"][0] in expected]
        pair_ids = {p["id"] for p in selected_pairs}
        selected_controls = [r for r in controls if r["id"] in pair_ids]
        selected_replays = [r for r in replay if r["references"][0] in expected]
        expected_pairs = {c["pair"] for c in matrix() if c["id"] in ids and c["pair"]}
        complete_group = (observed == expected and len(selected_pairs) == len(expected_pairs) * len(spec["conditions"]))
        ok = (all(records[key]["oracle"]["status"] == "pass" for key in observed)
              and all(r["status"] == "pass" for r in selected_pairs + selected_replays + selected_controls)
              and source_audit["no_layout_permission_branch_in_audited_scope"])
        return dict(cases=len(ids), samples_expected=len(expected), samples_verified=len(observed),
                    pairs_checked=len(selected_pairs), replays_checked=len(selected_replays),
                    status=("PASS" if ok else "COUNTEREXAMPLE") if complete_group else "INCOMPLETE")

    family_ids = {c["id"] for c in matrix() if c["unit"] == "E02-FAMILY"}
    retained = catalog_result({c["id"] for c in matrix()} - family_ids)
    supplement = catalog_result(family_ids)
    if focused:
        code = 0 if supplement["status"] == "PASS" and family["status"] == "PASS" else 1
    else:
        code = (0 if c1 else 1) if complete else 2
    result=dict(contract=CONTRACT,protocol_adapter=PROTOCOL_ADAPTER,batch=batch.name,profile=index["profile"],source_snapshot=sha(batch/"source.json"),
                coverage_complete=complete,evidence_complete=complete,native_status="PASS" if native else "COUNTEREXAMPLE",
                replay_status="PASS" if repeat_ok else "COUNTEREXAMPLE",controls_status="PASS" if control_ok else "COUNTEREXAMPLE",
                v2_status=retained["status"], retained_catalog=retained, authorization_family=supplement,
                c1_status="INCOMPLETE", full_c1_status="MISSING_EVIDENCE",
                c1_scope=scope, c1_remaining_obligations=remaining,
                equivalence_scope=spec.get("equivalence_scope"),
                claims_not_supported=spec.get("claims_not_supported",[]),
                accounting_policy=spec.get("accounting"),accounting_status="PASS" if native and control_ok else "COUNTEREXAMPLE",
                strict_transaction_status="COUNTEREXAMPLE" if any(p["strict_transaction_status"]!="pass" for p in pairs) else "PASS",
                paper_archive_complete=complete and index["profile"]=="paper",science_pass=False,
                samples=len(records),native_failures={k:r["oracle"]["errors"] for k,r in records.items() if r["oracle"]["status"]!="pass"},
                replay=replay,xreplay=pairs,controls=controls,source_audit=source_audit,exit_code=code,
                verification_seconds=time.monotonic()-begin)
    from science_acceptance import result as science_result
    result.update(science_result('E02 finite registered authorization, replay and family-revocation matrix; not a proof of full C1', dict(
        complete_matrix=complete, native_and_paired_oracles=bool(c1),
        family_revocation=family['status']=='PASS' and supplement['status']=='PASS',
        formal_profile=index['profile']=='paper', clean_source=read(batch/'source.json')['dirty'] is False)))
    report=batch/("offline-verification-"+uuid.uuid4().hex[:8]+".json" if offline else "summary.json")
    if report.exists():
        report=batch/("verification-"+uuid.uuid4().hex[:8]+".json")
    dump(report,result)
    export_report(batch,report,result)
    plot_support = Path(__file__).resolve().parents[1] / "support/plot"
    if plot_support.is_dir():
        if str(plot_support) not in sys.path:
            sys.path.insert(0, str(plot_support))
        from experiment_hooks import export_e02_paper
        export_e02_paper(report, batch / "paper")
    print(f"E02 family={family['status']} retained V2 scope: {result['v2_status']} full_c1={result['full_c1_status']} coverage={complete} evidence={complete} native={result['native_status']} replay={result['replay_status']} samples={len(records)} exit={code}",flush=True)
    print("Report:",report,flush=True)
    return code


def export_report(batch, report, result):
    """Readable derived tables; immutable raw remains the authoritative source."""
    directory=batch/"tables"/report.stem
    directory.mkdir(parents=True)
    rows=["case\tcondition\tnative_status\tgas\tfee\traw_sha256"]
    for path in sorted((batch/"records").glob("*.json")):
        record=read(path);canonical=record["oracle"]["canonical"]
        case_id,condition=record["id"].rsplit(".",1)
        fee=canonical["fee"];amount=fee.get("amount",0) if fee else 0
        rows.append(f"{case_id}\t{condition}\t{record['oracle']['status']}\t{canonical['gas']}\t{amount}\t{record['raw_sha256']}")
    with (directory/"native.tsv").open("x") as f:
        f.write("\n".join(rows)+"\n")
    rows=["comparison\tstatus\tfield\tbind_value\tobject_value"]
    for pair in result["xreplay"]:
        for d in pair["differences"]:
            rows.append("\t".join([pair["id"],pair["status"],d["field"],
                                    json.dumps(d.get("bind"),ensure_ascii=False),json.dumps(d.get("object"),ensure_ascii=False)]))
    with (directory/"counterexamples.tsv").open("x") as f:
        f.write("\n".join(rows)+"\n")
    rows=["comparison\tscope\tstatus\tbind_gas\tobject_gas\tgas_delta\tstrict_transaction_status"]
    for pair in result["xreplay"]:
        a=pair["accounting"]
        rows.append("\t".join(map(str,[pair["id"],pair["scope"],pair["status"],a["bind_gas"],a["object_gas"],a["gas_delta"],pair["strict_transaction_status"]])))
    with (directory/"accounting.tsv").open("x") as f:
        f.write("\n".join(rows)+"\n")
    dump(directory/"c1-scope.json",result["c1_scope"])
    dump(directory/"source-paths.json",result["source_audit"])
    dump(directory/"lineage.json",dict(report=report.name,sha256=sha(report),
         files={p.name:sha(p) for p in directory.iterdir() if p.is_file()}))


def execute(batch,jobs,resume):
    spec=read(batch/"contract.json");all_tasks,_=expected_tasks(spec);pending=[]
    for t in all_tasks:
        key=name(t["case"],t["condition"])
        if (batch/"records"/(key+".json")).exists():
            evidence(resume,"existing evidence requires --resume or --skip-existing")
            load_record(batch,t,recheck=True)
        elif (batch/"raw"/(key+".json")).exists():
            evidence(resume,"unsealed raw requires explicit resume")
            seal_record(batch,t) # completed transaction, never run/charge twice
        else:
            pending.append(t)
    if not pending:
        return
    artifacts,_=verify_artifacts(batch);verify_source(batch)
    request=batch/("tasks-"+uuid.uuid4().hex[:8]+".json");dump(request,pending)
    command=[str(artifacts/"driver"),str(artifacts),str(request),str(batch/"raw"),str(jobs),batch.name]
    started=time.monotonic();completed=len(all_tasks)-len(pending);errors=[]
    with (batch/(request.stem+".stderr")).open("x") as err:
        process=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=err,text=True,start_new_session=True,
                                 env=dict(os.environ,TMPDIR=str(batch/"tmp"),PYTHONDONTWRITEBYTECODE="1"))
        selector=selectors.DefaultSelector()
        try:
            selector.register(process.stdout,selectors.EVENT_READ)
            lookup={name(t["case"],t["condition"]):t for t in pending};seen=set()
            while True:
                if time.monotonic()-started>max(120,60*len(pending)/jobs):
                    raise EvidenceError("worker timeout")
                if not selector.select(1):
                    continue
                line=process.stdout.readline()
                if not line:
                    break
                event=json.loads(line);key=event["id"]
                evidence(key in lookup and key not in seen,"unknown/duplicate worker notification");seen.add(key)
                try:
                    evidence(event["exit_code"]==0,f"worker {key} exited {event['exit_code']}")
                    verdict=seal_record(batch,lookup[key]);status=verdict["status"]
                except (EvidenceError,KeyError,ValueError) as exc:
                    errors.append(f"{key}: {exc}");status="INFRA"
                    dump(batch/("failure-"+uuid.uuid4().hex[:8]+".json"),
                         dict(id=key,kind="infrastructure",reason=str(exc),exit_code=2))
                completed+=1;elapsed=time.monotonic()-started;rate=len(seen)/max(elapsed,.001)
                print(f"E02 {completed}/{len(all_tasks)} {key} {status} elapsed={elapsed:.1f}s remaining~{(len(pending)-len(seen))/rate:.1f}s",flush=True)
            code=process.wait();evidence(code==0 and len(seen)==len(pending),"worker failed or omitted samples")
            evidence(not errors,"; ".join(errors))
        finally:
            selector.close()
            process.stdout.close()
            if process.poll() is None:
                os.killpg(process.pid,signal.SIGTERM)
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid,signal.SIGKILL);process.wait()
    verify_source(batch);verify_artifacts(batch)


def internal(batch,action,jobs,resume):
    if action in ('run','all') and os.environ.get('TXPLANE_INTRA_CONTRACT'):
        from campaign_intra import inherited
        jobs=min(jobs,len(inherited()['functional_pools']))
    started=time.monotonic();verify_source(batch)
    if not (batch/"artifacts.json").exists():
        evidence(action in ("prepare","run","all"),"missing build")
        from process_budget import run
        root=Path(read(batch/"batch.json")["root"])
        def invoke(command,env,stdout,stderr,timeout,cwd=None):
            with stdout.open("wb") as out,stderr.open("wb") as err:
                return run(command,cwd=cwd or root,env=env,stdout=out,stderr=err,timeout=timeout)
        build(root,batch,invoke)
    build_seconds=time.monotonic()-started
    verify_artifacts(batch)
    if action=="prepare":
        print("E02 prepared; no acceptance verdict",flush=True);return 0
    if action in ("run","all"):
        execute(batch,jobs,resume)
    if action=="run":
        print("E02 execution recorded; use verify/all for a verdict",flush=True);return 0
    code=verify(batch,offline=action in ("verify","collect","plot"))
    dump(batch/("timing-"+uuid.uuid4().hex[:8]+".json"),dict(build_seconds=build_seconds,total_seconds=time.monotonic()-started,jobs=jobs,action=action))
    return code


def initialize_batch(root, batch, spec, selected):
    batch.mkdir(parents=True)
    prepare_source(root,batch)
    dump(batch/"contract.json",spec)
    for n in ("raw","records"):(batch/n).mkdir()
    frozen={str(p.relative_to(batch)):sha(p) for p in (batch/"design").iterdir()}
    frozen.update({n:sha(batch/n) for n in ("source.json","source.patch","inputs.json","contract.json","build-options.json")})
    dump(batch/"batch.json",dict(contract=CONTRACT,protocol_adapter=PROTOCOL_ADAPTER,batch=batch.name,profile=spec["profile"],selection=selected,root=str(root),frozen=frozen))


def lifecycle(args,shared):
    started=time.monotonic()
    evidence(args.profile in ("quick","paper","debug"),"E02 supports quick/paper/debug")
    evidence(1<=args.jobs<=4,"--jobs must be 1..4")
    evidence(not args.run_id,"E02 uses --batch-id and --case")
    selected=args.case if args.case!="E02-XREPLAY" else None
    spec=manifest(args.profile,selected)
    if args.action=="list" or args.dry_run:
        print(json.dumps(spec,ensure_ascii=False,indent=2));return 0
    evidence(not args.overwrite or not args.batch_id,"--overwrite creates a new batch; omit --batch-id")
    parent=shared.batch_root("E02",args.profile)
    batch_id=args.batch_id
    if not batch_id and (args.resume or args.skip_existing):
        candidates=sorted(parent.glob("lifecycle-*/batch.json"),key=lambda p:p.stat().st_mtime,reverse=True)
        current=source_identity(shared.ROOT)
        match=next((p for p in candidates if read(p)["selection"]==selected and read(p.parent/"source.json")["files"]==current),None)
        evidence(match is not None,"no matching frozen batch; choose a batch ID or start a new batch")
        batch_id=match.parent.name
    batch_id=batch_id or datetime.now(timezone.utc).strftime("lifecycle-%Y%m%dT%H%M%S-")+uuid.uuid4().hex[:6]
    evidence(bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}",batch_id)),"unsafe batch ID")
    batch=shared.batch_path("E02",args.profile,batch_id)
    if not batch.exists():
        evidence(args.action in ("prepare","run","all") and not args.resume,"saved batch required")
        initialize_batch(shared.ROOT, batch, spec, selected)
    index=read(batch/"batch.json")
    evidence(index["contract"]==CONTRACT and index.get("protocol_adapter")==PROTOCOL_ADAPTER and index["profile"]==args.profile,"historical batch not accepted as new E02")
    if args.case:
        evidence(index["selection"]==selected,"--case does not match the frozen batch selection")
    print("Batch:",batch,flush=True)
    with (batch/"execution.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for f,h in index["frozen"].items():evidence(sha(batch/f)==h,"frozen metadata changed")
        verify_source(batch)
        action="verify" if args.skip_existing and (batch/"summary.json").exists() else args.action
        script=source_inputs(batch)/"experiments/e02-authorization/pipeline.py"
        command=[sys.executable,"-B",str(script),"--internal",str(batch),"--action",action,"--jobs",str(args.jobs)]
        if args.resume or args.skip_existing:command.append("--resume")
        # Build/execution must not overlap another experiment's formal timing.
        # Read-only replay still works while an independent sampler is active.
        import performance_host
        guard=performance_host.exclusive() if action in ("prepare","run","all") else nullcontext()
        with guard:
            child=subprocess.Popen(command,env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1"),start_new_session=True,
                                   pass_fds=performance_host.inherited_lease() or ())
            try:
                code=child.wait()
            except KeyboardInterrupt:
                child.send_signal(signal.SIGTERM)
                try:child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid,signal.SIGKILL);child.wait()
                code=2
        dump(batch/("wall-time-"+uuid.uuid4().hex[:8]+".json"),
             dict(seconds=time.monotonic()-started,action=action,jobs=args.jobs,
                  exit_code=code,includes="provenance+build+execution+oracle+verification"))
        dump(batch/("workspace-after-"+uuid.uuid4().hex[:8]+".json"),dict(differs_from_snapshot=source_identity(shared.ROOT)!=read(batch/"source.json")["files"],scope="result proves recorded source identity and sealed artifacts, not later workspace edits"))
        return code


if __name__=="__main__":
    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupted)
    parser=argparse.ArgumentParser();parser.add_argument("--internal",type=Path,required=True);parser.add_argument("--action",required=True)
    parser.add_argument("--jobs",type=int,default=4);parser.add_argument("--resume",action="store_true")
    a=parser.parse_args()
    try:
        sys.exit(internal(a.internal,a.action,a.jobs,a.resume))
    except KeyboardInterrupt:
        dump(a.internal/("failure-"+uuid.uuid4().hex[:8]+".json"),
             dict(kind="interrupted",reason="execution interrupted; completed records retained",exit_code=2))
        print("E02 INTERRUPTED: evidence retained; use --resume",file=sys.stderr);sys.exit(2)
    except Exception as e:
        # A decoder/oracle bug (including struct.error/TypeError) is never a
        # valid scientific counterexample. Preserve its traceback, return 2.
        traceback.print_exc()
        if a.internal.is_dir():
            try:
                dump(a.internal/("failure-"+uuid.uuid4().hex[:8]+".json"),
                     dict(kind="infrastructure",exception=type(e).__name__,reason=str(e),exit_code=2))
            except OSError:
                pass # e.g. disk full: stderr still records the cause
        print("E02 INFRA/INCOMPLETE:",e,file=sys.stderr);sys.exit(2)
