"""Independent C3 FUNCTION result/profile/history oracle and real guest driver."""
import hashlib
import json
import copy
import subprocess
import struct
from pathlib import Path

from authorization_workloads import execution, input_file
from domain_oracle import canonical_receipt, observation, ReceiptReader
from e05_config import KCALL_REQUIREMENT, state as decode_state
from execution_protocol import execution_environment
from process_budget import run as supervised

PHASES = ["old-v1", "new-before", "governance-unauthorized",
    "governance-duplicate-id", "governance-incompatible-abi", "governance-over-limit",
    "governance-function", "new-scheduled", "old-scheduled", "new-active", "old-active",
    "governance-rebind", "module-error", "handler-fault", "illegal-hcall", "gas-exhaustion"]
ERRORS = {"new-before":(11,"UserTrap",0xfffffc17), "new-scheduled":(11,"UserTrap",0xfffffc17),
    "governance-unauthorized":(13,"UserPanic",0xa802), "governance-duplicate-id":(13,"UserPanic",0xa802),
    "governance-incompatible-abi":(19,None,None), "governance-over-limit":(3,None,None),
    "governance-rebind":(13,"UserPanic",0xa802), "module-error":(13,"SemanticError",0x8301),
    "handler-fault":(11,None,None), "illegal-hcall":(11,None,None), "gas-exhaustion":(14,None,None)}
NON_SETTLED = {"governance-incompatible-abi", "governance-over-limit", "handler-fault", "illegal-hcall"}
COMMITTED = {"old-v1", "old-scheduled", "old-active", "new-active", "governance-function"}
LIMITATIONS = ["append-only FUNCTION extension; replacement/deactivation are not supported",
    "quick/paper runs are semantic experiments, not throughput or tail-latency evidence",
    "opcode/native-HCALL alternatives are structural counterfactuals; no invented implementation timings"]


def require(value, message):
    if not value: raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)+"\n")


def prepare(root, output):
    from e05_build import prepare as build
    return build(root, output)


def run(root, output, profile="quick", seeds=(0,), *, build_directory=None):
    root, output = Path(root).resolve(), Path(output).resolve()
    output.mkdir(parents=True,exist_ok=True)
    build=Path(build_directory) if build_directory else prepare(root,output/"build")
    structural(root,output,build)
    write(output/"plan.json",{"schema":"txplane.e05.function.plan.v1", "profile":profile,
        "seeds":list(seeds),"phases":PHASES,"driver_sha256":digest((build/"driver").read_bytes())})
    for seed in seeds:
        folder=output/f"seed-{seed}"
        folder.mkdir()
        request={"schema":"txplane.authorization.request.v1","samples":2,
            "execution":execution(f"E05-EVOL-FUNC:{seed}"),"kernel":input_file(build/"kernel.elf"),
            "scenario":{"kind":"e05-function","bpa":input_file(build/"governance.bpa"),
                "business":input_file(build/"function-business.bpa"),"function":input_file(build/"function.txar")}}
        write(folder/"request.json",request)
        argv=[str(build/"driver"),"--authorization-sequence",str(folder/"request.json"),str(folder/"result.json")]
        with (folder/"stdout.log").open("w") as stdout, (folder/"stderr.log").open("w") as stderr:
            code,elapsed,outcome=supervised(argv,cwd=root,env=execution_environment(),stdout=stdout,
                stderr=stderr,timeout=1200)
        write(folder/"attempt.json",dict(argv=argv,exit_code=code,outcome=outcome,elapsed_seconds=elapsed))
        require(code==0 and outcome=="finished",f"FUNCTION driver failed; retained {folder}")
    report=verify(output)
    write(output/"oracle.json",report)
    return report


def profile_bytes(governed):
    """Frozen KDC2 profile: one future FUNCTION append, empty Core service table."""
    raw=bytearray(8192)
    struct.pack_into("<9I",raw,0,int.from_bytes(b"KDC2","little"),2,256,len(raw),0,1+governed,0,2,0)
    struct.pack_into("<8Q",raw,36,1,1,92,0,93,0,94,0)
    tables=((256,8,16,()),(384,32,72,((10,0,0,0,0,0,0,1,0,1,0,0,0,0,0,0,0,2),)),
        (2688,16,24,((80,0,1,0,0,1),)),(3072,32,8,((100,0),)),
        (3328,32,12,()),(3712,16,20,()),(4032,32,12,()),
        (4416,64,12,((0x8301,1,0),(0x8302,1,0))),(5184,16,8,()))
    for index,(offset,capacity,size,rows) in enumerate(tables):
        rows=rows if governed else ()
        struct.pack_into("<4I",raw,100+16*index,offset,len(rows),capacity,size)
        for n,row in enumerate(rows): struct.pack_into("<"+"I"*len(row),raw,offset+n*size,*row)
    return bytes(raw)


PROFILES=(profile_bytes(False),profile_bytes(True))


def phase_inputs(phase):
    index=PHASES.index(phase)
    height=10 if index>=PHASES.index("new-active") else 1
    version=int(index>PHASES.index("governance-function"))
    limit=1_000_000 if phase=="gas-exhaustion" else 8_000_000
    if phase.startswith("governance-"):
        artifact,proposal,capability={"governance-unauthorized":(80,110,96),
            "governance-duplicate-id":(80,111,95),"governance-incompatible-abi":(81,112,95),
            "governance-over-limit":(82,113,95)}.get(phase,(80,110,95))
        return height,version,limit,101 if phase=="governance-rebind" else 100,1000,\
            b"kernel_governance\0extend_function_module\0",((artifact,1),(capability,0),(proposal,0))
    entry="old_abi" if phase.startswith("old-") else {"module-error":"invalid_request",
        "handler-fault":"handler_fault","illegal-hcall":"illegal_hcall", "gas-exhaustion":"gas_exhaustion"}.get(phase,"verify_known_pair")
    return height,version,limit,500,2000,b"function_kcall_acceptance\0"+entry.encode()+b"\0",()


def transaction_wire(phase):
    """Independent TXPL v8 encoding; no producer-selected IDs or versions."""
    _,version,limit,tx,contract,args,objects=phase_inputs(phase)
    return (b"TXPL"+struct.pack(">HQQQBQIQBQII",8,tx,42,limit,1,90,1,version,1,contract,0,len(args))
        +args+struct.pack(">I",len(objects))+b"".join(struct.pack(">QQB",id,version,1) for id,version in objects)).hex()


def transaction_identity(row, decoded):
    height,version,_,tx,*_=phase_inputs(row["phase"])
    require(row["height"]==height and decoded["transaction_id"]==tx,"transaction phase height/identity changed")
    require(row["transaction_hex"]==transaction_wire(row["phase"]),"transaction differs from fixed canonical phase inputs")
    require(digest(bytes.fromhex(row["transaction_hex"]))==row["transaction_sha256"],"transaction bytes changed")
    return height,version


def proposal_bytes(object_id):
    artifact={110:80,111:80,112:81,113:82}[object_id]
    count=2 if object_id==111 else 1
    return (struct.pack("<4sIIIQQQ6I",b"GOV4",1,2,0,artifact,1,10,count,0,0,2,0,0)
        +struct.pack("<II",100,0)*count+struct.pack("<6I",0x8301,1,0,0x8302,1,0))


def proposals(result, *, legacy=False):
    # Historical v2 did not save proposal bytes; only explicit diagnostic callers
    # may inspect that archive. Formal verify() always requires the new evidence.
    if legacy and "proposals" not in result: return
    require(result.get("proposals")==[dict(object_id=id,version=0,owner="Account(42)",
        object_type_id=0xffffff09,bytes_hex=proposal_bytes(id).hex()) for id in (110,111,112,113)],
        "missing or changed actual governance proposal objects")


def state(value, *, height, governed):
    require(value["height"]==height,"configuration height differs from fixed phase")
    require(bytes.fromhex(value["root_hex"])==PROFILES[governed]
        and bytes.fromhex(value["active_config_hex"])==PROFILES[height==10],
        "profile bytes differ from the fixed governed FUNCTION history")
    for raw, checksum in (("root_hex","root_sha256"),("active_config_hex","active_config_sha256")):
        require(digest(bytes.fromhex(value[raw]))==value[checksum],"profile/config bytes mismatch")
    root, active=decode_state(value)
    require(value["active_function_count"]==len(active["active_function_modules"]),"producer function count disagrees with config")
    require(active["active_function_kcalls"]==([(100,0)] if value["height"]==10 else []),"wrong independently replayed KCallTable")
    require([r[0] for r in active["active_error_codes"]]==([0x8301,0x8302] if value["height"]==10 else []),"wrong activated error directory")
    require(not root["security_modules"] and not root["system_hooks"],"FUNCTION case contains SECURITY variables")
    require(value["height"] in (1,10),"unexpected activation height")
    require(value["active_kernel_artifact"]==1,"active Kernel artifact changed")
    return value


def semantics(row):
    receipt=row["receipt"]
    names=("raw_status","returned_hex","changed_objects","created_objects","deleted_objects",
        "events","events_hex","failure","gas_consumed","native_instructions","kcalls","hcalls",
        "cross_domain_calls","copied_bytes","peak_memory_bytes")
    return {key:receipt[key] for key in names} | {"fee":canonical_receipt(receipt)["fee"]}


def gas_accounting(row, decoded):
    phase=row["phase"]
    _,version,limit,tx,*_=phase_inputs(phase)
    require(row["gas_before"]["version"]==version,"gas prestate version differs from fixed phase")
    terms=row.get("vm_terminations",[])
    expected=("KernelFault" if phase in ("handler-fault","illegal-hcall") else
        "OutOfGas" if phase=="gas-exhaustion" else "Completed" if phase in COMMITTED
        or phase in NON_SETTLED else "UserError")
    require(len(terms)==1 and terms[0]["transaction_id"]==tx and terms[0]["class"]==expected,
        "VM termination does not match transaction/phase")
    left=terms[0]["gas_left"]
    require(type(left) is int and 0<=left<=limit,"invalid terminal VM Gas balance")
    if expected!="KernelFault":
        require(decoded["gas_consumed"]==limit-left,"receipt Gas disagrees with authoritative VM balance")
    require((decoded["fee"] is None)==(phase in NON_SETTLED),"phase-specific fee settlement boundary drift")
    if decoded["fee"] is None:
        require(decoded["status"]=="Rejected" and row["gas_before"]==row["gas_after"],"unsettled rejection changed gas object")
    else:
        require(decoded["fee"]==dict(object_id=90,gas_used=decoded["gas_consumed"],amount=decoded["gas_consumed"]),
            "fee object/Gas inconsistency")
        require(row["gas_before"]["balance"]-row["gas_after"]["balance"]==decoded["fee"]["amount"] and
            row["gas_after"]["version"]==version+1,"Gas object debit/version mismatch")


def function_calls(phase, receipt, terminal=None):
    fault=phase in ("handler-fault","illegal-hcall")
    if terminal is not None:
        invocations=terminal["function_invocations"]
        require(invocations["schema"]=="txplane.function-invocations.v1" and invocations["error"] is None,
            "incomplete terminal FUNCTION invocation evidence")
        if not fault:
            require(invocations==observation(receipt)["function_invocations"],"terminal and receipt FUNCTION evidence disagree")
    else:
        invocations=observation(receipt)["function_invocations"]
    calls=invocations["calls"]
    expected_call=phase in ("new-active","module-error","gas-exhaustion") or fault
    require(len(calls)==int(expected_call),"unexpected/missing FUNCTION invocation")
    if not calls: return calls
    call=calls[0]
    pair=bytes.fromhex("11"*32+"22"*32); root=digest(pair)
    request=pair.hex()+root
    expected={"new-active":(request,0,1,"01",[{"hcall_id":0x83000001,"input_hex":pair.hex(),"output_hex":root}]),
        "module-error":(request[:-2],1,0x8301,"",[]),"gas-exhaustion":("fb"+request[2:],None,None,None,[]),
        "handler-fault":("fd"+request[2:],None,None,None,[]),"illegal-hcall":("fc"+request[2:],None,None,None,[])}[phase]
    require(call["module_id"]==32 and call["kcall_id"]==100 and call["entry_pc"]==0xfd012000 and
        tuple(call[key] for key in ("request_hex","status","value","result_hex","sha256"))==expected,
        "actual FUNCTION module/typed request/result differs from fixed phase")
    return calls


def terminal_workload(row, *, legacy=False):
    if legacy and "vm_terminal_workloads" not in row: return None
    snapshots=row.get("vm_terminal_workloads",[])
    require(len(snapshots)==1 and snapshots[0]["schema"]=="txplane.vm-terminal-workload.v1",
        "missing/duplicate terminal FUNCTION workload")
    value=snapshots[0]
    native=value["native_instructions"]
    require(type(native) is int and native>0,"terminal FUNCTION workload lost actual execution")
    if row["phase"] not in ("handler-fault","illegal-hcall"):
        require(native==row["receipt"]["native_instructions"],"receipt and terminal instruction counts disagree")
    return value


def module_load_metrics(result, *, legacy=False):
    """Independent loader trials, separate from profile activation and tx time."""
    if legacy and "module_load" not in result:
        return {"module_load_ns":None, "module_load_cached_ns":None,
            "module_load_scope":"legacy evidence: independent loader was not measured"}
    value=result.get("module_load",{})
    require(value.get("schema")=="txplane.e05.function.module-load.v1" and
        value.get("boundary") == "execution_code::load","missing independent FUNCTION loader evidence")
    artifact=bytes.fromhex(result["admissions"][0]["artifact_hex"])
    offset,length=struct.unpack_from("<II",artifact,28)
    require(value.get("artifact_sha256")==digest(artifact)==result["function_sha256"] and
        value.get("payload_sha256")==digest(artifact[offset:offset+length]),
        "loader measured a different FUNCTION artifact/payload")
    rows=value.get("samples",[])
    require([(r["iteration"],r["cache_state"]) for r in rows]==
        [(i,state) for i in range(3) for state in ("cold","warm")],"incomplete loader cold/warm matrix")
    for row in rows:
        require(type(row["elapsed_ns"]) is int and row["elapsed_ns"]>0,
            "invalid independent module loader duration")
        require(row["module_links"]==1 and type(row["image_bytes"]) is int and row["image_bytes"]>0
            and type(row["entry"]) is int and 0<=row["entry"]<row["image_bytes"]
            and len(bytes.fromhex(row["image_sha256"]))==32,"invalid module loader/cache evidence")
    require(len({(r["image_sha256"],r["image_bytes"],r["entry"]) for r in rows})==1,
        "cold/warm loader materialized different FUNCTION images")
    return {"module_load_ns":sorted(r["elapsed_ns"] for r in rows if r["cache_state"]=="cold")[1],
        "module_load_cached_ns":sorted(r["elapsed_ns"] for r in rows if r["cache_state"]=="warm")[1],
        "module_load_scope":"median of 3 isolated production-loader trials per seed; cold=fresh ModuleCodeCache, warm=same cache; includes payload hash/lookup and cold ELF parse/materialize/scan; OS caches not flushed; excludes activation and transaction execution"}


def validate(request, result, *, legacy=False):
    require(request.get("schema")=="txplane.authorization.request.v1" and request.get("samples")==2
        and request["scenario"]["kind"]=="e05-function","wrong FUNCTION request schema/case/denominator")
    require(result.get("workload")=="e05-function" and result.get("terminal_status")=="completed", "wrong/incomplete FUNCTION result")
    require(result.get("backend")=="TxPlaneRv32" and result.get("fallback_count")==0, "wrong backend/fallback")
    require(result.get("execution_request")==request["execution"],"execution identity mismatch")
    require(result.get("request_sha256")==digest((json.dumps(request,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode()),"request bytes changed")
    require(result["kernel_sha256"]==request["kernel"]["sha256"] and result["business_sha256"]==request["scenario"]["business"]["sha256"]
        and result["function_sha256"]==request["scenario"]["function"]["sha256"],"artifact identity mismatch")
    require(result["activation_height"]==10 and result["governance_height"]==1,"activation timeline changed")
    proposals(result,legacy=legacy)
    denied=result["ordinary_deployment"]
    require(denied["configuration_before"]==denied["configuration_after"],"ordinary deployment changed config")
    state(denied["configuration_before"],height=1,governed=False)
    deploy=ReceiptReader(bytes.fromhex(denied["transaction_hex"]))
    require(deploy.take(33)==b"TXPL"+struct.pack(">HQQQBBB",8,90002,42,8_000_000,0,2,3)
        and digest(deploy.blob())==request["scenario"]["bpa"]["sha256"],"ordinary deployment did not use fixed governance guest")
    require(deploy.number(8)==3000 and denied["receipt"]["transaction_id"]==90002,"ordinary deployment identity changed")
    require(deploy.take(59)==struct.pack(">HBIII",1,1,0,0xffffffff,0xffffffff)+bytes(44)
        and deploy.offset==len(deploy.data),"ordinary deployment manifest changed")
    require(canonical_receipt(denied["receipt"])["status"]=="Rejected" and denied["receipt"]["raw_status"]=="Rejected(InvalidManifest)","ordinary deployment escaped domain-bound config ownership")
    require([a["variant"] for a in result["admissions"]]==["valid","incompatible","over-limit"],"missing module admission matrix")
    original=None
    for index, admission in enumerate(result["admissions"]):
        raw=bytes.fromhex(admission["artifact_hex"])
        require(len(raw)>=164 and raw[:4]==b"TXAR","invalid FUNCTION artifact")
        header=struct.unpack_from("<10I",raw)
        metadata=struct.unpack_from("<14I",raw,40)
        require(header[1:4]==(1,1,40) and header[4]==len(raw) and header[5]==40
            and header[7]+header[8]==len(raw),"FUNCTION TXAR header changed")
        expected=(2,32+index,3,0,0x10007,KCALL_REQUIREMENT,0x10002,0,0x20000 if index==1 else 0x10005,
            0xffffffff,0,1<<20 if index==2 else 1024,1,0)
        require(metadata==expected,"FUNCTION ABI/identity/stack boundary changed")
        if index==0:
            original=raw
            require(digest(raw)==request["scenario"]["function"]["sha256"],"executed FUNCTION differs from source-built artifact")
        expected_artifact=bytearray(original)
        for word,value in ((1,32+index),(8,0x20000 if index==1 else 0x10005),(11,1<<20 if index==2 else 1024)):
            struct.pack_into("<I",expected_artifact,40+4*word,value)
        require(raw==expected_artifact,"negative module altered bytes outside the specified metadata variable")
        require(admission["status"]==("Rejected" if index==2 else "Accepted"),"wrong module admission outcome")
        require((admission["error"] is None)==(index!=2),"module admission error mismatch")
    require("module proof: Limit" in result["admissions"][2]["error"],"over-limit module bypassed static proof")
    rows=result["transactions"]; replay=result["replay"]
    require([r["phase"] for r in rows]==PHASES and [r["phase"] for r in replay]==PHASES,"missing/reordered matrix or replay")
    require([a["height"] for a in result["activations"]]==[10],"activation barrier missing")
    for row,repeated in zip(rows,replay):
        phase=row["phase"]
        for current in (row,repeated):
            receipt=current["receipt"]
            require(type(current["service_ns"]) is int and current["service_ns"]>=0 and
                current["service_end_ns"]-current["service_start_ns"]==current["service_ns"],"invalid transaction clock interval")
            decoded=canonical_receipt(receipt)
            height,version=transaction_identity(current,decoded)
            require(decoded['receipt_version']==2 and decoded['event_artifact_ids']==
                    [phase_inputs(phase)[4]]*len(decoded['events']), 'event emitter artifact differs from fixed phase')
            require(receipt["native_instructions"]>0 or sum(current.get("instruction_classes") or [])>0,"host-only rejection is not guest evidence")
            require(receipt["status"]==("Committed" if phase in COMMITTED else "Rejected"),f"wrong outcome: {phase}")
            if phase in ERRORS:
                failure=receipt["failure"] or {}
                require((decoded["rejection_code"],failure.get("kind"),failure.get("error_code"))==ERRORS[phase],f"wrong failure boundary: {phase}")
            require(receipt["cross_domain_calls"]==0,"FUNCTION experiment enabled callbacks")
            gas_accounting(current,decoded)
            before=state(current["configuration_before"],height=height,governed=bool(version))
            after=state(current["configuration_after"],height=height,governed=bool(version) or phase=="governance-function")
            require(current["kernel_sha256"]==result["kernel_sha256"],"Kernel changed")
            require(not receipt["created_objects"] and not receipt["deleted_objects"],"partial object effects")
            if phase=="governance-function":
                require(receipt["changed_objects"]==[91] and len(receipt["events_hex"])==1,"governance must write real config/event")
                require(before["root_sha256"]!=after["root_sha256"] and before["active_config_sha256"]==after["active_config_sha256"],"governance violated frozen block")
            else:
                require(before==after and not receipt["changed_objects"],"probe mutated configuration/state")
            expected_active=int(height==10)
            require(before["active_function_count"]==expected_active and after["active_function_count"]==expected_active,"premature/missing function activation")
            terminal=terminal_workload(current,legacy=legacy)
            if phase in ("handler-fault","illegal-hcall") and terminal is None:
                calls=[]
            else:
                calls=function_calls(phase,receipt,terminal)
            if phase in ("new-before","new-scheduled"):
                require(receipt["failure"] and receipt["failure"]["kind"]=="UserTrap" and
                    receipt["failure"]["error_code"]==(-1001 & 0xffffffff) and not calls,"preactivation selector did not fail closed")
            if phase.startswith("old-"):
                require(receipt["returned_hex"]=="07000000" and not calls,"old guest result changed")
            if phase=="new-active":
                caches=[t for t in receipt["trace"] if t.startswith("txplane-suite4-cache-v1;")]
                require(len(caches)==1 and receipt["cache"]=={k:int(v) for k,v in (p.split("=",1) for p in caches[0].split(";")[1:])},"first-call cache timings disagree with canonical receipt")
                require(receipt["returned_hex"]=="01000000" and len(calls)==1,"guest did not consume typed result")
            if phase in ("handler-fault","illegal-hcall"):
                require(receipt["failure"] is None,"KernelFault was normalized into a guest policy error")
                require(receipt["raw_status"]=="Rejected(VmExecutionFailed)","fault was disguised as policy denial")
            if phase=="gas-exhaustion":
                require(current["vm_terminations"][0]["class"]=="OutOfGas" and current["vm_terminations"][0]["gas_left"]==0,"FUNCTION Gas did not exhaust in VM")
                require(receipt["raw_status"]=="Rejected(ResourceExhausted)" and len(calls)==1 and
                    calls[0]["module_id"]==32 and calls[0]["status"] is None,"Gas depletion did not occur in actual FUNCTION execution")
        for field in ("transaction_hex","transaction_sha256","semantic_sha256","gas_before","gas_after","configuration_before","configuration_after"):
            require(row[field]==repeated[field],f"historical replay drift: {phase}/{field}")
        require(semantics(row)==semantics(repeated),f"historical state/error/Gas/Fee/event drift: {phase}")
    by={row["phase"]:row for row in rows}
    for side in (rows,replay):
        funded={"version":0,"balance":(1<<64)-1}
        for row in side:
            require(row["gas_before"]==funded,"probe did not restore the fixed gas prestate")
            if row["phase"]=="governance-function": funded=row["gas_after"]
    require(len({by[p]["transaction_sha256"] for p in ("new-scheduled","new-active")})==1,"activation changed business transaction bytes")
    require(len({by[p]["transaction_sha256"] for p in ("old-scheduled","old-active")})==1,"activation changed old transaction bytes")
    for left,right in (("new-scheduled","new-active"),("old-scheduled","old-active")):
        require(by[left]["gas_before"]==by[right]["gas_before"] and
            by[left]["configuration_before"]["root_sha256"]==by[right]["configuration_before"]["root_sha256"],"paired activation changed prestate")
    return {"typed_result":1,"activation_height":10,"ordinary_deployment_permission":"rejected-initial-private-config-binding",
        "over_limit_boundary":"static-admission-rejected; governance-cannot-activate-unregistered-artifact","matrix_rows":len(rows),"historical_replay_rows":len(replay),
        "receipt_native_instructions":sum(r["receipt"]["native_instructions"] for r in rows),
        "first_call_ns":by["new-active"]["service_ns"],
        "first_call_cache":by["new-active"]["receipt"]["cache"],
        **module_load_metrics(result,legacy=legacy),
        "timing_scope":"module_load_ns isolates the production ELF loader; first_call_ns is whole transaction service; activation prepare/switch includes profile construction/validation; cache parse/prelink is domain/VM setup",
        "activation":result["activations"][0],
        "cost_schedule_ref":dict(zip(("artifact_id","artifact_version"),[int.from_bytes(bytes.fromhex(
            by["new-active"]["configuration_after"]["active_config_hex"])[offset:offset+8],"little") for offset in (52,60)]))}


def verify(output):
    output=Path(output)
    plan=json.loads((output/"plan.json").read_text())
    require(plan["schema"]=="txplane.e05.function.plan.v1" and plan["phases"]==PHASES,"wrong FUNCTION plan")
    require(plan["seeds"] and len(set(plan["seeds"]))==len(plan["seeds"]),"missing/duplicate seeds")
    require(plan["seeds"]==([0,1,2] if plan["profile"]=="paper" else [0]),"seed matrix changed")
    require(plan["profile"] in ("quick","debug","paper"),"unsupported profile")
    structure=validate_structure(json.loads((output/"structural.json").read_text()))
    checks=[]
    for seed in plan["seeds"]:
        folder=output/f"seed-{seed}"
        attempt=json.loads((folder/"attempt.json").read_text())
        require(attempt["exit_code"]==0 and attempt["outcome"]=="finished","incomplete producer")
        request=json.loads((folder/"request.json").read_text()); result=json.loads((folder/"result.json").read_text())
        require(request["execution"]==execution(f"E05-EVOL-FUNC:{seed}"),"FUNCTION seed execution identity changed")
        require(Path(request["kernel"]["path"]).name=="kernel.elf" and all(
            Path(request["scenario"][key]["path"]).name==name for key,name in
            (("bpa","governance.bpa"),("business","function-business.bpa"),("function","function.txar"))),
            "FUNCTION request selected a different source-built artifact")
        require(result["driver_sha256"]==plan["driver_sha256"],"driver changed")
        checks.append({"seed":seed,**validate(request,result)})
    return {"status":"PASS","case_id":"E05-EVOL-FUNC","seeds":plan["seeds"],"sample_count":len(checks)*len(PHASES),
        "checks":checks,"structure":structure,"limitations":LIMITATIONS}


BOUNDARIES = {
    "decoder": "vm/riscv32_vm/src/core/predecode.rs",
    "interpreter": "vm/riscv32_vm/src/core/instruction_executor.rs",
    "host-handler": "vm/riscv32_vm/src/core/ecall.rs",
    "ordinary-hcall-abi": "common/txplane_abi/src/protocol/stable_v1/records/hcall/mod.rs",
    "kcall-abi": "common/txplane_abi/src/protocol/stable_v1/records/kcall/mod.rs",
    "instruction-gas": "vm/riscv32_vm/src/core/gas.rs",
    "call-gate": "vm/riscv32_vm/src/core/call_gate.rs",
}
LOC_SOURCES = {
    "function-module": "contract-examples/txplane_t8_function_kcall/modules/merkle_verify/src/lib.rs",
    "governance-guest": "contract-examples/txplane_t8_governance/modules/kernel_governance/src/lib.rs",
    "kernel-dispatch": "kernel/src/kcall/table.rs",
    "user-guest": "contract-examples/txplane_t8_governance/modules/function_kcall_acceptance/src/lib.rs",
    "security-module": "sdk-and-tools/security-modules/argument_constraint_guard.S",
    "security-abi-include": "sdk-and-tools/security-modules/security_hook_v4_asm.inc",
    "security-dispatch": "kernel/src/security_provider.rs",
    "function-dispatch": "kernel/src/bound_function_entries.rs",
    "governance-driver": "chain/txplane-chain/src/workloads/authorization/governance.rs",
    "function-driver": "chain/txplane-chain/src/workloads/authorization/e05_function.rs",
    "security-driver": "chain/txplane-chain/src/workloads/authorization/e05_security.rs",
}

COUNTERFACTUALS = [
    dict(variant="profile-append", implementation="executed",
         release_coupling="module plus governance/config activation; existing extension infrastructure required",
         development_diff_loc=None, cost_ns=None),
    dict(variant="new-opcode", implementation="structural-only",
         release_coupling="instruction encoding, decoder/interpreter, metering/call site and node release",
         cost_ns=None, loc=None),
    dict(variant="native-hcall", implementation="structural-only",
         release_coupling="ABI registration, host handler, argument/result, privilege/metering and node release",
         cost_ns=None, loc=None),
]


def structural_snapshot(root, build=None):
    root = Path(root)
    baseline=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    rows=[]
    for category,name in (BOUNDARIES | LOC_SOURCES).items():
        before=subprocess.check_output(["git","-C",str(root),"show",f"{baseline}:{name}"])
        after=(root/name).read_bytes()
        rows.append(dict(category=category,path=name,baseline_hex=before.hex(),current_hex=after.hex(),
            baseline_sha256=digest(before),current_sha256=digest(after),
            baseline_lines=len(before.splitlines()),current_lines=len(after.splitlines())))
    return dict(schema="txplane.e05.function.structural.v2",baseline_commit=baseline,
        comparison_scope="HEAD versus executed working tree; not a feature-development diff",
        line_count_scope="physical source lines including comments/blanks/probes; not SLOC or changed LOC",
        sources=rows,artifacts=({name:dict(bytes=(build/name).stat().st_size,sha256=digest((build/name).read_bytes()))
            for name in ("kernel.elf","function.txar","governance.bpa","function-business.bpa")}
            if build is not None else {}), counterfactuals=COUNTERFACTUALS)


def structural(root, output, build):
    write(output/"structural.json", structural_snapshot(root, build))


def validate_structure(value, *, require_artifacts=True):
    require(value["schema"]=="txplane.e05.function.structural.v2","missing structural comparison")
    rows=value["sources"]
    require(len(rows)==len(BOUNDARIES | LOC_SOURCES) and
            {r["category"]:r["path"] for r in rows}==BOUNDARIES | LOC_SOURCES,"structural source inventory drift")
    for row in rows:
        for side in ("baseline","current"):
            data=bytes.fromhex(row[side+"_hex"])
            require(digest(data)==row[side+"_sha256"] and len(data.splitlines())==row[side+"_lines"],"structural source digest/LOC mismatch")
        if row["category"] in BOUNDARIES:
            require(row["baseline_sha256"]==row["current_sha256"],"FUNCTION extension changed ISA/HCALL boundary")
    require(value["counterfactuals"]==COUNTERFACTUALS,"changed structural alternative or invented measurement")
    require(value["comparison_scope"]=="HEAD versus executed working tree; not a feature-development diff" and
            value["line_count_scope"]=="physical source lines including comments/blanks/probes; not SLOC or changed LOC",
            "structural comparison scope changed")
    require((not require_artifacts and not value["artifacts"]) or
            set(value["artifacts"])=={"kernel.elf","function.txar","governance.bpa","function-business.bpa"},
            "structural artifact inventory changed")
    require(all(v["bytes"]>0 for v in value["artifacts"].values()),"missing artifact size")
    return dict(execution_boundary_files_unchanged=True, development_diff_loc=None, module_sloc=None,
        comparison_scope=value["comparison_scope"], line_count_scope=value["line_count_scope"],
        physical_source_lines={r["category"]:r["current_lines"] for r in rows if r["category"] in LOC_SOURCES},
        artifact_bytes={k:v["bytes"] for k,v in value["artifacts"].items()},
        counterfactual_scope="structural-only; runtime costs and implementation LOC unmeasured")


def tamper_check(output):
    folder=Path(output)/"seed-0"
    request=json.loads((folder/"request.json").read_text())
    result=json.loads((folder/"result.json").read_text())
    validate(request,result)
    def locate(value,phase): return next(r for r in value["transactions"] if r["phase"]==phase)
    def tamper_request(value):
        receipt=locate(value,"new-active")["receipt"]
        line=next(t for t in receipt["trace"] if t.startswith("txplane-workload-observation-v1;"))
        original=observation(receipt)["function_invocations"]["calls"][0]["request_hex"]
        changed=line.replace(original,"00"+original[2:],1)
        receipt["trace"]=[changed if t==line else t for t in receipt["trace"]]
        raw=bytes.fromhex(receipt["canonical_receipt_hex"])
        require(raw.count(line.encode())==1,"ambiguous canonical observation")
        receipt["canonical_receipt_hex"]=raw.replace(line.encode(),changed.encode()).hex()
    def tamper_debit(value):
        for side in ("transactions","replay"):
            row=next(r for r in value[side] if r["phase"]=="new-active")
            row["gas_after"]["balance"]-=1
    def tamper_emitter(value):
        receipt=locate(value,'governance-function')['receipt']
        receipt['canonical_receipt_hex']=receipt['canonical_receipt_hex'][:-16]+'00'*8
    mutations={
        "event-emitter-artifact":tamper_emitter,
        "paired-gas-debit":tamper_debit,
        "typed-request":tamper_request,
        "missing-phase":lambda v:v["transactions"].pop(),
        "typed-result":lambda v:locate(v,"new-active")["receipt"].update(returned_hex="00000000"),
        "gas":lambda v:locate(v,"new-active")["receipt"].update(gas_consumed=0),
        "replay":lambda v:v["replay"][0].update(transaction_sha256="0"*64),
        "activation":lambda v:locate(v,"new-active")["configuration_before"].update(active_function_count=0),
        "early-allow":lambda v:locate(v,"new-before")["receipt"].update(status="Committed"),
    }
    for name,change in mutations.items():
        value=copy.deepcopy(result);change(value)
        try: validate(request,value)
        except (ValueError,KeyError,IndexError): continue
        raise ValueError("oracle accepted tamper: "+name)
    structure=json.loads((Path(output)/"structural.json").read_text())
    structure["artifacts"]={}
    try: validate_structure(structure)
    except ValueError: pass
    else: raise ValueError("oracle accepted empty structural artifacts")
    from unittest.mock import patch
    read_text=Path.read_text
    wrong_request=copy.deepcopy(request);wrong_request["execution"]=execution("E05-EVOL-FUNC:999")
    def aliased_seed(path,*args,**kwargs):
        return json.dumps(wrong_request) if path==folder/"request.json" else read_text(path,*args,**kwargs)
    with patch.object(Path,"read_text",aliased_seed):
        try: verify(output)
        except ValueError as error: require(str(error)=="FUNCTION seed execution identity changed","unexpected alias failure")
        else: raise ValueError("oracle accepted aliased seed")
    return {"status":"PASS","rejected_mutations":[*mutations,"empty-artifacts","seed-alias"]}
