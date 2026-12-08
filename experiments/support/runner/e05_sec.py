"""E05-EVOL-SEC production execution and independent offline monotonicity oracle."""
from security_observation import legacy_security_calls

import hashlib
import json
import copy
from pathlib import Path
import re
import shutil
import struct
import tempfile

from domain_oracle import ReceiptReader, canonical_receipt
from e05_config import KCALL_REQUIREMENT, TABLES, require, state
from execution_protocol import execution_environment, execution_request
from process_budget import run as supervised

VARIANTS = {"range":"argument_constraint_fib", "invalid-decision":"invalid_decision",
            "invalid-error":"invalid_error_code", "stack":"stack_overflow", "gas":"gas_loop"}
LIMITATIONS = ["Only the CALL_ENTER binding is added; no replacement, deactivation, dynamic members, or any kind of hot upgrades are proposed",
              "Stack out-of-bounds will result in a static admission rejection, and no attempt will be made to bypass the admission to create a runtime stack failure",
              "Software-MMU semantic evidence; does not provide throughput, tail delay, malicious module security, or parallel combination conclusions"]


def sha(data): return hashlib.sha256(data).hexdigest()
def encoded(value): return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()+b"\n"
def write(path,value): Path(path).write_bytes(encoded(value))
def read(path): return json.loads(Path(path).read_bytes())
def artifact(path): return {"path":str(path),"sha256":sha(Path(path).read_bytes())}


def run(root, output, profile="quick", seeds=(0,), build_directory=None):
    root,output=Path(root).resolve(),Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    if build_directory is None:
        from e05_build import prepare
        build_directory=prepare(root,output/"build")
    build=Path(build_directory)
    require(profile in ("quick","debug","paper") and tuple(seeds)==((0,1,2) if profile=="paper" else (0,)),
            "unsupported E05 SEC profile/seed denominator")
    entries=[]
    for seed in seeds:
        for variant,name in VARIANTS.items():
            identity=f"e05-sec-{seed}-{variant}"
            execution=execution_request(identity)
            execution["configuration"]["state_readbacks"]="authorization-oracles-outside-service"
            request={"schema":"txplane.authorization.request.v1","execution":execution,"samples":2,
                "kernel":artifact(build/"kernel.elf"),"scenario":{"kind":"e05-security","variant":variant,
                "bpa":artifact(build/"governance.bpa"),"business":artifact(build/"fib.bpa"),
                "security":artifact(build/("sec-"+name+".elf"))}}
            request_path=output/(identity+".request.json")
            result_path=output/(identity+".raw.json")
            write(request_path,request)
            with (output/(identity+".stdout")).open("w") as out,(output/(identity+".stderr")).open("w") as err:
                code,_,outcome=supervised([str(build/"driver"),"--authorization-sequence",str(request_path),str(result_path)],
                    cwd=root,env=execution_environment(),stdout=out,stderr=err,timeout=1800)
            entries.append({"seed":seed,"variant":variant,"request":request_path.name,"result":result_path.name,
                "exit_code":code,"outcome":outcome})
            write(output/"index.json",{"schema":"txplane.e05.security.v1","profile":profile,"seeds":list(seeds),
                "driver_sha256":sha((build/"driver").read_bytes()),"entries":entries})
    report=verify(output)
    write(output/"report.json",report)
    return report


def security_evidence(encoded_hex):
    raw=bytes.fromhex(encoded_hex)
    require(len(raw)==80,"missing complete Kernel SEV1 evidence")
    w=struct.unpack("<20I",raw)
    require(w[:3]==(0x31564553,1,80) and not w[3]&~63 and all(v<=w[4] for v in w[5:11]),
            "invalid Kernel SEV1 header/ordering")
    return {"flags":w[3],"call_ordinal":w[5],"publish_ordinal":w[6],"effect_ordinal":w[10],
            "calls":w[11],"denials":w[14],"context_digest":w[19]}


def module_artifact(result,request):
    raw=bytes.fromhex(result["artifact_hex"])
    require(len(raw)>=164,"short SECURITY TXAR")
    header=struct.unpack_from("<10I",raw)
    require(raw[:4]==b"TXAR" and header[1:4]==(1,1,40) and header[4]==len(raw)
        and header[5]==40 and header[6]>=124 and header[9]==0
        and header[7]>=header[5]+header[6] and header[7]+header[8]==len(raw),"invalid SECURITY TXAR header")
    metadata=struct.unpack_from("<14I",raw,40)
    require(metadata[0:4]==(2,2501,2,0) and metadata[4:9]==(0x10007,KCALL_REQUIREMENT,0x10002,0x10008,0x10005)
        and metadata[9:14]==(0xffffffff,1,512,2,0),"SECURITY identity, ABI, binding or stack changed")
    require(header[6:8]==(156,196) and struct.unpack_from("<3I",raw,96)==(176,1,16)
        and struct.unpack_from("<4I",raw,176)==(0,0,0,0)
        and not any(raw[156:176]),"SECURITY export/entry/gas/reserved metadata changed")
    require(struct.unpack_from("<3I",raw,40+68)==(0,0,0)
        and struct.unpack_from("<3I",raw,40+80)==(0,0,0)
        and struct.unpack_from("<3I",raw,40+104)==(0,0,0),"SECURITY added FUNCTION/HCALL/config privileges")
    error_offset,error_count,error_size=struct.unpack_from("<3I",raw,40+92)
    require((error_count,error_size)==(1,4) and error_offset+4<=header[7]
        and struct.unpack_from("<I",raw,error_offset)==(1,),"SECURITY declared error catalog changed")
    elf=raw[header[7]:]
    require(elf[:4]==b"\x7fELF" and sha(elf)==request["scenario"]["security"]["sha256"],
            "SECURITY TXAR does not contain frozen source-built ELF")
    require(struct.unpack_from("<I",elf,24)==(0,),"SECURITY ELF entry differs from admitted export")
    return {"txar_sha256":sha(raw),"artifact_bytes":len(raw),"elf_sha256":sha(elf),"elf_bytes":len(elf),
        "abi_requirement":list(metadata[4:9]),"stack_budget":metadata[11]}


def receipt(row):
    require(sha(bytes.fromhex(row["transaction_hex"]))==row["transaction_sha256"],"transaction bytes drift")
    r=canonical_receipt(row["receipt"])
    before,after=row["gas_before"],row["gas_after"]
    if r["fee"] is None:
        require(r["status"]=="Rejected" and r["rejection_code"]==11 and before==after
            and any("KernelFault" in line and "MODULE_BAD_RETURN" in line for line in r["trace"]),
            "fee-free rejection must be a trusted bad-return fault with unchanged gas object")
    else:
        require(r["fee"]["object_id"]==90 and r["fee"]["gas_used"]==r["fee"]["amount"]==r["gas_consumed"],"fee conservation")
        require(before["balance"]-after["balance"]==r["fee"]["amount"]
            and after["version"]==before["version"]+1,"actual gas object debit/version mismatch")
    require(not r["created_objects"] and not r["deleted_objects"],"unexpected object creation/deletion")
    terms=row.get("vm_terminations")
    if terms is not None:
        require(len(terms)==1,"missing/duplicate authoritative VM termination")
        term=terms[0]
        match=re.fullmatch(r'VmExitStatus \{ class: (\w+), detail: .* \}',term["status"])
        require(match is not None and type(term["gas_remaining"]) is int
            and 0<=term["gas_remaining"]<=8_000_000,"invalid VM termination/gas balance")
        expected="KernelFault" if r["fee"] is None else "Completed" if r["status"]=="Committed" else (
            "OutOfGas" if r["rejection_code"]==14 else "UserError")
        require(match[1]==expected,"receipt/authoritative VM termination mismatch")
        if r["fee"] is not None:
            require(r["gas_consumed"]==8_000_000-term["gas_remaining"],
                    "receipt Gas/Fee differs from authoritative VM gas balance")
        else:
            require(r["gas_consumed"]==r["native_instructions"]==0 and term["gas_remaining"]<8_000_000
                and "MODULE_BAD_RETURN" in term["status"],"trusted fault lost actual VM execution/settlement boundary")
    return r


def profile_bytes(governed):
    """Independent complete KDC2 image, including the empty Core service table."""
    raw=bytearray(8192)
    struct.pack_into("<9I",raw,0,int.from_bytes(b"KDC2","little"),2,256,len(raw),0,1+governed,0,2,0)
    struct.pack_into("<8Q",raw,36,1,1,92,0,93,0,94,0)
    tables=((256,8,16,()),(384,32,72,((10,0,0,0,0,0,0,0,0,0,0,0,0,1,0,1,0,1),)),
        (2688,16,24,()),(3072,32,8,()),(3328,32,12,()),
        (3712,16,20,((80,0,1,0,0),)),(4032,32,12,((1,0,0),)),(4416,64,12,((1,1,0),)),
        (5184,16,8,()))
    for index,(offset,capacity,size,rows) in enumerate(tables):
        rows=rows if governed else ()
        struct.pack_into("<4I",raw,100+16*index,offset,len(rows),capacity,size)
        for n,row in enumerate(rows):struct.pack_into("<"+"I"*len(row),raw,offset+n*size,*row)
    return bytes(raw)


PROFILES=(profile_bytes(False).hex(),profile_bytes(True).hex())


def configuration(value, height, initial, final, governed, profile_governed):
    """Bind every root and block-frozen profile to the same fixed GOV4 history."""
    root,active=state(value)
    require(value["height"]==height and value["config_object_version"]==1+int(governed),
            "configuration height/object version differs from fixed governance history")
    require(value["root_hex"]==PROFILES[int(governed)]
        and value["active_config_hex"]==PROFILES[int(profile_governed)],
        "transaction root/profile differs from the governed artifact and activation history")
    require(value["security_module_count"]==value["system_hook_count"]==int(governed),
            "reported config table counts differ from independent history")
    require(active["active_security_modules"]==([(80,0,1,0,0)] if height==10 else [])
        and active["active_system_hooks"]==([(1,0,0)] if height==10 else []),
        "active artifact/binding differs from exact activation height")
    return root,active


def workload_observation(row):
    traces=canonical_receipt(row["receipt"])["trace"]
    prefix="txplane-workload-observation-v1;"
    observations=[json.loads(t[len(prefix):]) for t in traces if t.startswith(prefix)]
    require(len(observations)<=1,"duplicate VM workload observation")
    return observations[0] if observations else None


def execution_evidence(row, legacy=False):
    r=receipt(row)
    if legacy:
        return {"vm_gas_consumed":8_000_000-row["vm_terminations"][0]["gas_remaining"]
                if "vm_terminations" in row else None,"charged_instructions":None}
    require("vm_terminations" in row,"missing authoritative VM termination")
    snapshots=row["vm_terminal_workloads"]
    require(len(snapshots)==1 and snapshots[0]["schema"]=="txplane.vm-terminal-workload.v1",
            "missing/duplicate VM terminal workload snapshot")
    snapshot=snapshots[0]
    meter=row["vm_meter"]
    classes=meter["instruction_classes"]
    require(meter["transaction_id"]==r["transaction_id"] and len(classes)==3
        and all(type(n) is int and n>=0 for n in classes) and sum(classes)>0,
        "missing actual charged VM instruction classes")
    spent=8_000_000-row["vm_terminations"][0]["gas_remaining"]
    instruction_cost=sum(n*p for n,p in zip(classes,(1,3,4)))
    priced=instruction_cost
    for call,input_bytes,output_bytes,paid in meter["hcall_charges"]:
        require(all(type(n) is int and n>=0 for n in (call,input_bytes,output_bytes)) and type(paid) is bool,
                "malformed actual HCALL charge")
        if call==0x84000003:
            require(input_bytes%4==0,"invalid EFFECT_OBSERVE argument size")
            objects=input_bytes//4; cost=64+objects*8+((objects+7)//8)*4
        else:
            base={0x80:64,0x81:128,0x82:256,0x83:512,0x84:256}.get(call>>24)
            require(base is not None,"unknown HCALL tariff")
            cost=base+(input_bytes+3)//4+(output_bytes+3)//4
        if paid: priced+=cost
    if r["fee"] is None:
        require(priced==spent and not meter["instruction_charge_failed"],
                "bad-return actual instruction/HCALL cost differs from authoritative VM balance")
        require(snapshot["native_instructions"]>0,"bad-return lost executed instruction count")
    else:
        require(snapshot["native_instructions"]==r["native_instructions"],
                "receipt instructions differ from actual VM terminal metrics")
    if r["rejection_code"]==14:
        require(meter["instruction_charge_failed"] and meter["failed_instruction"] is not None,
                "module spin lacked a failed instruction charge")
    return {"vm_gas_consumed":spent,"charged_instructions":sum(classes),
            "instruction_gas":instruction_cost,"vm_native_instructions":snapshot["native_instructions"]}


def security_calls(row, value, active, variant, legacy=False):
    """Decode the actual module carriers, independently of producer outcome labels."""
    observation=workload_observation(row)
    if not legacy:
        snapshots=row["vm_terminal_workloads"]
        require(len(snapshots)==1,"missing/duplicate terminal SECURITY evidence")
        invocations=copy.deepcopy(snapshots[0]["security_invocations"])
        for call in invocations["calls"]:
            require(call.pop("candidate_present") is False,"unexpected effect candidate in CALL_ENTER")
            call["candidate"]=None
        if observation is not None:
            require(invocations==observation["security_invocations"],"terminal and canonical SECURITY observations differ")
    elif observation is None:
        require(active and variant in ("invalid-decision","invalid-error"),
                "missing actual SECURITY invocation observation")
        return  # Legacy raw omitted this projection at the trusted-fault return.
    else: invocations=observation["security_invocations"]
    calls=legacy_security_calls(invocations)
    require(len(calls)==int(active),"actual SECURITY invocation count differs from frozen binding")
    if not active: return
    call=calls[0]
    require(call["module_id"]==2501 and call["entry_pc"]==call["image_start"]==0xfd012000
        and call["config_hex"]=="" and call["config_byte_reads"]==[] and call["candidate"] is None,
        "actual SECURITY module identity/config/entry differs from admitted artifact")
    blob=bytes.fromhex(call["input_hex"])
    args=b"fib\0fib_boot_with_params\0"+struct.pack("<I",value)
    require(len(blob)==108+len(args),"actual CALL_ENTER input length differs")
    header=struct.unpack_from("<11I",blob)
    payload=struct.unpack_from("<16I",blob,44)
    require(header[:6]==(1,1,0,0xffffffff,44,64) and header[7:]==(0,0,len(blob),0)
        and 0xfc000000<=header[6]<0xfd000000 and header[6]%4==0,
        "actual CALL_ENTER event/binding/frame/config header differs")
    # The selected scalar entry is the first lazily materialized compact ABI:
    # offset 4 in the private arena, 24-byte header plus parameter/return words.
    require(payload==(0xffffffff,0,0xffffffff,0,2,1,4,32,108,len(args),0,0,0,0,1,36)
        and blob[108:]==args,"actual CALL_ENTER caller/domain/entry/arguments/grants differ")
    output={"range":struct.pack("<II",1,0) if value<=20 else struct.pack("<II",2,1),
            "invalid-decision":struct.pack("<II",2,0),"invalid-error":struct.pack("<II",2,65535),
            "gas":None}[variant]
    require(call["abi_status"]==(None if variant=="gas" else 0)
        and call["output_hex"]==(None if output is None else output.hex()),
        "actual SECURITY output differs from independent module policy")


def transaction_wire(row,contract,arguments,objects=()):
    """Independent TXPL v8 encoder for the fixed E05 invoke envelope."""
    return (b"TXPL"+struct.pack(">HQQQBQIQBQII",8,row["receipt"]["transaction_id"],42,8_000_000,
        1,90,1,row["gas_before"]["version"],1,contract,0,len(arguments))+arguments
        +struct.pack(">I",len(objects))+b"".join(struct.pack(">QQB",id,version,1) for id,version in objects)).hex()


def check_business(row, value, active, variant):
    r=receipt(row)
    require(row["transaction_hex"]==transaction_wire(row,2000,b"fib\0fib_boot_with_params\0"+struct.pack("<I",value)),
            "business transaction changed caller, input, budget, dependencies or exposed a hook-disable field")
    allow=value<=47 and (not active or variant=="range" and value<=20)
    require((r["status"]=="Committed")==allow,"allow set differs from independent intersection")
    require(not r["changed_objects"],"business changed configuration/object state")
    if allow:
        a,b=0,1
        for _ in range(value): a,b=b,a+b
        returned=a.to_bytes(4,"little").hex()
        trace=[line for line in r["trace"] if line.startswith("txplane-suite4-result-v1;")]
        require(len(trace)==1 and ";returned="+returned in trace[0]
            and row["receipt"]["returned_hex"]==returned,"guest typed result differs from Fibonacci oracle")
        require(r["native_instructions"]>0 and r["events_hex"],"guest did not produce real output")
    else:
        require(not r["events_hex"] and not r["events"],"rejected execution published a partial event")
        if active and variant in ("invalid-decision","invalid-error"):
            require(r["failure"] is None and r["rejection_code"]==11
                and any("KernelFault" in line and "MODULE_BAD_RETURN" in line for line in r["trace"]),
                "bad module result was not a KernelFault")
        elif active and variant=="gas":
            require(r["rejection_code"]==14 and r["gas_consumed"]==8_000_000,
                    "module loop did not exhaust the real gas meter")
        elif active:
            require(r["failure"] and r["failure"]["kind"]=="SemanticError"
                    and r["failure"]["error_code"]==1,"policy DENY source/code mismatch")
        else:
            require(r["failure"] and r["failure"]["kind"]=="UserPanic"
                    and r["failure"]["error_code"]==0xF010,"baseline DENY source/code mismatch")
    return allow


def validate(request,result,*,legacy=False):
    variant=request["scenario"]["variant"]
    require(legacy or result.get("security_evidence_version")==2,
            "SEC raw lacks required terminal instruction/module evidence version 2")
    legacy=legacy and result.get("security_evidence_version")!=2
    require(result.get("schema")=="txplane.measurement.sequence.v2" and result.get("workload")=="e05-security" and result.get("variant")==variant
        and result.get("terminal_status")=="completed" and result.get("backend")=="TxPlaneRv32"
        and result.get("fallback_count")==0,"incomplete/nonproduction E05 security result")
    require(result.get("request_sha256")==sha(encoded(request)) and result.get("execution_request")==request["execution"],
            "request identity mismatch")
    require(result.get("configuration")==request["execution"]["configuration"],"execution configuration mismatch")
    module=module_artifact(result,request)
    if variant=="stack":
        admission=result["admission"]
        require(admission["status"]=="Rejected" and admission["snapshot_unchanged"] is True
            and "DeploymentVerificationFailed" in admission["code"] and "module proof: Stack {" in admission["code"],
            "stack admission did not fail closed atomically")
        require(not result["transactions"] and not result["replay"],"rejected module was executed")
        return {"variant":variant,"status":"PASS","checks":1,"admission":"static-stack-rejection","module":module}
    require(result["admission"]["status"]=="Accepted","module did not enter governed activation")
    proposal=(b"GOV4"+struct.pack("<IIIQQQIIIIII",1,2,0,80,1,10,0,0,1,1,0,0)
        +struct.pack("<6I",1,0,0,1,1,0)).hex()
    require(result["proposal_hex"]==proposal,"governance proposal is not the frozen single binding append")
    values=[0,10,20,21,48] if variant=="range" else [10]
    phases=["before"]*len(values)+["unauthorized","governance"]+[
        "scheduled"]*len(values)+["active"]*len(values)
    rows=result["transactions"]
    require([r["phase"] for r in rows]==phases,"security phase denominator/order changed")
    require([r["input"] for r in rows]==values+[None,None]+values+values,
            "security business/governance input denominator changed")
    deployments=result["deployments"]
    require([d["role"] for d in deployments]==["governance","business","ordinary-governance-copy"],"deployment denominator changed")
    for deployment in deployments:
        r=canonical_receipt(deployment["receipt"])
        if deployment["role"]=="ordinary-governance-copy":
            require(r["rejection_code"]==18 and deployment["snapshot_unchanged"] is True
                    and r["trace"]==["deployer does not own the initially bound object"]
                    and not r["changed_objects"] and not r["events"],"ordinary actor acquired private config binding")
        else: require(r["status"]=="Committed","real guest was not deployed")
    initial,_=state(result["initial_configuration"])
    final,_=state(result["final_configuration"])
    expected={name:[] for name in TABLES}
    expected.update(scheduled_updates=[(10,0,0,0,0,0,0,0,0,0,0,0,0,1,0,1,0,1)],
        security_modules=[(80,0,1,0,0)],system_hooks=[(1,0,0)],error_codes=[(1,1,0)])
    require(initial["version"]==1 and final["version"]==2
        and all(not initial[name] and final[name]==expected[name] for name in TABLES)
        and all(config["base_kernel"]==(1,1) and config["trace_level"]==2 for config in (initial,final)),
        "governance history differs from exactly one fixed SECURITY artifact/binding append")
    first,last=result["initial_configuration"],result["final_configuration"]
    configuration(first,1,first,last,False,False)
    configuration(last,10,first,last,True,True)
    require([a["height"] for a in result["activations"]]==[9,10],"activation barrier sequence changed")
    for activation in result["activations"]:
        _,active=configuration(activation["configuration"],activation["height"],first,last,True,True)
        require(len(active["active_security_modules"])==int(activation["height"]==10),"frozen active binding differs")
        candidate=activation["candidate"]
        if activation["height"]==10:
            require(candidate and candidate["supported"] is True and len(candidate["active_revision_digest"])==64,
                    "real candidate activation observation missing")
    for index,row in enumerate(rows):
        require(row["receipt"]["transaction_id"]==index+1,"transaction sequence drift")
        height=10 if row["phase"]=="active" else 9 if row["phase"]=="scheduled" else 1
        require(row["height"]==row["configuration_before"]["height"]==row["configuration_after"]["height"]==height,
                "transaction moved outside frozen activation timeline")
        governed=row["phase"] in ("scheduled","active")
        before,_=configuration(row["configuration_before"],height,first,last,governed,governed)
        after,_=configuration(row["configuration_after"],height,first,last,
            governed or row["phase"]=="governance",governed)
        require(legacy or row["dependency_count"]==0,"unexpected E05 SEC dependency closure")
        decoded=canonical_receipt(row['receipt'])
        emitter=1000 if row['phase'] in ('governance','unauthorized') else 2000
        require(legacy or decoded['receipt_version']==2 and
                decoded['event_artifact_ids']==[emitter]*len(decoded['events']),
                'SEC event emitter artifact differs from fixed phase')
        execution_evidence(row,legacy)
        security_calls(row,row["input"],row["phase"]=="active",variant,legacy)
        if row["phase"] in ("governance","unauthorized"):
            r=receipt(row)
            require(row["transaction_hex"]==transaction_wire(row,1000,b"kernel_governance\0extend_security_module\0",
                [(80,1),(96 if row["phase"]=="unauthorized" else 95,0),(110,0)]),"governance canonical inputs changed")
            if row["phase"]=="governance":
                require(r["status"]=="Committed" and r["changed_objects"]==[91] and len(r["events_hex"])==1
                    and after["version"]==before["version"]+1,"GOV4 did not commit the single config update")
                require(r["events"]==[{"frame_id":0,"contract_handle":0,"event_type":8,
                    "topics_hex":b"t8.kernel-governance".hex(),
                    "payload_hex":struct.pack("<IQQI",2,10,80,2).hex()}],
                    "governance event does not certify the actual artifact/height/config version")
            else:
                require(r["status"]=="Rejected" and not r["changed_objects"] and not r["events"]
                    and before==after and r["native_instructions"]>0 and r["failure"]
                    and r["failure"]["kind"]=="UserPanic" and r["failure"]["error_code"]==0xA802,
                    "unauthorized actor changed config or failed for an unrelated reason")
        else:
            active=row["phase"]=="active"
            require(before==after,"business mutated config")
            require(len(after["active_security_modules"])==int(active),"binding activated at wrong height")
            check_business(row,row["input"],active,variant)
            records=row.get("kernel_security_evidence",[])
            require(len(records)==1,"real Kernel evidence missing/duplicated")
            evidence=security_evidence(records[0])
            if active and variant=="range":
                deny=row["input"]>20
                require(evidence["calls"]==1 and evidence["context_digest"]!=0,"missing bound CALL_ENTER context")
                require((evidence["denials"]>0)==deny,"Kernel allow/deny evidence disagrees")
                if deny: require(evidence["effect_ordinal"]==0 and evidence["publish_ordinal"]<evidence["call_ordinal"],
                                 "DENY published a View or staged effects")
    replay=result["replay"]
    require(len(replay)==len(rows),"historical replay denominator changed")
    fields=("status","rejection_code","failure","gas_consumed","native_instructions","fee","events_hex","events",
            "changed_objects","created_objects","deleted_objects","kcalls","hcalls","cross_domain_calls","copied_bytes","peak_memory_bytes")
    for before,scheduled in zip([r for r in rows if r["phase"]=="before"],
                                [r for r in rows if r["phase"]=="scheduled"]):
        a,b=receipt(before),receipt(scheduled)
        require(before["input"]==scheduled["input"] and all(a[k]==b[k] for k in fields)
            and before["receipt"]["returned_hex"]==scheduled["receipt"]["returned_hex"],
            "future scheduled module changed v1 result or cost before activation")
    for original,repeat in zip(rows,replay):
        require(repeat["phase"]=="replay" and repeat["original_phase"]==original["phase"],
                "historical replay phase identity differs")
        if not legacy:
            require(all(repeat[key]==original[key] for key in ("height","input","dependency_count")),
                    "historical replay height/input differs")
            require(all(repeat[key]==original[key] for key in
                ("vm_terminations","vm_terminal_workloads","vm_meter","kernel_security_evidence")),
                "historical replay actual VM/module evidence differs")
        require(repeat["transaction_hex"]==original["transaction_hex"]
            and repeat["gas_after"]==original["gas_after"]
            and repeat["gas_before"]==original["gas_before"]
            and repeat["configuration_before"]==original["configuration_before"]
            and repeat["configuration_after"]==original["configuration_after"],"historical replay input/state changed")
        a,b=receipt(original),receipt(repeat)
        execution_evidence(repeat,legacy)
        security_calls(repeat,original["input"],original["phase"]=="active",variant,legacy)
        require(all(a[k]==b[k] for k in fields),"historical replay result/error/Gas/effect changed")
        require(original["receipt"]["returned_hex"]==repeat["receipt"]["returned_hex"],"historical replay typed result changed")
        if original["phase"] in ("before","scheduled","active"):
            check_business(repeat,original["input"],original["phase"]=="active",variant)
    pairs=result["activation_pairs"]
    require([p["input"] for p in pairs]==values,"allow-set paired denominator changed")
    allowed=[set(),set()]
    for pair in pairs:
        a,b=pair["before"],pair["after"]
        require(a["receipt"]["transaction_id"]==b["receipt"]["transaction_id"]==50_000+pair["input"],"pair transaction identity drift")
        require(a["transaction_hex"]==b["transaction_hex"],"activation pair changed canonical transaction bytes")
        require(a["gas_before"]==b["gas_before"],"activation pair changed gas prestate")
        v1,_=configuration(pair["v1_configuration"],9,first,last,True,True)
        v2,_=configuration(pair["v2_configuration"],10,first,last,True,True)
        require(pair["v1_configuration"]["height"]==9 and pair["v2_configuration"]["height"]==10,
                "paired execution did not straddle the exact activation height")
        require(v1["sha256"]==v2["sha256"] and not v1["active_security_modules"] and len(v2["active_security_modules"])==1,
                "paired histories do not share prestate/root and differ only in activation")
        for side,row in enumerate((a,b)):
            require(row["phase"]==("pair-v2" if side else "pair-v1"),"paired execution phase differs")
            execution_evidence(row,legacy)
            security_calls(row,pair["input"],bool(side),variant,legacy)
            if check_business(row,pair["input"],bool(side),variant): allowed[side].add(pair["input"])
        require(a["gas_after"]["balance"]+a["receipt"]["gas_consumed"]==b["gas_after"]["balance"]+b["receipt"]["gas_consumed"],
                "paired gas object initial balance differs")
    expected=allowed[0]&{n for n in values if variant=="range" and n<=20}
    require(allowed[1]==expected,"v2 is not v1 intersect module constraints")
    return {"variant":variant,"status":"PASS","checks":len(rows)+len(replay)+len(pairs),
            "allow_v1":sorted(allowed[0]),"allow_v2":sorted(allowed[1]),"module":module,
            "activations":result["activations"],"legacy_evidence":legacy,
            "resources":[{"phase":r["phase"],"input":r["input"],
                "instructions":r["receipt"]["native_instructions"],"gas":r["receipt"]["gas_consumed"],
                **execution_evidence(r,legacy),"service_ns":r["service_ns"]} for r in rows]}


def verify(output,*,legacy=False):
    output=Path(output)
    seeds=[]
    try:
        index=read(output/"index.json")
        require(index["profile"] in ("quick","debug","paper"),"unsupported security profile")
        seeds=[0,1,2] if index["profile"]=="paper" else [0]
        require(index["schema"]=="txplane.e05.security.v1" and index["seeds"]==seeds,"security index mismatch")
        require([(r["seed"],r["variant"]) for r in index["entries"]]==[(s,v) for s in seeds for v in VARIANTS],
                "security variant/seed denominator incomplete")
        results=[]
        for entry in index["entries"]:
            identity=f"e05-sec-{entry['seed']}-{entry['variant']}"
            require(entry["exit_code"]==0 and entry["outcome"]=="finished","security producer did not finish")
            require(entry["request"]==identity+".request.json" and entry["result"]==identity+".raw.json",
                    "security entry reused another sample's request/result")
            request,result=read(output/entry["request"]),read(output/entry["result"])
            execution=execution_request(identity)
            execution["configuration"]["state_readbacks"]="authorization-oracles-outside-service"
            require(request["schema"]=="txplane.authorization.request.v1" and request["samples"]==2
                and request["scenario"]["kind"]=="e05-security" and request["scenario"]["variant"]==entry["variant"]
                and request["execution"]==execution,"security entry variant/seed/configuration differs")
            require(Path(request["kernel"]["path"]).name=="kernel.elf" and all(
                Path(request["scenario"][key]["path"]).name==name for key,name in
                (("bpa","governance.bpa"),("business","fib.bpa"),
                 ("security","sec-"+VARIANTS[entry["variant"]]+".elf"))),
                "security entry selected a different source-built artifact")
            require(result["driver_sha256"]==index["driver_sha256"],"driver identity drift")
            log=(output/(Path(entry["result"]).name.removesuffix(".raw.json")+".stdout")).read_text()
            for row in result.get("transactions",[]):
                transaction=row["receipt"]["transaction_id"]
                records=re.findall(rf"^TXPLANE_KERNEL_SECURITY_EVIDENCE transaction_id={transaction} bytes=([0-9a-f]+)$",log,re.MULTILINE)
                require(len(records)==2 and row.get("kernel_security_evidence")==[records[0]],
                        "Kernel evidence differs from original/replay execution log")
                require(records[0]==records[1],"historical replay changed Kernel event order/context digest")
            results.append(validate(request,result,legacy=legacy))
        return {"case":"E05-EVOL-SEC","status":"PASS","checks":sum(r["checks"] for r in results),
                "seeds":seeds,"sample_count":len(results),
                "results":results,"limitations":LIMITATIONS}
    except (OSError,ValueError,KeyError,TypeError,struct.error) as error:
        return {"case":"E05-EVOL-SEC","status":"FAIL","checks":0,"seeds":seeds,"sample_count":0,
                "error":str(error),"limitations":LIMITATIONS}


def tamper_check(output,*,legacy=False):
    """Audit the oracle with altered raw evidence; retain the original batch."""
    output=Path(output)
    require(verify(output,legacy=legacy)["status"]=="PASS","SEC tamper audit requires a valid batch")
    request=read(output/"e05-sec-0-range.request.json")
    result=read(output/"e05-sec-0-range.raw.json")
    def profile_substitution(value, offset=3712):
        for group in ("transactions","replay"):
            for key in ("configuration_before","configuration_after"):
                config=value[group][13][key]
                for field in ("root","active_config"):
                    raw=bytearray.fromhex(config[field+"_hex"])
                    raw[offset]^=1
                    config[field+"_hex"]=raw.hex();config[field+"_sha256"]=sha(raw)
    def invoked_module(value):
        for group in ("transactions","replay"):
            row=value[group][15];r=row["receipt"]
            prefix="txplane-workload-observation-v1;"
            old=next(t for t in r["trace"] if t.startswith(prefix))
            new=old.replace('"module_id":2501','"module_id":2502')
            require(old!=new,"missing actual SECURITY invocation")
            r["trace"]=[new if t==old else t for t in r["trace"]]
            r["canonical_receipt_hex"]=bytes.fromhex(r["canonical_receipt_hex"]).replace(old.encode(),new.encode()).hex()
            for terminal in row.get("vm_terminal_workloads",[]):
                terminal["security_invocations"]["calls"][0]["module_id"]=2502
    def inflated_fee(value):
        for group in ("transactions","replay"):
            row=value[group][13];r=row["receipt"];raw=bytearray.fromhex(r["canonical_receipt_hex"])
            reader=ReceiptReader(bytes(raw));reader.take(15);reader.take(1)
            for _ in range(3):reader.vector(lambda:reader.number(8))
            reader.vector(reader.blob);reader.vector(lambda:(reader.take(12),reader.blob(),reader.blob()))
            if reader.number(1):reader.take(16);reader.blob()
            require(reader.number(1)==1,"missing fee in mutation fixture");reader.take(8)
            for _ in range(2):
                at=reader.offset;amount=reader.number(8);raw[at:at+8]=(amount+1).to_bytes(8,"big")
            reader.take(9);at=reader.offset;amount=reader.number(8);raw[at:at+8]=(amount+1).to_bytes(8,"big")
            r["canonical_receipt_hex"]=raw.hex();r["gas_consumed"]+=1;row["gas_after"]["balance"]-=1
    def event_emitter(value):
        receipt=next(r for r in value['transactions'] if r['phase']=='governance')['receipt']
        receipt['canonical_receipt_hex']=receipt['canonical_receipt_hex'][:-16]+'00'*8
    mutations={
        "event-emitter-artifact":event_emitter,
        "reported-allow":lambda x:x["transactions"][15]["receipt"].update(status="Committed"),
        "typed-result":lambda x:x["transactions"][0]["receipt"].update(returned_hex="ffffffff"),
        "old-replay-gas":lambda x:x["replay"][0]["receipt"].update(gas_consumed=1),
        "gas-before-balance":lambda x:x["transactions"][0]["gas_before"].update(balance=5),
        "activation-height":lambda x:x["transactions"][12].update(height=9),
        "pair-wire":lambda x:x["activation_pairs"][0]["after"].update(transaction_hex="00"),
        "module-ELF":lambda x:x.update(artifact_hex=x["artifact_hex"][:-2]+format(int(x["artifact_hex"][-2:],16)^1,"02x")),
        "pair-prestate":lambda x:x["activation_pairs"][0]["after"]["gas_before"].update(balance=6),
        "history-config":lambda x:x["replay"][0]["configuration_before"].update(root_sha256="0"*64),
        "missing-phase":lambda x:x["transactions"].pop(),
        "consistent-row-profile-substitution":profile_substitution,
        "consistent-unparsed-cost-reference":lambda x:profile_substitution(x,52),
        "actual-invoked-module":invoked_module,
        "consistent-fee-vm-disagreement":inflated_fee,
    }
    rejected=[]
    for name, mutate in mutations.items():
        changed=copy.deepcopy(result)
        mutate(changed)
        require(changed!=result,"ineffective SEC tamper: "+name)
        try:
            validate(request,changed,legacy=legacy)
        except (ValueError,KeyError,TypeError,struct.error):
            rejected.append(name)
        else:
            raise ValueError("SEC oracle accepted tamper: "+name)
    with tempfile.TemporaryDirectory(prefix="e05-sec-offline-") as temporary:
        moved=Path(temporary)/"sec"
        shutil.copytree(output,moved)
        require(verify(moved,legacy=legacy)["status"]=="PASS","SEC offline relocation failed")
        index=read(moved/"index.json")
        for name, mutate in {
            "missing-variant":lambda x:x["entries"].pop(),
            "sample-alias":lambda x:x["entries"][1].update(
                request=x["entries"][0]["request"],result=x["entries"][0]["result"]),
            "unknown-profile":lambda x:x.update(profile="unregistered"),
        }.items():
            changed=copy.deepcopy(index)
            mutate(changed)
            write(moved/"index.json",changed)
            require(verify(moved,legacy=legacy)["status"]=="FAIL","SEC oracle accepted tamper: "+name)
            rejected.append(name)
        write(moved/"index.json",index)
        name="e05-sec-0-invalid-decision.request.json"
        original=read(moved/name)
        changed=copy.deepcopy(original)
        changed["scenario"]["variant"]="invalid-error"
        write(moved/name,changed)
        require(verify(moved,legacy=legacy)["status"]=="FAIL","SEC oracle accepted wrong variant identity")
        rejected.append("variant-identity")
        changed=copy.deepcopy(original)
        changed["scenario"]["security"]["path"]="sec-invalid_error_code.elf"
        write(moved/name,changed)
        require(verify(moved,legacy=legacy)["status"]=="FAIL","SEC oracle accepted wrong artifact identity")
        rejected.append("artifact-identity")
        write(moved/name,original)
        log=moved/"e05-sec-0-range.stdout"
        before=log.read_text()
        after=before.replace("bytes=53455631","bytes=00455631",1)
        require(before!=after,"missing SEC Kernel log for tamper audit")
        log.write_text(after)
        require(verify(moved,legacy=legacy)["status"]=="FAIL","SEC oracle accepted changed Kernel log")
        rejected.append("kernel-evidence-log")
    return {"status":"PASS","count":len(rejected)+1,"rejected_mutations":rejected,
            "offline_relocation":"PASS"}
