"""Independent final-material, actual backing, accounting and ledger P3 checks."""
import json
import struct
from pathlib import Path

from domain_oracle import canonical_receipt, member_artifacts, observation
from e07_g5_historical import frames
from e07_g5_p0 import sha, write
from e07_g5_oracle import TEMPLATE, VALUE
from e07_g5_scenarios import scene, validate_scene, coverage
from sensitive_evidence import decode
from t6_scan import require
from e07_g5_wire import CURRENT, check_wire, grant_snapshot
from execution_protocol import require_defined_writer_binding, validate_deployed_configuration

P3_TYPES = (0x80000000, 0x80000001)  # B::1 and A::7 on the fresh P3 ledger


def words(data, offset, count):
    require(0 <= offset and offset+count*4 <= len(data), "truncated final material")
    return struct.unpack_from("<"+"I"*count,data,offset)


def registered_types(sequence):
    require_defined_writer_binding(sequence, "deployed_type_bindings")
    names = ('frame_b', 'frame_c', 'root_a')
    identities = member_artifacts(sequence['bpa_sha256'], names)
    update_type, create_type = P3_TYPES
    expected = {'frame_b': [[1, update_type]], 'frame_c': [], 'root_a': [[7, create_type]]}
    require(sequence['member_artifact_ids'] == identities, 'G5 BPA member identity differs')
    require(sequence.get('deployed_type_bindings') == [
        dict(name=name, artifact_id=identities[name], type_bindings=expected[name],
             create_set=[deployed for _, deployed in expected[name]]) for name in names
    ], 'G5 published type definitions or member create sets differ')
    return expected['frame_b'][0][1], expected['root_a'][0][1]


def final_material(observation, history, *, historical=False):
    security=observation["security_invocations"]
    require(security["error"] is None and len(security["calls"])==1,"not exactly one final policy")
    hook,=security["calls"]
    require(hook["module_id"]==49 and hook["abi_status"]==0,"wrong final policy module/ABI")
    raw=bytes.fromhex(hook["input_hex"])
    header=words(raw,0,11)
    require(header[0]==3 and header[2:4]==(0,0) and header[5]==32
            and header[9]==len(raw) and header[10]==0,"wrong final policy boundary/scope")
    payload=words(raw,header[4],8)
    offset,size,fh,nf,gh,ng,flags,reserved=payload
    require(flags==reserved==0 and nf==len(history),"final history projection missing")
    projected=[words(raw,fh+i*20,5) for i in range(nf)]
    require([(r[0],r[2],r[3],r[4]) for r in projected]==history,"final policy history differs")
    require(all(r[4]==1 for r in projected),"policy ran before all frames returned")
    grants=[words(raw,gh+i*32,8) for i in range(ng)]
    data=raw[offset:offset+size]
    require(len(data)==size,"truncated effect request")
    h=words(data,0,12)
    require(h[0]==48 and h[1]==size and h[3]==2 and h[9]==2,"wrong candidate object/event counts")
    objects=[words(data,h[2]+i*40,10) for i in range(h[3])]
    epochs=[words(data,h[4]+i*8,2) for i in range(h[5])]
    events=[words(data,h[8]+i*28,7) for i in range(h[9])]
    require(sorted(o[1] for o in objects)==[1,2],"missing root CREATE or ordinary UPDATE")
    update,= [o for o in objects if o[1]==2]
    create,= [o for o in objects if o[1]==1]
    expected_types = (7,7) if historical else P3_TYPES
    require((update[2],create[2])==expected_types and update[4]==4096 and create[4]==len(b"G5-root-after-reuse"),"object type/length drift")
    lineage=epochs[update[5]:update[5]+update[6]]
    expected_epochs = [(0,0),(1,1),(0,0)] if historical else [(1,1)]
    require(lineage==expected_epochs,"old UPDATE retagged or LINEAGE missing")
    grant_id,source=next(pair for pair in lineage if pair[1]==1)
    require(grant_id<len(grants) and grants[grant_id][1]==update[0]
            and grants[grant_id][2:4]==(1,source) and grants[grant_id][4]&2,
            "UPDATE lineage Grant does not belong to old Frame")
    require([(e[0],e[1],e[2],e[4],e[6]) for e in events]==[
        (1,history[1][1],1,5,len(b"old-frame-effect")),
        (0,history[0][1],1,5,len(b"root-after-reuse"))],"old/root event source changed")
    return dict(grant_count=ng,update_object_id=update[0],update_grant=grant_id,
                update_source_frame=source,events_sources=[e[0] for e in events],
                projected_frames=nf,update_epochs=lineage,
                decision=words(bytes.fromhex(hook["output_hex"]),0,2))


def verify_row(sequence,row,step,symbols,budget,policy,decision,purpose,*,historical=False):
    r=row["receipt"]
    canonical_receipt(r)
    obs=r["workload_observation"]
    require(obs==observation(r),"diagnostic observation differs from canonical receipt trace")
    history=check_wire(obs,budget) if budget.get("schema")==CURRENT else frames(obs)
    identity=validate_scene(step,r,history)
    require(identity["argument"]==3,"P3 guest only implements Depth2 (N=3, D=2)")
    require(all(h[3]==1 for h in history),"unfinished P3 history")
    catalog=obs["contract_artifact_ids"]; members=sequence["member_artifact_ids"]
    expected=["root_a","frame_b","frame_c","frame_b"]
    require([h[1] for h in history]==[catalog.index(members[m]) for m in expected]
            and [h[2] for h in history]==[0,1,0,0],"wrong P3 frame source/entry")
    types = None if historical else registered_types(sequence)
    material=final_material(obs,history,historical=historical)
    allow=decision=="allow"
    require(tuple(material["decision"])==((1,0) if allow else (2,77)),"wrong final policy decision")
    require(r["status"]==("Committed" if allow else "Rejected"),"wrong terminal outcome")
    require((r["failure"] is None) if allow else
            (r["failure"] is not None and r["failure"]["error_code"]==77),"wrong reject source")
    gas=r["gas_consumed"]
    require(0<gas<=step["resource_limit"]==budget["gas_limit"],"shared Gas budget drift")
    fee=row["fee_settlement"]
    require(fee["gas_used"]==fee["fee_amount"]==gas
            and row["gas_before"]["balance"]-row["gas_after"]["balance"]==gas
            and row["gas_after"]["version"]==row["gas_before"]["version"]+1,"Gas/Fee settlement mismatch")
    before={o["id"]:o for o in row["objects_before"]};after={o["id"]:o for o in row["objects_after"]}
    require(len(row["imports"])==1 and row["imports"][0]["id"]==97
            and row["imports"][0]["access"]=="Write"
            and row["imports"][0]["version"]==before[97]["version"],"wrong real imported object")
    old=bytes.fromhex(before[97]["data_hex"])
    value=(int.from_bytes(old[:4],"little")+0x47550001)&0xffffffff
    hook=obs["security_invocations"]["calls"][0]
    config = struct.pack('<III', int(allow), *types) if types else struct.pack('<I', int(allow))
    require(hook["config_hex"]==config.hex() and len(hook["config_byte_reads"])==len(config)
            and all(n>0 for n in hook["config_byte_reads"]),"final policy did not read actual frozen config")
    if not historical:
        require(before[97]['type_id']==types[0] and after[97]['type_id']==types[0], 'G5 imported ledger type differs')
    candidate=hook["candidate"]
    require([o["data_hex"] for o in candidate["objects"]]==[
        (value.to_bytes(4,"little")+old[4:]).hex(),b"G5-root-after-reuse".hex()],"final policy did not see both real candidate object effects")
    require(candidate["events"]==[
        dict(topics_hex=b"G5-P3".hex(),payload_hex=b"old-frame-effect".hex()),
        dict(topics_hex=b"G5-P3".hex(),payload_hex=b"root-after-reuse".hex())],"final policy did not see real candidate events")
    raw=bytes.fromhex(hook["input_hex"]);header=words(raw,0,11);payload=words(raw,header[4],8)
    require(candidate["stage_hex"]==raw[payload[0]:payload[0]+payload[1]].hex(),"candidate and final input differ")
    if allow:
        require(len(r["created_objects"])==1 and not r["deleted_objects"],"partial business commit")
        created,=r["created_objects"]
        if not historical:
            require(created in after and after[created]['type_id']==types[1], 'G5 root CREATE ledger type differs')
        require(r["changed_objects"]==[97,created],"partial business commit")
        require(set(after)==set(before)|{created} and after[97]["version"]==before[97]["version"]+1
                and bytes.fromhex(after[97]["data_hex"])==value.to_bytes(4,"little")+old[4:],"old UPDATE not committed exactly")
        require(after[created]["data_hex"]==b"G5-root-after-reuse".hex()
                and after[created]["owner"]=={"kind":"Address","hex":(42).to_bytes(32,"little").hex()},"root CREATE/transfer not committed")
        require(all(after[k]==v for k,v in before.items() if k!=97),"unrelated old business object changed")
        require([(e["frame_id"],e["contract_handle"],e["topics_hex"],e["payload_hex"]) for e in r["events"]]==[
            (1,history[1][1],b"G5-P3".hex(),b"old-frame-effect".hex()),
            (0,history[0][1],b"G5-P3".hex(),b"root-after-reuse".hex())],"committed events misattributed")
        require(r["returned_hex"]==((VALUE*3)&0xffffffff).to_bytes(4,"little").hex(),"business result mismatch")
    else:
        require(before==after and not any(r[k] for k in ("changed_objects","created_objects","deleted_objects","events")),"final denial leaked business effects")
    authority=obs["authority_diagnostics"]
    require(authority["memory_backend_geometry"]==budget["memory_backend_geometry"],"geometry drift")
    require(material["grant_count"]==3<=budget["grant_capacity"],"Grant count/capacity drift")
    # GrantAuthority is stamped immediately before HCALL_EFFECT_STAGE. Final
    # DENY never reaches that HCALL: its terminal bytes are not a snapshot.
    if allow:
        require(isinstance(authority["grant_authority_hex"],str),"committed Grant snapshot missing")
        grant_snapshot(bytes.fromhex(authority["grant_authority_hex"]),budget,3)
    views=sorted(obs["user_execution"]["views"],key=lambda v:v["epoch"])
    require(len(views)==4 and len({v["id"] for v in views})==4 and len({v["epoch"] for v in views})==4,"View/epoch reused")
    bases=[v["members"][0]["image_base"] for v in views]
    require(bases[1]==bases[3],"old B Slot was not actually reused")
    trace=decode(obs["user_execution"])
    signatures=[];stores=[]
    for v,name in zip(views,expected):
        require(len(v["members"])==1 and v["members"][0]["artifact_id"]==members[name],"merged/wrong domain")
        if name=="root_a":continue
        start=v["members"][0]["image_base"]+symbols[name]["rva"]
        actual=[(a-start,w,s,x) for view,pc,a,w,s,x,p in trace if view==v["id"] and start<=a<start+65536]
        expected_ops=[]
        for page in range(16):
            expected_ops += [(page*4096,4,0,TEMPLATE),(page*4096+4092,4,0,TEMPLATE),
                             (page*4096,4,1,0xa5000000^page),(page*4096,4,0,0xa5000000^page)]
        require(actual==expected_ops,"actual per-activation 16-page work changed")
        values=[(p//4096,x) for view,pc,a,w,s,x,p in trace if view==v["id"] and s and start<=a<start+65536]
        signatures.append(tuple(p for p,x in values));stores+=values
    require(all(len(set(s))==16 for s in signatures),"business pages overlap within activation")
    object_physical=candidate["objects"][0]["physical_base"]
    object_access=[(v,w,s,x) for v,pc,a,w,s,x,p in trace if p==object_physical]
    require(object_access==[(views[1]["id"],4,0,int.from_bytes(old[:4],"little")),
                           (views[1]["id"],4,1,value),(views[1]["id"],4,0,value)],
            "real candidate object bytes were not written/read only by old B Frame")
    storage=authority["frame_storage"]
    require(storage["policy"]==policy,"compiled backing policy drift")
    records=storage["current"]+storage["history"]
    pages=[p["page"] for b in records for p in b["pages"]]
    require(len(pages)==len(set(pages)),"backing ownership overlaps")
    if policy=="retain":
        require(len(records)==4 and len(storage["history"])>=1 and len({p for sig in signatures for p in sig})==48,"retained backing missing/reused")
        values={p["page"]:p["word"] for b in records for p in b["pages"]}
        require(all(values.get(p)==x for p,x in stores),"old private backing bytes lost")
    else:
        require(not storage["history"] and signatures[0]==signatures[2],"reclaim did not reuse physical B pages")
    return dict(scene=identity,purpose=purpose,policy=policy,decision=decision,status=r["status"],gas=gas,fee=fee["fee_amount"],
                lineage=material,slot_reused=True,private_pages=len(pages),history_backings=len(storage["history"]),
                whole_business_commit=allow,gas_object_advanced=True)


def verify_effect_rows(sequence, steps, symbols, budget, policy, decision, purposes):
    activation = sequence["activation"]
    validate_deployed_configuration(activation)
    require(activation["deployment"]["declared_types"] == 2, "wrong P3 deployment type count")
    return [verify_row(sequence,row,step,symbols,budget,policy,decision,purpose)
            for row,step,purpose in zip(sequence["transactions"][1:],steps,purposes,strict=True)]


def verify_run(output):
    from e07_g5_p3 import make_request, SCENE, PURPOSES
    output=Path(output);plan=json.loads((output/"plan.json").read_text())
    require(plan['schema']=='txplane.e07.g5.p3-run.v3'
            and plan["scene"]==SCENE and plan["purposes"]==PURPOSES,"P3 plan drift")
    require(SCENE["slug"] in output.name,"run directory differs from actual scene N/D")
    build = Path(plan["build"])
    frozen_budget = build/"budget.json"
    require(sha(frozen_budget)==sha(output/"budget.json")==plan["common_budget_sha256"],"common budget drift")
    for f,h in plan["sidecar_sha256"].items(): require(sha(output/f)==h,"sidecar drift")
    symbols=json.loads((output/"data-ranges.json").read_text());budget=json.loads(frozen_budget.read_text())
    contract=json.loads((output/"p3-workload-contract.json").read_text())
    require(contract.get("schema")=="txplane.e07.g5.p3-build.v3" and budget["schema"]==CURRENT,
            "P3 current build/budget schema drift")
    require(contract["scene"]==SCENE and contract["common_budget_sha256"]==plan["common_budget_sha256"]
            and (contract["object_imports"],contract["expected_grants_per_transaction"],
                 contract["entry_bound_policies"],contract["system_final_policies"])==(1,3,0,1),"P3 workload extension drift")
    require(sha(build/"lineage.so")==contract["lineage_guard_elf_sha256"],"lineage policy ELF drift")
    for name,h in plan["elf_sha256"].items():require(sha(Path(plan["build"])/(name+".so"))==h,"ELF drift")
    all_results=[];sequences={}
    for policy in ("retain","reclaim"):
        require(sha(Path(plan["build"])/policy/"artifacts.json")==plan["manifests"][policy],"manifest drift")
        for decision in ("allow","deny"):
            side=output/(SCENE["slug"]+"-"+policy+"-"+decision)
            req=json.loads((side/"request.json").read_text());seq=json.loads((side/"output.json").read_text())
            artifacts=json.loads((side/"artifacts.json").read_text())
            frozen=json.loads((Path(plan["build"])/policy/"artifacts.json").read_text())
            require(all(artifacts[k]==frozen[k] for k in ("driver","bpa","kernel"))
                    and artifacts["guard"]["sha256"]==plan["guard_sha256"][decision]
                    and all(sha(a["path"])==a["sha256"] for a in artifacts.values()),"executed artifacts differ from frozen build")
            require(req==make_request(artifacts,side.name,decision),"request drift")
            require(json.loads((side/"scene-plan.json").read_text())==dict(scene=scene(req["steps"][0]["payload_hex"]),purposes=PURPOSES),"scene name/purpose drift")
            require(seq["request_sha256"]==sha(side/"request.json") and seq["driver_sha256"]==artifacts["driver"]["sha256"]
                    and seq["kernel_sha256"]==req["kernel_sha256"] and seq["bpa_sha256"]==req["bpa_sha256"],"producer identity drift")
            require(seq["terminal_status"]=="completed" and seq["backend"]=="TxPlaneRv32" and seq["fallback_count"]==0
                    and seq["configuration"]==req["execution"]["configuration"],"wrong backend/config/terminal")
            rows=seq["transactions"]
            require(len(rows)==3 and rows[0]["receipt"]["status"]=="Committed","missing deploy/repeat")
            require(rows[1]["objects_after"]==rows[2]["objects_before"] and rows[1]["gas_after"]==rows[2]["gas_before"],"repeat does not continue same ledger")
            results=verify_effect_rows(seq,req["steps"],symbols,budget,policy,decision,PURPOSES)
            resets=seq["e06_reset_observation"]["transactions"]
            required={"views","spans","global_mappings","private_owners","slot_backings","g5_store_active_lease"}
            if policy=="retain":required.add("lifetime_history")
            require(len(resets)==2 and [x["transaction_id"] for x in resets]==[r["receipt"]["transaction_id"] for r in rows[1:]]
                    and all(required<={c["name"] for c in x["counts"]} and all(c["value"]==0 for c in x["counts"]) for x in resets),"terminal reclaim left authority/backing/leases")
            all_results+=results;sequences[policy,decision]=seq
            write(side/"verification.json",dict(status="PASS",results=results,coverage=coverage(results),output_sha256=sha(side/"output.json")))
    for decision in ("allow","deny"):
        left,right=(sequences[p,decision] for p in ("retain","reclaim"))
        for key in ("bpa_sha256","kernel_sha256","objects_before","objects_after","gas_before","gas_after","activation"):
            require(left[key]==right[key],"two backing sides differ: "+key)
        for l,r in zip(left["transactions"][1:],right["transactions"][1:]):
            for key in ("status","raw_status","failure","changed_objects","created_objects","deleted_objects","events","returned_hex","gas_consumed","cross_domain_calls"):
                require(l["receipt"][key]==r["receipt"][key],"two backing semantics/Gas differ: "+key)
            require(l["fee_settlement"]==r["fee_settlement"],"two backing Fee differs")
    result=dict(status="PASS",results=all_results,coverage=coverage(all_results),formal_performance_sampling=False,science_pass=False)
    write(output/"verification.json",result)
    return result
