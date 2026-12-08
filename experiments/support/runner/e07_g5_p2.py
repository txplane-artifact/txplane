"""G5 P2: independent ancestor-resume guest and fixed-build correctness admission."""
import argparse
import json
import shutil
from pathlib import Path

from domain_oracle import layout_regions
from e07_g5_historical import frames
from e07_g5_p0 import ROOT, BUDGET, GAS_LIMIT, command, request, sha, write
from e07_g5_p1 import prepare as prepare_variants
from e07_g5_oracle import verify, ranges
from performance_host import exclusive
from sensitive_evidence import decode
from sensitive_workloads import symbol_range
from t6_scan import require

PROJECT = ROOT / "contract-examples/txplane_frame_reuse_p2"
NAMES = ("root_a", "frame_b", "frame_c")
STEPS = [(arg, GAS_LIMIT, "measure", "Committed") for arg in (4, 8, 3, 4)]


def prepare(output, baseline):
    prepare_variants(output, baseline, compiler=ROOT / "target/e07-g5-p2/compiler")
    shared_inputs = dict(guest_sha256=sha(PROJECT / "guest.rs"),
                         linker_sha256=sha(PROJECT / ".platform/txplane-domain.ld"))
    for name in ("frame_b", "frame_c", "root_a"):
        module = PROJECT / "modules" / name
        # The finished-module cache scans module-local JSON, but excludes the
        # parent Rust include. Bind that real external input explicitly.
        write(module / "g5-p2-inputs.json", shared_inputs)
        command(output, name + "-build", ["make", "-f", ROOT /
            "contract-examples/txplane_foundation_acceptance/module_artifacts.mk",
            f"PROJECT_NAME={name}", f"SDK_ROOT={ROOT / 'sdk-and-tools'}",
            f"MAKEFILE_DIR={module}/", "RISCV_TOOLCHAIN_MODE=check",
            "CARGO_FLAGS=--offline --locked", "artifacts"], module)
    require(shared_inputs == dict(guest_sha256=sha(PROJECT / "guest.rs"),
                                  linker_sha256=sha(PROJECT / ".platform/txplane-domain.ld")),
            "P2 shared sources changed during guest build")
    write(output / "shared-inputs.json", shared_inputs)
    args = ["sh", ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh", "pack"]
    for name in ("frame_b", "frame_c", "root_a"):
        args += ["--module", PROJECT / "modules" / name]
    command(output, "pack-p2", args + ["-o", output / "frame-reuse-p2.bpa"])
    write(output / "data-ranges.json", ranges(PROJECT))
    guards = {}
    for name in NAMES:
        path = PROJECT / "modules" / name / "out" / (name + ".so")
        shutil.copyfile(path, output / (name + ".so"))
        provenance = Path(str(path) + ".provenance.json")
        require(json.loads(provenance.read_text())["artifact_sha256"] == sha(path), "module provenance mismatch")
        shutil.copyfile(provenance, output / (name + ".so.provenance.json"))
        guards[name] = {key: symbol_range(path.read_bytes(), symbol, kind=1)
                       for key, symbol in (("data", "G5_P2_DATA_GUARD"), ("bss", "G5_P2_BSS_GUARD"))}
        guards[name]["elf_sha256"] = sha(path)
    write(output / "guard-ranges.json", guards)
    for policy in ("retain", "reclaim"):
        manifest = output / policy / "artifacts.json"
        artifacts = json.loads(manifest.read_text())
        artifacts["bpa"] = dict(path=str(output / "frame-reuse-p2.bpa"), sha256=sha(output / "frame-reuse-p2.bpa"))
        write(manifest, artifacts)
    write(output / "p2-artifact-change.json", dict(common_budget_sha256=sha(BUDGET),
        baseline_manifest_sha256=sha(baseline / "artifacts.json"),
        scope="P2 diagnostic guards only; P0/P1 artifacts remain frozen; no performance comparison to earlier stages",
        p2_bpa_sha256=sha(output / "frame-reuse-p2.bpa"), guard_ranges_sha256=sha(output / "guard-ranges.json")))


def verify_guards(sequence, row, argument, guard_ranges, *, physical_trap=False, view_parents=None):
    observation = row["receipt"]["workload_observation"]
    trace = decode(observation["user_execution"])
    views = sorted(observation["user_execution"]["views"], key=lambda v: v["epoch"])
    parents = ([r[0] for r in frames(observation,physical_trap=physical_trap)]
               if view_parents is None else view_parents)
    members = sequence["member_artifact_ids"]
    names = (["root_a", "frame_b", "frame_c", "frame_b"] if argument in (3,4)
             else ["root_a"] + ["frame_b"] * argument)
    args = [4,2,1,0] if argument == 4 else [argument] + [0]*(len(names)-1)
    require(len(views) == len(parents) == len(names), "guard/frame observations missing")
    layout = {m["artifact_id"]: m for d in observation["domain_layouts"] for m in d["members"]}
    descendant = lambda parent, child: child > parent and (parents[child] == parent or descendant(parent, parents[child]))
    restored, checked = 0, []
    for index, (view, name, arg) in enumerate(zip(views,names,args)):
        require(len(view["members"]) == 1 and view["members"][0]["artifact_id"] == members[name], "guard source view mismatch")
        member = view["members"][0]
        base = member["image_base"]
        regions = layout_regions(layout[member["artifact_id"]], base)
        accesses = [(i,r) for i,r in enumerate(trace) if r[0] == view["id"]]
        children = {views[c]["id"] for c in range(len(views)) if descendant(index,c)}
        last_child = max((i for i,r in enumerate(trace) if r[0] in children), default=-1)
        role = NAMES.index(name)
        tag = 0xda710000 ^ (role << 12) ^ (arg << 4)
        words = 0
        for key, mask, initial in (("data",0x01000000,0x2468ace0), ("bss",0x02000000,0)):
            symbol = guard_ranges[name][key]
            require(symbol["size"] == 16, "guard ELF range changed")
            start = base + symbol["rva"]
            actual = [(i,r) for i,r in accesses if start <= r[2] < start+16]
            expected = []
            for k in range(4): expected += [(start+k*4,4,0,initial),(start+k*4,4,1,tag^mask^k)]
            expected += [(start+k*4,4,0,tag^mask^k) for k in range(4)]
            require([(r[2],r[3],r[4],r[5]) for i,r in actual] == expected, "data/bss guard baseline or restore mismatch")
            require(all(i > last_child for i,r in actual[-4:]), "ancestor data/bss read occurred before descendant returned")
            for k in range(4):
                store = next(r for _,r in actual if r[2] == start+k*4 and r[4])
                final = next(r for _,r in actual[-4:] if r[2] == start+k*4)
                require(store[6] == final[6], "ancestor guard physical backing changed")
            words += 4
        for key,mask in (("stack",0x04000000), ("heap",0x08000000)):
            low, high = regions[key]
            starts = {r[2] for _,r in accesses if r[4] and r[3] == 4 and r[5] == tag^mask and low <= r[2] and r[2]+32 <= high}
            candidates = []
            for start in starts:
                stores = [[(i,r) for i,r in accesses if r[2] == start+k*4 and r[3] == 4 and r[4] and r[5] == tag^mask^k] for k in range(8)]
                reads = [[(i,r) for i,r in accesses if r[2] == start+k*4 and r[3] == 4 and not r[4] and r[5] == tag^mask^k and i > last_child] for k in range(8)]
                if all(stores) and all(reads):
                    require(all(s[-1][1][6] == r[-1][1][6] for s,r in zip(stores,reads)), "ancestor heap/stack physical backing changed")
                    candidates.append(start)
            require(len(candidates) == 1, "missing/ambiguous heap/stack ancestor canary")
            if key == "heap":
                require(candidates[0] == low + 4096, "heap canary overlaps inbound envelope or left its declared page")
            words += 8
        restored += bool(children)
        checked.append(dict(view=view["id"], epoch=view["epoch"], role=name, argument=arg,
                            descendant_views=sorted(children), checked_guard_words=words))
    require(argument != 4 or restored == 3, "Depth4 did not resume root, outer B and C")
    return dict(resumed_ancestors=restored, guard_words=sum(v["checked_guard_words"] for v in checked), views=checked)


def verify_run(output):
    plan = json.loads((output / "plan.json").read_text())
    require(plan["steps"] == [list(s) for s in STEPS], "P2 admission workload changed")
    require(sha(BUDGET) == sha(output / "budget.json") == plan["common_budget_sha256"], "common budget changed")
    symbols = json.loads((output / "data-ranges.json").read_text())
    guard_ranges = json.loads((output / "guard-ranges.json").read_text())
    for file in ("data-ranges.json", "guard-ranges.json", "shared-inputs.json"):
        require(sha(output / file) == plan["sidecar_sha256"][file], "frozen P2 sidecar changed")
    sides = {}
    for policy in ("retain", "reclaim"):
        side = output / policy
        req = json.loads((side / "request.json").read_text())
        seq = json.loads((side / "output.json").read_text())
        manifest = Path(plan["build"])/policy/"artifacts.json"
        require(sha(manifest) == plan["artifact_manifest_sha256"][policy], "frozen manifest changed")
        artifacts = json.loads(manifest.read_text())
        require(req == request(artifacts,output.name+"-"+policy,STEPS), "frozen P2 request changed")
        require(seq["request_sha256"] == sha(side/"request.json") and seq["driver_sha256"] == artifacts["driver"]["sha256"], "producer input/driver differs")
        require(seq["bpa_sha256"] == req["bpa_sha256"] and seq["kernel_sha256"] == req["kernel_sha256"], "guest/kernel producer differs")
        results = verify(seq, req, symbols, json.loads(BUDGET.read_text()),backing_policy=policy,ancestor_resume=True)
        for row,result in zip(seq["transactions"][1:],results):
            result["ancestor_guards"] = verify_guards(seq,row,result["argument"],guard_ranges)
            observation = row["receipt"]["workload_observation"]
            storage = observation["authority_diagnostics"]["frame_storage"]
            require(storage["policy"] == policy, "wrong compiled policy")
            backings = storage["current"] + storage["history"]
            pages = [p["page"] for b in backings for p in b["pages"]]
            require(len(pages) == len(set(pages)), "physical private ownership overlaps")
            if policy == "retain":
                require(len(backings) == result["calls"]+1, "retained activation missing")
                values = {p["page"]:p["word"] for b in backings for p in b["pages"]}
                for v in observation["user_execution"]["views"]:
                    m, = v["members"]
                    name = next(name for name in NAMES if seq["member_artifact_ids"][name] == m["artifact_id"])
                    if name == "root_a": continue
                    start = m["image_base"]+symbols[name]["rva"]
                    for view,pc,a,w,s,value,physical in decode(observation["user_execution"]):
                        if view == v["id"] and s and start <= a < start+65536:
                            require(values.get(physical//4096) == value, "retained business bytes changed")
            else: require(not storage["history"], "reclaim archived history")
            result.update(history_backings=len(storage["history"]),private_pages=len(pages))
        resets = seq["e06_reset_observation"]["transactions"]
        require([r["transaction_id"] for r in resets] == [r["receipt"]["transaction_id"] for r in seq["transactions"][1:]], "missing reset snapshot")
        require(all(all(c["value"] == 0 for c in r["counts"]) for r in resets), "post-reclaim state not empty")
        expected_counts = {"views", "spans", "global_mappings", "private_owners", "slot_backings", "g5_store_active_lease"}
        if policy == "retain": expected_counts.add("lifetime_history")
        require(all(expected_counts <= {c["name"] for c in r["counts"]} for r in resets),
                "required authority/history/lease reset check missing")
        sides[policy] = results
        write(side/"verification.json",dict(status="PASS",results=results,output_sha256=sha(side/"output.json")))
    for left,right in zip(sides["retain"],sides["reclaim"]):
        for key in ("argument","calls","depth","frames","gas","grants","final_policy_calls"):
            require(left[key] == right[key], "P2 semantic/Gas mismatch: "+key)
    write(output/"verification.json",dict(status="PASS",results=sides,formal_performance_sampling=False,science_pass=False))


def run(output,build):
    output.mkdir(parents=True,exist_ok=False)
    for file in ("data-ranges.json","guard-ranges.json","shared-inputs.json"):
        shutil.copyfile(build/file,output/file)
    guards = json.loads((build / "guard-ranges.json").read_text())
    require(all(sha(build / (name + ".so")) == guards[name]["elf_sha256"] for name in NAMES),
            "frozen ELF changed")
    shutil.copyfile(BUDGET,output/"budget.json")
    write(output/"plan.json",dict(schema="txplane.e07.g5.p2-run.v1",common_budget_sha256=sha(BUDGET),build=str(build),steps=STEPS,timing_claim=False,
        sidecar_sha256={file:sha(output/file) for file in ("data-ranges.json","guard-ranges.json","shared-inputs.json")},
        artifact_manifest_sha256={policy:sha(build/policy/"artifacts.json") for policy in ("retain","reclaim")}))
    for policy in ("retain","reclaim"):
        side=output/policy;side.mkdir()
        artifacts=json.loads((build/policy/"artifacts.json").read_text())
        require(all(sha(a["path"]) == a["sha256"] for a in artifacts.values()), "artifact drift")
        write(side/"request.json",request(artifacts,output.name+"-"+policy,STEPS))
        command(side,"execute",[artifacts["driver"]["path"],"--workload-sequence",side/"request.json",side/"output.json"])
    verify_run(output)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","run","verify"))
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--build",type=Path)
    args=parser.parse_args()
    if args.action == "verify": verify_run(args.output.resolve())
    else:
        require(args.build is not None,"--build required")
        with exclusive(): (prepare if args.action == "prepare" else run)(args.output.resolve(),args.build.resolve())

if __name__ == "__main__": main()
