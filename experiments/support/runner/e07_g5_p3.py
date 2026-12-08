"""G5 P3 Depth2 (N=3, D=2): old effects, Slot reuse, final allow/deny."""
import argparse
import json
from pathlib import Path
import shutil
import struct

from e07_g5_p0 import ROOT, BUDGET, GAS_LIMIT, command, request, sha, write
from e07_g5_oracle import ranges
from e07_g5_scenarios import scene, coverage
from performance_host import exclusive
from t6_scan import require

PROJECT = ROOT / "contract-examples/txplane_frame_reuse_p3"
SCENE = scene((3).to_bytes(4, "little").hex())
PURPOSES = ["old UPDATE attribution after Slot reuse and final whole-batch decision",
            "repeat to verify continuous ledger/Factory after previous commit or final rejection"]

def policy_config(decision):
    # An empty ledger allocates B's type 1, then A's type 7 in BPA order.
    # The independent checker verifies both values against the real deployment.
    require(decision in ('allow', 'deny'), 'unknown G5 final decision')
    return struct.pack('<III', int(decision == 'allow'), 0x80000000, 0x80000001)


def prepare(output, baseline=None):
    import e07_g5_current as current
    import e07_r06_build as build
    from e07_g5_workload import features

    require(SCENE["slug"] in output.name,"build directory must contain actual scene N/D")
    if baseline is not None:
        # Older invocations supplied P0 as a comparison anchor. Its Kernel and
        # fixed snapshot budget cannot be used to execute today's registered guest.
        require(sha(baseline/"artifacts.json") == json.loads(BUDGET.read_text())["artifact_input_sha256"],
                "baseline differs from the frozen P0 artifact admission")
    output.mkdir(parents=True, exist_ok=False)
    fixture = output/"p3"
    names = ("frame_b", "frame_c", "root_a")
    build.fixture(fixture, "contract-examples/txplane_frame_reuse_p3", names)
    kernel = fixture/"kernel.elf"
    for name in names:
        shutil.copy2(fixture/(name+".so"), output/(name+".so"))
    write(output/"data-ranges.json", ranges(fixture/"work"))
    write(output/"shared-inputs.json", dict(guest_sha256=sha(PROJECT/"guest.rs"),
                                           linker_sha256=sha(PROJECT/".platform/txplane-domain.ld")))
    write(output/"budget.json", current.budget())
    current.test_lineage_policy(output)
    lineage = current.build_policy(output, "lineage", PROJECT.name, "g5_lineage_guard")
    current.pack_policies(output, "p3", lineage, kernel, output)
    for policy in ("retain", "reclaim"):
        side = output/policy
        build.host(side, features(policy+"-count"))
        write(side/"artifacts.json", {name:current.artifact(path) for name,path in
            (("driver",side/"driver"),("kernel",kernel),("bpa",fixture/"guest.bpa"),("guard",output/"allow.txar"))})
    write(output/"p3-workload-contract.json",dict(schema="txplane.e07.g5.p3-build.v3",scene=SCENE,
        common_budget_sha256=sha(output/"budget.json"),
        object_imports=1,expected_grants_per_transaction=3,entry_bound_policies=0,system_final_policies=1,
        lineage_guard_elf_sha256=sha(lineage),
        extension="one imported RW 4096-byte object, one derived Grant, one root CREATE/transfer, two events; same on both backing sides",
        lineage="ordinary UPDATE written only by Frame 1; final policy after B/C/B return",
        policy="same g5_lineage_guard ELF/module 49 validates old UPDATE epochs and returned old/later B histories; config 1 allows, 0 denies77; invalid lineage denies79; one system binding, zero entry bindings",
        unchanged="Gas/Fee price, backend geometry, Slot/depth/history/Grant/policy capacities, heaps/stacks, copy limits",
        timing_claim=False))


def make_request(artifacts, identity, decision):
    steps=[(SCENE["argument"],GAS_LIMIT,"measure","Committed" if decision=="allow" else "Deny77")]*2
    value=request(artifacts,identity,steps)
    value.update(workload="sensitive",genesis="rw-zero",object_bytes=4096)
    for step in value["steps"]: step["access"]="Write"
    return value


def run(output,build):
    require(SCENE["slug"] in output.name,"run directory must contain actual scene N/D")
    schema = json.loads((build/"p3-workload-contract.json").read_text()).get("schema")
    require(schema == "txplane.e07.g5.p3-build.v3", "P3 requires the registered-type workload build")
    output.mkdir(parents=True,exist_ok=False)
    for file in ("data-ranges.json","shared-inputs.json","p3-workload-contract.json"):
        shutil.copyfile(build/file,output/file)
    budget = build/"budget.json"
    shutil.copyfile(budget,output/"budget.json")
    write(output/"plan.json",dict(schema="txplane.e07.g5.p3-run.v3",build=str(build),scene=SCENE,
        purposes=PURPOSES,common_budget_sha256=sha(budget),formal_performance_sampling=False,
        sidecar_sha256={f:sha(output/f) for f in ("data-ranges.json","shared-inputs.json","p3-workload-contract.json")},
        manifests={p:sha(build/p/"artifacts.json") for p in ("retain","reclaim")},
        guard_sha256={d:sha(build/(d+".txar")) for d in ("allow","deny")},
        elf_sha256={n:sha(build/(n+".so")) for n in ("root_a","frame_b","frame_c")},
        planned_coverage=coverage([dict(scene=SCENE)])))
    for policy in ("retain","reclaim"):
        for decision in ("allow","deny"):
            side=output/(SCENE["slug"]+"-"+policy+"-"+decision);side.mkdir()
            artifacts=json.loads((build/policy/"artifacts.json").read_text())
            artifacts["guard"]=dict(path=str(build/(decision+".txar")),sha256=sha(build/(decision+".txar")))
            require(all(sha(a["path"])==a["sha256"] for a in artifacts.values()),"artifact drift")
            write(side/"artifacts.json",artifacts)
            req=make_request(artifacts,side.name,decision)
            write(side/"request.json",req)
            write(side/"scene-plan.json",dict(scene=scene(req["steps"][0]["payload_hex"]),purposes=PURPOSES))
            command(side,side.name+"-execute",[artifacts["driver"]["path"],"--workload-sequence",side/"request.json",side/"output.json"])
    verify_run(output)


def verify_run(output):
    from e07_g5_p3_oracle import verify_run as check
    return check(output)


def regress(output):
    require(SCENE["slug"] in output.name,"regression directory must contain scene N/D")
    output.mkdir(parents=True,exist_ok=False)
    prefix=SCENE["slug"]
    command(output,prefix+"-oracle-regressions",["python3","-B","-m","unittest","discover",
        "-s","experiments/support/runner/tests","-p","test_e07_g5*.py","-v"])
    for policy in ("retain","reclaim"):
        command(output,prefix+"-"+policy+"-VM-G5",["cargo","test","-p","riscv32_vm","--lib",
            "--features","e07-lifetime-"+policy+",test-support,workload-measurement","g5_","--offline"])
        command(output,prefix+"-"+policy+"-Chain",["cargo","test","-p","txplane-chain","--lib",
            "--features","software-mmu-only,workload-measurement,e07-lifetime-"+policy+",e07-probe-count","--offline"])
    command(output,prefix+"-Kernel-serial",["cargo","+nightly-2025-11-25","test","--lib",
        "--target","x86_64-unknown-linux-gnu","--offline","--","--test-threads=1"],ROOT/"kernel")
    write(output/"verification.json",dict(status="PASS",context=SCENE,
        purpose="native/oracle regression supporting P3, not additional real guest scene coverage",formal_performance_sampling=False))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("prepare","run","verify","regress"));p.add_argument("--output",type=Path,required=True)
    p.add_argument("--build",type=Path);args=p.parse_args()
    if args.action=="verify": verify_run(args.output.resolve())
    elif args.action=="regress":
        with exclusive(): regress(args.output.resolve())
    elif args.action=="prepare":
        with exclusive(): prepare(args.output.resolve(),args.build.resolve() if args.build else None)
    else:
        require(args.build is not None,"--build required for run")
        with exclusive(): run(args.output.resolve(),args.build.resolve())


if __name__=="__main__": main()
