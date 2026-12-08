"""G5 P1 fixed-build real guest admission; diagnostic, never performance samples."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from e07_g5_p0 import ROOT, BUDGET, GAS_LIMIT, command, request, sha, write
from e07_g5_oracle import verify
from performance_host import exclusive
from sensitive_evidence import decode
from t6_scan import require


def prepare(output, baseline, *, compiler=None):
    output.mkdir(parents=True, exist_ok=False)
    require(sha(baseline / "artifacts.json") == json.loads(BUDGET.read_text())["artifact_input_sha256"],
            "baseline differs from the frozen P0 artifact admission")
    old = json.loads((baseline / "artifacts.json").read_text())
    common = {}
    for key in ("kernel", "bpa", "guard"):
        artifact = old[key]
        require(sha(artifact["path"]) == artifact["sha256"], "P0 artifact drift")
        destination = output / Path(artifact["path"]).name
        shutil.copyfile(artifact["path"], destination)
        common[key] = dict(path=str(destination), sha256=sha(destination))
    shutil.copyfile(baseline / "data-ranges.json", output / "data-ranges.json")
    for name in ("frame_b", "frame_c"):
        shutil.copyfile(baseline / (name + ".so"), output / (name + ".so"))
    for policy in ("retain", "reclaim"):
        variant = output / policy
        variant.mkdir()
        features = ["software-mmu-only", "workload-measurement", "e07-lifetime-"+policy, "e07-probe-count"]
        compiler = compiler or ROOT / "target/e07-g5-p1/compiler"
        # Cargo's JSON includes actual rustc feature cfgs/artifact identities; preserve it.
        args = ["cargo", "build", "-p", "txplane-chain", "--bin", "txplane-contract-runner",
                "--offline", "--locked", "--message-format=json", "--features", ",".join(features),
                "--target-dir", str(compiler)]
        command(variant, "build", args)
        driver = variant / "txplane-contract-runner"
        shutil.copyfile(compiler / "debug/txplane-contract-runner", driver)
        driver.chmod(0o755)
        command(variant, "build-info", [driver, "--g5-build-info"])
        info = json.loads((variant / "build-info.log").read_text())
        require(info["policy"] == policy and info["probe"] == "count" and info["software_only"], "compiled build info mismatch")
        messages = [json.loads(line) for line in (variant / "build.log").read_text().splitlines() if line.startswith('{')]
        resolved = {m["target"]["name"]: m["features"] for m in messages if m.get("reason") == "compiler-artifact" and m["target"]["name"] in ("txplane_chain", "riscv32_vm")}
        require("e07-lifetime-"+policy in resolved["riscv32_vm"], "VM feature not resolved")
        require("e07-lifetime-"+({"retain":"reclaim", "reclaim":"retain"}[policy]) not in resolved["riscv32_vm"], "mixed lifetime cfg")
        write(variant / "build-fingerprint.json", dict(requested_features=features, resolved_features=resolved,
            common_budget_sha256=sha(BUDGET), baseline_manifest_sha256=sha(baseline / "artifacts.json"),
            info=info, driver_sha256=sha(driver)))
        write(variant / "artifacts.json", {**common, "driver":dict(path=str(driver), sha256=sha(driver))})
    (output / "source.patch").write_bytes(subprocess.check_output([
        "git", "diff", "--binary", "--", ".", ":(exclude)vm/scripts/e2e-txplane-t6-t8.sh",
        ":(exclude)vm/scripts/test_t6_t8_gate_integrity.py"], cwd=ROOT))


def verify_run(output):
    plan = json.loads((output / "plan.json").read_text())
    budget = json.loads(BUDGET.read_text())
    require(sha(BUDGET) == plan["common_budget_sha256"], "common budget changed")
    require(sha(output / "budget.json") == plan["common_budget_sha256"], "recorded budget changed")
    sides = {}
    for policy in ("retain", "reclaim"):
        run = output / policy
        req = json.loads((run / "request.json").read_text())
        sequence = json.loads((run / "output.json").read_text())
        artifacts = json.loads((Path(plan["build"]) / policy / "artifacts.json").read_text())
        require(req == request(artifacts, output.name+"-"+policy, plan["steps"]), "frozen inputs/configuration changed")
        require(sequence["driver_sha256"] == artifacts["driver"]["sha256"], "producer driver differs")
        require(sequence["request_sha256"] == sha(run / "request.json"), "request differs")
        require(sequence["bpa_sha256"] == req["bpa_sha256"] and sequence["kernel_sha256"] == req["kernel_sha256"], "producer artifacts differ")
        results = verify(sequence, req, json.loads((output / "data-ranges.json").read_text()), budget, backing_policy=policy)
        for row, result in zip(sequence["transactions"][1:], results):
            observation = row["receipt"]["workload_observation"]
            storage = observation["authority_diagnostics"]["frame_storage"]
            require(storage["policy"] == policy, "compiled strategy differs")
            records = storage["current"] + storage["history"]
            page_values = {p["page"]: p["word"] for b in records for p in b["pages"]}
            all_pages = [p["page"] for b in records for p in b["pages"]]
            require(len(all_pages) == len(set(all_pages)), "backing page ownership overlaps")
            require(len({b["local_id"] for b in records}) == len(records), "local backing ID overlaps")
            user = observation["user_execution"]
            symbols = json.loads((output / "data-ranges.json").read_text())
            members = sequence["member_artifact_ids"]
            stores = []
            for view in user["views"]:
                for member in view["members"]:
                    for name in ("frame_b", "frame_c"):
                        if member["artifact_id"] != members[name]:
                            continue
                        start = member["image_base"] + symbols[name]["rva"]
                        stores += [(p//4096, value) for v,pc,a,w,s,value,p in decode(user)
                                   if v == view["id"] and s and start <= a < start+65536]
            if policy == "retain":
                require(all(page_values.get(p) == word for p,word in stores), "retained real business bytes changed or disappeared")
                require(len(records) == result["calls"] + 1, "one physical backing per activation missing")
            else:
                require(not storage["history"], "reclaim unexpectedly archives")
            result.update(history_backings=len(storage["history"]), private_backings=len(records),
                          archived_store_leases=sum(b["leased"] for b in storage["history"]),
                          unique_private_pages=len(all_pages), private_bytes=len(all_pages)*4096,
                          retained_content_verified=policy == "retain")
        resets = sequence["e06_reset_observation"]["transactions"]
        require([r["transaction_id"] for r in resets] ==
                [t["receipt"]["transaction_id"] for t in sequence["transactions"][1:]],
                "post-reclaim execution transaction snapshot missing")
        for reset in resets:
            counts = {r["name"]: r["value"] for r in reset["counts"]}
            require(counts.get("g5_store_active_lease") == 0, "Factory lease remains active")
            require(all(value == 0 for value in counts.values()), "post-reclaim authority is not empty")
            if policy == "retain":
                require(counts.get("lifetime_history") == 0, "history container not reclaimed")
        sides[policy] = results
        write(run / "verification.json", dict(status="PASS", results=results, output_sha256=sha(run / "output.json")))
    for left,right in zip(sides["retain"], sides["reclaim"]):
        for key in ("argument", "calls", "depth", "frames", "gas", "grants", "final_policy_calls"):
            require(left[key] == right[key], "semantic/Gas mismatch: "+key)
    write(output / "verification.json", dict(status="PASS", common_budget_sha256=sha(BUDGET),
        results=sides, formal_performance_sampling=False, science_pass=False))


def run(output, build):
    output.mkdir(parents=True, exist_ok=False)
    steps = [(arg, GAS_LIMIT, "measure", "Committed") for arg in (1,8,3,4,8)]
    write(output / "plan.json", dict(schema="txplane.e07.g5.p1-run.v1", common_budget_sha256=sha(BUDGET),
        build=str(build), steps=steps, timing_claim=False))
    shutil.copyfile(build / "data-ranges.json", output / "data-ranges.json")
    shutil.copyfile(BUDGET, output / "budget.json")
    for policy in ("retain", "reclaim"):
        side = output / policy
        side.mkdir()
        artifacts = json.loads((build / policy / "artifacts.json").read_text())
        require(all(sha(a["path"]) == a["sha256"] for a in artifacts.values()), "artifact hash drift")
        req = request(artifacts, output.name+"-"+policy, steps)
        write(side / "request.json", req)
        command(side, "execute", [artifacts["driver"]["path"], "--workload-sequence", side / "request.json", side / "output.json"])
    verify_run(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "run", "verify"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    if args.action == "verify":
        verify_run(output)
    else:
        require(args.build is not None, "--build required")
        with exclusive():
            (prepare if args.action == "prepare" else run)(output, args.build.resolve())


if __name__ == "__main__":
    main()
