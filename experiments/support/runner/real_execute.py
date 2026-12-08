#!/usr/bin/env python3
"""Run the frozen production driver, or gather same-batch recorded dependencies."""
import json
import os
from pathlib import Path
import subprocess
from real_evidence import CONTRACT, check_artifacts, file_digest, profile_path, read, require


def main():
    run = Path(os.environ["TXPLANE_RUN_DIR"])
    config = read(run / "config/effective.json")
    artifacts, manifest = check_artifacts(config)
    case = config["case"]["id"]
    eid = config["experiment_id"]
    directory = "e01-functional"
    require(eid == "E01", "E01-only driver")
    plan = Path(os.environ["TXPLANE_INPUT_DIR"]) / "experiments" / directory / "config/plan.json"
    out = Path(os.environ["TXPLANE_SAMPLE_DIR"]) / "result.json"
    if case != "E01-RESET":
        subprocess.run([str(artifacts / "driver"), str(artifacts), str(plan), case, str(out)], check=True)
        return
    # A reset/replay case is not another guest run. It verifies every recorded run.
    dependencies = []
    sources = []
    for child_id, location in config["real"]["dependencies"].items():
        child = profile_path(location, config["real"], run.parent)
        effective = read(child / "config/effective.json")
        require(effective["real"]["batch_id"] == config["real"]["batch_id"] and
                effective["profile"] == config["profile"] and
                effective["real"]["artifact_manifest_sha256"] == config["real"]["artifact_manifest_sha256"], "cross-batch/profile artifact reuse")
        seals = read(child / "checksums.json")["files"]
        for name, checksum in seals.items():
            require(file_digest(child / name) == checksum, f"dependency changed: {child_id}/{name}")
        candidates = []
        for attempt in (child / "raw").glob("*/attempt.json"):
            value = read(attempt)
            if value["seed"] == int(os.environ["TXPLANE_SEED"]) and value["iteration"] == int(os.environ["TXPLANE_ITERATION"]):
                if value["state"] == "executed" and value["returncode"] == 0:
                    candidates.append(attempt.parent / "result.json")
        require(len(candidates) == 1, f"missing/duplicate dependency sample: {child_id}")
        require(str(candidates[0].relative_to(child)) in seals, "unsealed dependency result")
        raw = read(candidates[0])
        require(raw["case_id"] == child_id, "wrong dependency case")
        dependencies.append(raw)
        reference = candidates[0].relative_to(run.parent) if "path_base" in config["real"] else candidates[0]
        sources.append({"case": child_id, "result": str(reference), "sha256": file_digest(candidates[0])})
    value = {"schema_version": 1, "contract": CONTRACT, "case_id": case, "suite_id": 7,
             "seed": int(os.environ["TXPLANE_SEED"]), "iteration": int(os.environ["TXPLANE_ITERATION"]),
             "run_kind": "production-real", "fixture_kind": "production-deploy", "terminal_status": "recorded",
             "kernel_sha256": manifest["artifacts"]["kernel.elf"], "bpa_sha256": manifest["artifacts"]["workload.bpa"],
             "plan_sha256": file_digest(plan), "dependencies": dependencies, "sources": sources}
    if "path_base" in config["real"]:
        value["path_base"] = config["real"]["path_base"]
    with out.open("x") as stream:
        json.dump(value, stream)


if __name__ == "__main__":
    main()
