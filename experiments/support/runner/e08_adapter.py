"""Collect E08 observations from frozen production drivers, without verdicts."""
import json
import os
from pathlib import Path
import subprocess

from e01_build import check_build_artifacts, sha


def artifacts_for(run, binding):
    path = (run / binding["artifacts"]).resolve()
    if not path.is_relative_to(run.parent.resolve()):
        raise ValueError("E08 artifact path outside profile archive")
    if sha(path / "manifest.json") != binding["artifact_manifest_sha256"]:
        raise ValueError("E08 artifact manifest changed")
    manifest = json.loads((path / "manifest.json").read_text())
    if manifest["suite_id"] != 7 or manifest["fallback"] != 0:
        raise ValueError("wrong Suite/fallback")
    for name, checksum in manifest["artifacts"].items():
        target = (path / name).resolve()
        if not target.is_relative_to(path) or sha(target) != checksum:
            raise ValueError("artifact changed: " + name)
    check_build_artifacts(path, manifest)
    return path, manifest


def main():
    run = Path(os.environ["TXPLANE_RUN_DIR"])
    sample = Path(os.environ["TXPLANE_SAMPLE_DIR"])
    config = json.loads((run / "config/effective.json").read_text())
    binding = config["e08"]
    artifacts, _ = artifacts_for(run, binding)
    case = config["case"]["id"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("TXPLANE_")}
    env.update(TXPLANE_SEED=os.environ["TXPLANE_SEED"], TXPLANE_ITERATION=os.environ["TXPLANE_ITERATION"])
    commands = []
    if case == "E08-E":
        from e08_backend import collect
        expected = json.loads((Path(os.environ["TXPLANE_INPUT_DIR"]) /
                               "experiments/e01-functional/expected/w-smoke-v1.json").read_text())
        commands = collect(run, sample, binding, env, expected)
    elif case == "E08-B":
        expected = json.loads((Path(os.environ["TXPLANE_INPUT_DIR"]) /
                               "experiments/e01-functional/expected/w-smoke-v1.json").read_text())
        files = []
        for terminal in expected["cases"]:
            output = sample / (terminal + ".json")
            command = [str(artifacts / "txplane-e01"), str(artifacts / "kernel.elf"),
                       str(artifacts / "smoke.bpa"), terminal, str(output)]
            subprocess.run(command, env=env, check=True)
            commands.append(command)
            files.append({"case_id": terminal, "path": output.name, "sha256": sha(output)})
        result = {"schema_version": 1, "case_id": case, "run_kind": "production-real",
                  "fixture_kind": "production-deploy", "terminal_status": "recorded",
                  "seed": int(env["TXPLANE_SEED"]), "iteration": int(env["TXPLANE_ITERATION"]),
                  "terminal_files": files}
        (sample / "result.json").write_text(json.dumps(result, sort_keys=True) + "\n")
    else:
        command = [str(artifacts / "txplane-e08"), str(artifacts / "kernel.elf"),
                   str(artifacts / "smoke.bpa"), case, str(sample / "result.json")]
        subprocess.run(command, env=env, check=True)
        commands.append(command)
    (sample / "provenance.json").write_text(json.dumps({
        "batch_id": binding["batch_id"], "artifact_manifest_sha256": binding["artifact_manifest_sha256"],
        "commands": commands, "returncode": 0, "result_sha256": sha(sample / "result.json")}, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
