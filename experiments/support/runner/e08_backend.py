"""E08-E: independently check each native backend before comparing every transaction."""
import json
from pathlib import Path
import subprocess

from e01_build import sha
from e01_oracle import canonical, check, verify_result
from e08_adapter import artifacts_for

BACKENDS = ("software-mmu", "host-mmu")
ACTUAL = dict(zip(BACKENDS, ("SoftwareMmu", "HostMmu")))


def artifacts(run, binding):
    check(set(binding.get("backends", {})) == set(BACKENDS), "two frozen backends required")
    pairs = {backend: artifacts_for(run, binding["backends"][backend]) for backend in BACKENDS}
    for backend, (directory, manifest) in pairs.items():
        check(manifest["options"].get("memory_backend") == backend, "backend build selection differs")
        proof = json.loads((directory / "backend-features.json").read_text())
        check(proof["memory_backend"] == backend and proof["fallback"] is False, "backend capability proof missing")
        check(set(proof["resolved"]) == {"txplane-chain", "riscv32_vm"}, "backend feature graph incomplete")
        other = BACKENDS[1 - BACKENDS.index(backend)]
        for features in proof["resolved"].values():
            check({backend, backend + "-only"} <= set(features) and
                  not any(f.startswith(other) for f in features), "mixed backend capability")
    left, right = [pairs[b][1] for b in BACKENDS]
    check(left["source_files"] == right["source_files"], "backend source snapshots differ")
    for name in ("kernel.elf", "smoke.bpa"):
        check(left["artifacts"][name] == right["artifacts"][name], "backend guest/Kernel bytes differ: " + name)
    return pairs


def collect(run, sample, binding, env, expected):
    pairs = artifacts(run, binding)
    rows, commands = [], []
    for backend in BACKENDS:
        directory, _ = pairs[backend]
        folder = sample / backend
        folder.mkdir()
        refs = []
        for case in expected["cases"]:
            output = folder / (case + ".json")
            command = [str(directory / "txplane-e01"), str(directory / "kernel.elf"),
                       str(directory / "smoke.bpa"), case, str(output)]
            subprocess.run(command, env=env, check=True)
            commands.append(command)
            refs.append(dict(case_id=case, path=output.relative_to(sample).as_posix(), sha256=sha(output)))
        output = folder / "probes.json"
        command = [str(directory / "txplane-e08"), str(directory / "kernel.elf"),
                   str(directory / "smoke.bpa"), "E08-D", str(output)]
        subprocess.run(command, env=env, check=True)
        commands.append(command)
        rows.append(dict(backend=backend, terminals=refs,
            probes=dict(path=output.relative_to(sample).as_posix(), sha256=sha(output))))
    result = dict(schema_version=1, case_id="E08-E", run_kind="production-real",
        fixture_kind="production-deploy", terminal_status="recorded",
        seed=int(env["TXPLANE_SEED"]), iteration=int(env["TXPLANE_ITERATION"]), backends=rows)
    (sample / "result.json").write_text(json.dumps(result, sort_keys=True) + "\n")
    return commands


def load(sample, reference):
    target = (sample / reference["path"]).resolve()
    check(target.is_relative_to(sample.resolve()) and not Path(reference["path"]).is_absolute(), "unsafe backend raw path")
    check(sha(target) == reference["sha256"], "backend raw changed")
    return json.loads(target.read_text())


def verify(run, sample, binding, result, expected):
    # Import here to keep the ordinary A/B/C/D oracle independent of collection.
    from e08_oracle import verify_data, projection, deployment, digest
    pairs = artifacts(run, binding)
    check(result["case_id"] == "E08-E" and result["run_kind"] == "production-real" and
          result["fixture_kind"] == "production-deploy", "not native dual-backend evidence")
    rows = result["backends"]
    check(len(rows) == 2 and {r["backend"] for r in rows} == set(BACKENDS), "backend population differs")
    semantics, terminal_counts = {}, {}
    for row in rows:
        backend = row["backend"]
        _, manifest = pairs[backend]
        refs = row["terminals"]
        check(len(refs) == len(expected["cases"]) and {r["case_id"] for r in refs} == set(expected["cases"]),
              "backend termination matrix incomplete")
        projected = {}
        for ref in refs:
            raw = load(sample, ref)
            check(raw["case_id"] == ref["case_id"] and (raw["seed"], raw["iteration"]) ==
                  (result["seed"], result["iteration"]), "backend input repetition differs")
            verify_result(raw, expected)
            for variant in raw["variants"]:
                proof = variant["deployment"]
                deployment(proof, manifest)
                check(proof["memory_backend"] == ACTUAL[backend] and proof["backend_fallback"] is False,
                      "actual factory backend differs")
                spec = expected["cases"][ref["case_id"]][variant["variant"]]
                roles = ["execution", "followup", "fresh_engine"]
                if "failed_hcall" in spec:
                    roles.append("calibration")
                else:
                    check(variant.get("calibration") is None,
                          "unexpected calibration outside the registered HCALL budget case")
                for role in roles:
                    value = variant.get(role)
                    check(isinstance(value, dict), "required backend transaction missing: " + role)
                    key = ref["case_id"] + "/" + variant["variant"] + "/" + role
                    check(key not in projected, "duplicate backend transaction")
                    projected[key] = dict(transaction_sha256=value["transaction_sha256"], result=canonical(value))
        probes = load(sample, row["probes"])
        verify_data(probes, expected, manifest, sample, ["off", "count-only", "trace"])
        for variant in probes["variants"]:
            check(variant["deployment"]["memory_backend"] == ACTUAL[backend] and
                  variant["deployment"]["backend_fallback"] is False, "probe backend differs")
            for role in ("execution", "recovery"):
                value = variant[role]
                key = "probes/" + variant["history"] + "/" + variant["variant"] + "/" + role
                projected[key] = dict(transaction_bytes=value["transaction_bytes"], result=projection(value))
        semantics[backend] = projected
        terminal_counts[backend] = len(projected)
    left, right = [semantics[b] for b in BACKENDS]
    check(left.keys() == right.keys(), "backend transaction population differs")
    for key in left:
        check(left[key] == right[key], "backend transaction/ledger/fee mismatch: " + key)
    return dict(semantic_sha256=digest(left), diagnostics=dict(
        compared_transactions=len(left), raw_transactions=sum(terminal_counts.values()),
        backends=list(BACKENDS), fallback=False, termination_cases=len(expected["cases"]),
        probes=["off", "count-only", "trace"], scope="W-SMOKE registered writer and terminal recovery",
        representative_workloads="separately registered R08 group matrix", full_event="not-claimed"))
