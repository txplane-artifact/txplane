"""Independent E08 oracle; reuse the frozen W-SMOKE specification, never driver verdicts."""
import hashlib
import json
import os
from pathlib import Path
import sys

from e01_build import sha
from e01_oracle import check, transaction, verify_result, canonical, once, events
from e08_adapter import artifacts_for
from probe_counts import verify_counts


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def profile(execution):
    values = [once(execution, kind)["digest"] for kind in
              ("ActiveRevisionPrepared", "ProfileSealPrepared")]
    check(all(isinstance(v, list) and len(v) == 32 for v in values), "missing profile identity")
    return values


def projection(execution):
    # Raw IDs/addresses, caches and diagnostic time never enter the replay digest.
    receipt = execution["receipt"]
    frames = {}
    event_rows = [dict(e, frame=frames.setdefault(e["frame"], len(frames))) for e in receipt["events"]]
    return {"before": execution["before"], "after": execution["after"],
            "status": receipt["status"], "gas": receipt["gas_consumed"], "fee": receipt["fee"],
            "failure": receipt["failure"], "events": event_rows,
            "changed": receipt["changed_objects"], "created": receipt["created_objects"],
            "deleted": receipt["deleted_objects"]}


def deployment(proof, manifest):
    check(proof["suite_id"] == 7 and proof["receipt"]["status"] == "Committed" and
          proof["entry_metadata_derived"] is True and len(proof["dependencies"]) == 1,
          "missing production deployment")
    backend = manifest.get("options", {}).get("memory_backend")
    if backend:
        actual = {"software-mmu": "SoftwareMmu", "host-mmu": "HostMmu"}[backend]
        check(proof.get("memory_backend") == actual and proof.get("backend_fallback") is False,
              "actual factory does not match compiled backend")
    check(proof["kernel_sha256"] == manifest["artifacts"]["kernel.elf"] and
          proof["bpa_sha256"] == manifest["artifacts"]["smoke.bpa"], "wrong deployed artifacts")


def verify_data(result, expected, manifest, sample, probe_modes=None):
    case = result["case_id"]
    check(result["schema_version"] == 1 and result["run_kind"] == "production-real" and
          result["fixture_kind"] == "production-deploy", "not production evidence")
    semantics = {}
    diagnostics = {}
    if case == "E08-A":
        rows = result["variants"]
        check(len(rows) == 3 and {r["variant"] for r in rows} == {"warm", "partial-hit", "evicted"}, "cache coverage incomplete")
        keys = set()
        for row in rows:
            deployment(row["deployment"], manifest)
            prefix, actual, reference = (row[n] for n in ("prefix", "actual", "reference"))
            for execution in (prefix, actual, reference):
                transaction(execution, {"scenario": 0, "terminal": "Completed"}, expected)
            check(prefix["before"] == {"object": expected["object"], "gas": expected["gas"]}, "wrong frozen pre-state")
            check(actual["before"] == reference["before"] == prefix["after"], "different replay pre-state")
            check(actual["transaction_bytes"] == reference["transaction_bytes"], "different replay input")
            check(profile(actual) == profile(reference) == profile(prefix), "different replay profile")
            check(canonical(actual) == canonical(reference), "cache changes semantics")
            check(len(events(actual, "EngineReused")) == 1 and not events(reference, "EngineReused"), "missing warm/cold engine evidence")
            flags = {"warm": (False, False), "partial-hit": (True, False), "evicted": (True, True)}[row["variant"]]
            check((row["evict_objects"], row["evict_domains"]) == flags, "wrong eviction treatment")
            before, after = row["builds_before"], row["builds_after"]
            check(len(before) == len(after) == 2 and all(type(v) is int and v >= 0 for v in before + after), "invalid cache counters")
            # Domain templates must rebuild only when explicitly evicted.
            check(after[1] >= before[1] and (after[1] > before[1]) == flags[1], "domain treatment did not execute")
            check(after[0] >= before[0], "object counter decreased")
            key = digest({"transaction": actual["transaction_bytes"], "before": actual["before"], "profile": profile(actual)})
            keys.add(key)
            semantics[row["variant"]] = canonical(actual)
            diagnostics[row["variant"]] = {"builds_before": before, "builds_after": after}
        check(len(keys) == 1 and len({digest(v) for v in semantics.values()}) == 1, "cache matrix mixed replay keys")
    elif case == "E08-B":
        files = result["terminal_files"]
        check(len(files) == len(expected["cases"]) and {f["case_id"] for f in files} == set(expected["cases"]), "missing/duplicate terminal history")
        for entry in files:
            path = (sample / entry["path"]).resolve()
            check(path.parent == sample.resolve() and path.name == entry["case_id"] + ".json", "unsafe terminal path")
            check(sha(path) == entry["sha256"], "terminal evidence changed")
            raw = json.loads(path.read_text())
            check(raw["case_id"] == entry["case_id"] and (raw["seed"], raw["iteration"]) == (result["seed"], result["iteration"]), "mixed terminal sample identity")
            for row in raw["variants"]:
                deployment(row["deployment"], manifest)
            # Checks actual reset counters, revoked views, private data via guest
            # read-before-write, fees, no partial effects and cold follow-up.
            semantics[entry["case_id"]] = verify_result(raw, expected)
    elif case == "E08-C":
        rows = result["variants"]
        names = {"historical", "height-14", "height-15", "height-20", "height-22"}
        check(len(rows) == len(names) and {r["variant"] for r in rows} == names, "history coverage incomplete")
        for row in rows:
            deployment(row["deployment"], manifest)
            actual, reference = row["actual"], row["reference"]
            for execution in (actual, reference):
                transaction(execution, {"scenario": 0, "terminal": "Completed"}, expected)
                check(execution["before"] == {"object": expected["object"], "gas": expected["gas"]}, "wrong historical pre-state")
            check(actual["transaction_bytes"] == reference["transaction_bytes"] and
                  profile(actual) == profile(reference) and canonical(actual) == canonical(reference), "history replay drift")
            if row["variant"] != "historical":
                check(row["variant"] == "height-" + str(row["height"]) and row["schedule"] == [20, 22, 15], "wrong activation schedule")
                check(row["version_after"] == row["version_before"] + 3 and row["unauthorized_rejected"] is True, "governance setup failed")
            semantics[row["variant"]] = {"profile": profile(actual), "result": canonical(actual)}
        # Future schedule must not change the active revision before height 15.
        check(semantics["historical"]["profile"][0] == semantics["height-14"]["profile"][0], "future update activated early")
        diagnostics["scope"] = "same-release scheduling via governance API; not a new-semantics governance transaction/H3 proof"
    elif case == "E08-D":
        modes = probe_modes or ["off", "trace"]
        rows = result["variants"]
        histories={"success":expected["cases"]["E01-SUCCESS"]["success"],
                   "root-panic":expected["cases"]["E01-PANIC"]["root"],
                   "worker-panic":expected["cases"]["E01-PANIC"]["worker"],
                   "instruction-oog":expected["cases"]["E01-OOG"]["instruction"],
                   **{k:expected["cases"]["E01-USER-TRAP"][k] for k in ("access","nx","cross-domain","buffer")}}
        check(len(rows)==len(modes)*len(histories) and {(r["history"],r["variant"]) for r in rows}==
              {(h,m) for h in histories for m in modes},"probe terminal matrix incomplete/duplicate")
        for history,spec in histories.items():
            by_mode={r["variant"]:r for r in rows if r["history"]==history}
            for name,row in by_mode.items():
                deployment(row["deployment"],manifest)
                check(row["observer_attached"] is (name=="trace") and row["controller_attached"] is (name=="trace"),"off path still instrumented")
                check(type(row["diagnostic_elapsed_ns"]) is int and row["diagnostic_elapsed_ns"]>0,"missing timing")
                check(row["execution"]["after"]==row["recovery"]["before"],"recovery restarted ledger")
            projections=[]
            for phase,case_spec in (("execution",spec),("recovery",histories["success"])):
                traced,plain=(by_mode[m][phase] for m in ("trace","off"))
                transaction(traced,case_spec,expected)
                check(traced["transaction_bytes"]==plain["transaction_bytes"],"probe input drift")
                check(projection(traced)==projection(plain),"probe changes state/effects/Gas/Fee/events/status")
                for mode in modes:
                    candidate=by_mode[mode][phase]
                    check(candidate['transaction_bytes']==traced['transaction_bytes'] and
                          projection(candidate)==projection(traced),'probe semantic/input drift')
                    if mode=='count-only':
                        verify_counts(candidate['probe_counts'],2 if phase=='execution' else 3,executed=True)
                    else:
                        check(candidate.get('probe_counts') is None,'unexpected count recorder')
                projections.append(projection(traced))
            check(by_mode["trace"]["execution"]["before"]=={"object":expected["object"],"gas":expected["gas"]},"wrong probe pre-state")
            semantics[history]=projections
            off,trace=(by_mode[m]["diagnostic_elapsed_ns"] for m in ("off","trace"))
            diagnostics[history]={"off_ns":off,"trace_ns":trace,"ratio":trace/off}
        diagnostics.update(timing_scope="paired terminal and recovery sequence; diagnostic only",counter_availability="PMU-unavailable",
                           count_only="named-sites" if "count-only" in modes else "not-supported",full_event_mode="not-separately-supported",
                           missing_workloads=["E04","E06","E07"],application_pairs="E09 raw contains independent transfer and counter read/write off/trace pairs")
    else:
        raise ValueError("unknown E08 native oracle")
    return {"semantic_sha256": digest(semantics), "diagnostics": diagnostics}


def verify_sample(run, sample):
    config = json.loads((run / "config/effective.json").read_text())
    _, manifest = artifacts_for(run, config["e08"])
    inputs = run / "config/inputs"
    for name in ("e08_adapter.py", "e08_oracle.py", "e01_oracle.py"):
        relative = "experiments/support/runner/" + name
        check(sha(inputs / relative) == manifest["source_files"][relative], "oracle/adapter differs from build snapshot")
    expected = json.loads((inputs / "experiments/e01-functional/expected/w-smoke-v1.json").read_text())
    raw = json.loads((sample / "result.json").read_text())
    check(raw["case_id"] == config["case"]["id"], "wrong case")
    provenance = json.loads((sample / "provenance.json").read_text())
    check(provenance["batch_id"] == config["e08"]["batch_id"] and provenance["returncode"] == 0 and
          provenance["artifact_manifest_sha256"] == config["e08"]["artifact_manifest_sha256"] and
          provenance["result_sha256"] == sha(sample / "result.json"), "provenance mismatch")
    probe_spec=inputs / "experiments/e08-consistency/expected/probes.json"
    modes=json.loads(probe_spec.read_text())['modes'] if probe_spec.exists() else None
    if raw["case_id"] == "E08-E":
        from e08_backend import verify
        relative = "experiments/support/runner/e08_backend.py"
        check(sha(inputs / relative) == manifest["source_files"][relative], "backend oracle differs from source")
        result = verify(run, sample, config["e08"], raw, expected)
    else:
        result = verify_data(raw, expected, manifest, sample, modes)
    # Pin the replay environment independently of diagnostic timing/addresses.
    # Per-variant raw retains exact transaction/pre-state and actual profile digests.
    result["replay_key"] = digest({"adapter_protocol": "W-SMOKE-registered-writer-v2/Suite7",
        "artifacts": manifest["artifacts"], "source": manifest["source_files"],
        "TraceLevel": config["abi_trace_level"], "seed": raw["seed"],
        "resource_budget": {k: config["profile"][k] for k in ("timeout_seconds", "memory_mb", "cpus")}})
    return result


def main():
    try:
        run, sample = Path(os.environ["TXPLANE_RUN_DIR"]), Path(os.environ["TXPLANE_SAMPLE_DIR"])
        raw = json.loads((sample / "result.json").read_text())
        check((raw["seed"], raw["iteration"]) == (int(os.environ["TXPLANE_SEED"]), int(os.environ["TXPLANE_ITERATION"])), "wrong sample repetition")
        result = verify_sample(run, sample)
        print(json.dumps({"schema_version": 1, "status": "pass", "reason": "scoped production replay gate; no claim credit", **result}))
    except (OSError, ValueError, KeyError, TypeError, IndexError, StopIteration) as error:
        print(json.dumps({"schema_version": 1, "status": "semantic-fail", "reason": str(error)}))
        sys.exit(1)


if __name__ == "__main__":
    main()
