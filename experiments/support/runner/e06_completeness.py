"""Build-bound completeness for the three deployment paths, never all mechanisms.

The branch/member expectation comes from a frozen request and the producer's
actual parsed deployment input. Actual visits come independently from the Host
span/count recorder. Wrapper time remains residual, including after FULL here.
"""
from collections import Counter
from pathlib import Path

from t6_scan import encoded, read, require, sha

MODE = "deployment-v1"
REGISTRY_SCHEMA = "txplane.e06-deployment-registry.v2"
LEGACY_REGISTRY_SCHEMA = "txplane.e06-deployment-registry.v1"
OBSERVATION_SCHEMA = "txplane.e06-deployment-path.v1"
RUNNER_SOURCE = "chain/txplane-chain/src/chain/execution_core.rs"
LEGACY_RUNNER_SOURCE = "chain/txplane-chain/src/chain/runner.rs"
PATHS = ("chain.deploy_validate", "chain.deploy_normalize", "chain.deploy_publish")
FAMILIES = dict(zip(PATHS, ("auth", "load", "host/commit")))
SOURCE_SCOPE = {
    "chain.deploy_validate": "deployment resource/profile/artifact checks; BPA envelope and member verification",
    "chain.deploy_normalize": "deployment artifact/member normalization and material construction",
    "chain.deploy_publish": "deployment ledger publication, including BPA pending-domain construction",
}


def _hash(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _config(value):
    value = value if isinstance(value, dict) else {}
    configuration = value.get("configuration")
    return configuration if isinstance(configuration, dict) else {}


def has_deployment_proof(sequence):
    return (any(name in sequence for name in ("e06_path_registry", "e06_deployment_input"))
            or "e06_path_proof" in _config(sequence)
            or "e06_path_proof" in _config(sequence.get("execution_request"))
            or any(isinstance(row, dict) and "path_observation" in row
                   for row in sequence.get("host_stages", {}).get("transactions", [])))


def validate_input(value):
    require(isinstance(value, dict) and set(value) == {"kind", "member_count", "artifact_sha256"},
            "invalid frozen deployment input")
    require(value["kind"] in ("single", "bpa") and type(value["member_count"]) is int
            and 1 <= value["member_count"] <= 4096
            and (value["kind"] != "single" or value["member_count"] == 1)
            and _hash(value["artifact_sha256"]), "invalid deployment kind/member count/artifact")


def validate_registry(value, sequence):
    fields = {"schema", "scope", "driver_sha256", "kernel_sha256", "source_files_sha256",
              "runner_source_sha256", "paths"}
    require(isinstance(value, dict) and set(value) == fields
            and value["schema"] in (REGISTRY_SCHEMA, LEGACY_REGISTRY_SCHEMA)
            and value["scope"] == "deployment-only"
            and value["paths"] == list(PATHS), "unknown deployment registry/scope/paths")
    require(all(_hash(value[name]) for name in fields if name.endswith("sha256")),
            "invalid deployment registry identity")
    require(all(value[name] == sequence.get(name) for name in ("driver_sha256", "kernel_sha256")),
            "deployment registry differs from executed driver/Kernel")


def _binding(sequence, registry, frozen_input, binding):
    require(isinstance(binding, dict) and isinstance(binding.get("build"), dict)
            and isinstance(binding.get("source_files"), dict) and isinstance(binding.get("requests"), dict),
            "missing external deployment proof binding")
    build, files = binding["build"], binding["source_files"]
    require(all(registry[name] == build.get(name) for name in
                ("driver_sha256", "kernel_sha256", "source_files_sha256"))
            and sha(encoded(files)) == build["source_files_sha256"]
            and files.get(RUNNER_SOURCE if registry["schema"] == REGISTRY_SCHEMA
                          else LEGACY_RUNNER_SOURCE) == registry["runner_source_sha256"],
            "deployment proof differs from frozen build/source inventory")
    digest = sequence.get("request_sha256")
    require(_hash(digest), "invalid deployment frozen request SHA256")
    request = binding["requests"].get(digest)
    require(isinstance(request, dict) and sha(encoded(request)) == digest,
            "deployment proof lacks matching frozen request")
    require(request.get("cell_id") == sequence.get("cell_id")
            and request.get("sequence_id") == sequence.get("sequence_id")
            and encoded(request.get("execution")) == encoded(sequence.get("execution_request"))
            and encoded(request.get("e06_path_registry")) == encoded(registry)
            and encoded(request.get("e06_deployment_input")) == encoded(frozen_input),
            "deployment proof request/input/registry drift")
    for owner in (sequence, request):
        require("bpa_sha256" not in owner or owner["bpa_sha256"] == frozen_input["artifact_sha256"],
                "deployment proof names another artifact")


def validate_deployment(sequence, *, binding=None):
    """Validate raw evidence; absent external binding can never produce FULL.

    `binding` must come from the already validated build and frozen raw requests,
    not from the output being examined. Legacy inputs return None unchanged.
    """
    if not has_deployment_proof(sequence):
        return None
    from execution_symbol_timing import has_symbol_timing
    require(not has_symbol_timing(sequence), "symbol timing is diagnostic-only, not deployment completeness evidence")
    config = _config(sequence)
    probe = config.get("host_stage_probe")
    require(config.get("e06_path_proof") == MODE and probe in ("count", "coarse-v1", "trace")
            and encoded(config) == encoded(_config(sequence.get("execution_request"))),
            "deployment proof requires explicit matching count/trace configuration")
    require(not sequence.get("diagnostic", False), "deployment proof is not a diagnostic-only promotion")
    registry, frozen_input = sequence.get("e06_path_registry"), sequence.get("e06_deployment_input")
    validate_registry(registry, sequence)
    validate_input(frozen_input)
    if binding is not None:
        _binding(sequence, registry, frozen_input, binding)
    from stage_stats import validate_counts, validate_stages
    costs = validate_counts(sequence) if probe == "count" else validate_stages(sequence)
    require(sequence["host_stages"]["probe"] == probe, "deployment proof recorder mode differs")
    result = []
    for transaction, record, cost in zip(sequence["transactions"], sequence["host_stages"]["transactions"], costs):
        observation = record.get("path_observation")
        if transaction["role"] != "deploy":
            require("path_observation" not in record, "deployment proof attached to non-deployment transaction")
            continue
        fields = {"schema", "kind", "member_count", "artifact_sha256", "complete", "published", "error"}
        require(isinstance(observation, dict) and set(observation) == fields
                and observation["schema"] == OBSERVATION_SCHEMA
                and type(observation["complete"]) is bool and type(observation["published"]) is bool
                and (observation["error"] is None or isinstance(observation["error"], str)
                     and bool(observation["error"])), "invalid/missing deployment path observation")
        require(_hash(observation["artifact_sha256"])
                and observation["artifact_sha256"] == frozen_input["artifact_sha256"],
                "observed deployment artifact differs from frozen input")
        parsed = {name: observation[name] for name in ("kind", "member_count", "artifact_sha256")}
        incomplete_input = parsed["kind"] is None or parsed["member_count"] is None
        if incomplete_input:
            require(not observation["complete"] and not observation["published"] and observation["error"] is not None
                    and parsed["kind"] in (None, "single", "bpa")
                    and (parsed["member_count"] is None or type(parsed["member_count"]) is int
                         and 1 <= parsed["member_count"] <= 4096), "invalid unparsed deployment input")
        else:
            validate_input(parsed)
            require(parsed == frozen_input, "executed deployment branch/members differ from frozen input")
        members = frozen_input["member_count"]
        expected = dict(zip(PATHS, (1, 1, 1) if frozen_input["kind"] == "single" else (2 + members, members, 1)))
        visits = (Counter({row["name"]: row["count"] for row in record["counts"]}) if probe == "count"
                  else Counter(span["name"] for span in record["spans"]))
        observed = {name: visits.get(name, 0) for name in PATHS}
        issues = []
        if binding is None:
            issues.append("external frozen build/request binding is unavailable")
        if incomplete_input:
            issues.append("deployment input did not finish parsing")
        if transaction["receipt"]["raw_status"] != "Committed":
            issues.append("deployment did not commit")
        if not observation["complete"] or not observation["published"] or observation["error"] is not None:
            issues.append("deployment boundary/publication is incomplete")
        if observed != expected:
            issues.append("recorded path visits differ from frozen branch/member expectations")
        if set(visits) - set(PATHS) - {"chain.transaction", "chain.deploy"} or any(
                visits[name] != 1 for name in ("chain.transaction", "chain.deploy")):
            issues.append("deployment has missing, repeated or unexpected wrapper paths")
        result.append({"transaction_id": transaction["receipt"]["transaction_id"], "role": "deploy",
                       "status": "PARTIAL" if issues else "COUNTED_COMPLETE" if probe == "count" else "FULL",
                       "kind": frozen_input["kind"], "member_count": members,
                       "expected_counts": expected, "observed_counts": observed, "issues": issues,
                       "exclusive_ns": None if cost is None else {name: cost.get(name) for name in PATHS}})
    require(result, "deployment proof has no deployment transaction")
    return {"schema": "txplane.e06-deployment-completeness.v1", "scope": "deployment-only",
            "registry_bound": binding is not None, "all_mechanisms_complete": False,
            "registry_sha256": sha(encoded(registry)), "request_sha256": sequence.get("request_sha256"),
            "transactions": result,
            "limits": ["FULL covers only the three registered deployment paths and their visit counts",
                       "chain.deploy/chain.transaction wrapper residual is not explained by this proof",
                       "invoke/Kernel mechanisms and unmeasured arms are not covered"]}


def binding_from_run(run):
    """Read frozen inputs after the upstream capture/build checks have succeeded."""
    run = Path(run)
    requests = [read(path) for path in sorted((run / "raw").glob("*/request.json"))]
    return {"build": read(run / "config/build/build.json"),
            "source_files": read(run / "config/build/source-files.json"),
            "requests": {sha(encoded(request)): request for request in requests}}
