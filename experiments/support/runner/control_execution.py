"""E04 execution identities and measured budgets; no evidence or PASS caching."""
import copy
import math
import os
from pathlib import Path

from control_inventory import digest, require

TARGET_SECONDS = {"quick": 300, "paper": 3600, "offline": 600}


def driver_environment():
    """The parent owns launch settings; the driver accepts no runtime overrides.

    Preserve every semantic TXPLANE_* variable so the driver's existing strict
    rejection still exposes accidental execution overrides.
    """
    from e05_comp import DRIVER_LAUNCH_SETTINGS, strip_build_parallelism
    environment=dict(os.environ)
    for name in DRIVER_LAUNCH_SETTINGS:
        environment.pop(name,None)
    strip_build_parallelism(environment)
    return environment


def execution_union(requests):
    """Share execution only when all producer inputs and conditions agree.

    Case labels and predictions belong to consumers. Everything else, including
    unknown future input fields, participates in identity. A history recipe is
    indivisible. Distinct seeds and probe/cache/mutation conditions never merge.
    The caller retains each consumer's independent oracle and raw reference.
    """
    executions, consumers = {}, []
    for request in requests:
        require(request.get("vectors"), "empty execution request")
        common = {k: copy.deepcopy(v) for k, v in request.items() if k != "vectors"}
        for vector in request["vectors"]:
            require(vector.get("id") and vector.get("case_ids"), "unlabelled E04 vector")
            inputs = {k: copy.deepcopy(v) for k, v in vector.items()
                      if k not in {"id", "case_ids", "path_targets", "family", "expected"}}
            key = digest(dict(request=common, vector=inputs))
            if key not in executions:
                executions[key] = dict(id=key, request=common, vector=inputs,
                                       representative_id=vector["id"], consumers=[])
            for case in vector["case_ids"]:
                consumer = dict(case_id=case, vector_id=vector["id"], seed=request["seed"], execution=key,
                                path_targets=copy.deepcopy(vector.get("path_targets", [])))
                require(consumer not in consumers, "duplicate E04 evidence obligation")
                consumers.append(consumer)
                executions[key]["consumers"].append(len(consumers) - 1)
    require(consumers, "empty E04 execution union")
    return dict(schema="txplane.control-execution-union.v1", executions=list(executions.values()),
                consumers=consumers, independent_samples=len(executions),
                logical_obligations=len(consumers), no_multiple_independent_sample_credit=True)


def deployment_key(execution):
    """Never reuse a deployment across configuration, injection or seed changes."""
    common, vector = execution["request"], execution["vector"]
    return digest(dict(request=common,
                       vector_conditions={k: v for k, v in vector.items() if k != "recipe"},
                       step_injections=[{k: v for k, v in step.items() if k in {"fault", "fault_owner"}}
                                        for step in vector.get("recipe", {}).get("steps", [])]))


def host_budget(requested=4, *, affinity=None, memory_bytes=None, topology_root=Path("/sys/devices/system/cpu")):
    require(type(requested) is int and 1 <= requested <= 4, "E04 uses at most four physical cores")
    cpus = sorted(os.sched_getaffinity(0) if affinity is None else affinity)
    require(cpus, "no allowed CPU")
    physical, unknown = {}, []
    for cpu in cpus:
        base = topology_root / f"cpu{cpu}/topology"
        try:
            key = ((base / "physical_package_id").read_text().strip(), (base / "core_id").read_text().strip())
            physical.setdefault(key, cpu)
        except OSError:
            unknown.append(cpu)
    # Unknown topology is a reason for one lane, not an SMT=physical assumption.
    lanes = list(physical.values()) if not unknown else [cpus[0]]
    if memory_bytes is None:
        memory_bytes = next(int(line.split()[1]) * 1024 for line in Path("/proc/meminfo").read_text().splitlines()
                            if line.startswith("MemAvailable:"))
    require(type(memory_bytes) is int and memory_bytes > 0, "missing available memory budget")
    per_worker, reserve = 512 * 1024**2, 1024**3
    capacity = (memory_bytes - reserve) // per_worker
    require(capacity >= 1, "E04 needs 1 GiB host reserve plus 512 MiB per worker")
    count = min(requested, len(lanes), capacity)
    return dict(workers=count, cpus=lanes[:count], available_bytes=memory_bytes,
                per_worker_bytes=per_worker, reserve_bytes=reserve,
                memory_budget_is_preflight_estimate=True, physical_topology_complete=not unknown)


def assign_workers(union, workers, costs=None):
    """Keep deployment groups together; distribute the largest groups first."""
    require(type(workers) is int and 1 <= workers <= 4, "invalid E04 worker count")
    groups = {}
    for execution in union["executions"]:
        groups.setdefault(deployment_key(execution), []).append(execution)
    costs = {} if costs is None else costs
    require(all(isinstance(v, (int, float)) and math.isfinite(v) and v > 0 for v in costs.values()),
            "invalid scheduling cost")
    weight = lambda rows: sum(costs.get(row["id"], 1) for row in rows)
    lanes = [dict(worker=i, estimated_weight=0, groups=[]) for i in range(workers)]
    for key, rows in sorted(groups.items(), key=lambda pair: (-weight(pair[1]), pair[0])):
        lane = min(lanes, key=lambda row: (row["estimated_weight"], row["worker"]))
        lane["groups"].append(dict(deployment_key=key, execution_ids=[row["id"] for row in rows]))
        lane["estimated_weight"] += weight(rows)
    return lanes


def project_cost(profile, *, phase_seconds, artifact_bytes, raw_bytes, measured_identity, required_identity):
    """Use measured conservative costs only. Missing/stale costs stay unknown.

    Phase inputs must already include the full execution union, applicable
    H0/H6-S and final verification. Builds and strict regression stay separate.
    """
    phases = {"artifact_validation", "deployment", "execution", "oracle", "gates", "final_verification"}
    target = TARGET_SECONDS[profile]
    known = (measured_identity is not None and measured_identity == required_identity
             and set(phase_seconds) == phases and artifact_bytes is not None and raw_bytes is not None)
    if not known:
        return dict(status="UNMEASURED", target_seconds=target, projected_seconds=None,
                    projected_bytes=None, safety_factor=1.5, within_target=None)
    values = [*phase_seconds.values(), artifact_bytes, raw_bytes]
    require(all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0 for v in values),
            "invalid measured cost")
    seconds = 1.5 * sum(phase_seconds.values())
    return dict(status="PROJECTED", phase_seconds=phase_seconds, target_seconds=target,
                projected_seconds=seconds, projected_bytes=math.ceil(1.5 * (artifact_bytes + raw_bytes)),
                safety_factor=1.5, within_target=seconds <= target,
                first_build_and_strict_regression="separately measured", measurement_identity=measured_identity)
