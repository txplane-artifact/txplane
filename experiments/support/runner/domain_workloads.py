"""Frozen E03 cases and an independent business reference (no production calls)."""
from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).resolve().parents[3]
WORKLOAD = ROOT / "experiments/workloads/domain-tradeoff/v1"
VARIANTS = ("separate", "group", "static")
SIZES = (3, 4, 8)
SHAPES = ("no-callback", "callback")
TEMPERATURES = ("cold", "warm")
PERFORMANCE_FACTORS = frozenset(("deployment", "size", "depth", "external-ratio", "declaration"))
CURRENT_SAMPLING_REVISION = 3
MEMORY_CASES = {"data-read": 2, "data-write": 3, "heap-read": 4,
                "heap-write": 5, "stack-read": 6, "stack-write": 7}
FAULT_CASES = {"other-slot-read": 8, "kernel-read": 9, "unmapped-read": 10,
               "guard-read": 11, "text-write": 12, "link-write": 13,
               "nx-execute": 14, "cross-domain-jump": 15}
MATERIAL_CASES = ("member-list-missing", "member-hash-changed", "import-id-mismatch",
                  "entry-abi-mismatch", "declaration-not-closed", "slot-overflow",
                  "link-table-tamper", "full-layout-tamper")
DEVELOPMENT_PROFILES = {"business": ("quick", "perf"), "business-material": ("quick",),
                        "runtime-protection": ("quick",)}


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(path):
    from real_evidence import file_digest
    return file_digest(path)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def command(mode=0, depth=2, shape="no-callback", ratio=0):
    require(mode in range(17) and depth in (1, 2, 4) and shape in SHAPES and ratio in (0, 50, 100),
            "unknown E03 input")
    require(shape != "callback" or depth >= 2, "callback needs at least two nested edges")
    return mode | depth << 8 | (ratio // 50) << 12 | (shape == "callback") << 14


def case(variant, factor, value, *, size=3, declared=None, depth=2,
         shape="no-callback", ratio=0, temperature="warm", mode=0, kind="business"):
    declared = size if declared is None else declared
    flavor = "internal" if factor in ("size", "declaration") else "full"
    names = ["e03_b", "e03_c"] + [f"e03_idle{i}" for i in range(3, declared)]
    if variant == "static":
        names = []
    if flavor == "full":
        names.append("e03_x")
    identity = f"{factor}-{value}-{variant}-{shape}-{temperature}"
    return dict(id=identity, variant=variant, flavor=flavor, factor=factor, value=value, size=size,
                declared=declared, shape=shape, depth=depth, external_ratio=ratio,
                temperature=temperature, command=command(mode, depth, shape, ratio),
                kind=kind, required=True, declared_members=names,
                access="read" if kind == "grant-denied" else "write",
                expected="reject" if kind in ("fault", "business-failure", "grant-denied")
                or (kind == "sharing" and variant == "separate") else "commit")


def cases():
    result = []
    for variant in VARIANTS:
        # The twelve required shape/route paths are explicitly labelled and
        # cannot disappear behind a performance profile's smaller sample count.
        for shape in SHAPES:
            for ratio in (0, 100):
                result.append(case(variant, "functional", ratio, shape=shape, ratio=ratio))
        for name, mode in MEMORY_CASES.items():
            result.append(case(variant, "sharing", name, mode=mode, kind="sharing"))
        for name, mode in FAULT_CASES.items():
            if name == "link-write" and variant != "group":
                continue  # there is no group link table in these variants
            result.append(case(variant, "boundary", name, mode=mode, kind="fault"))
        result.append(case(variant, "business", "rollback", mode=1, kind="business-failure"))
        result.append(case(variant, "business", "grant-denied", kind="grant-denied"))
    result.append(case("group", "boundary", "unloaded-member-read", size=8, declared=3,
                       mode=16, kind="fault"))
    for name in MATERIAL_CASES:
        row = case("group", "material", name, kind="material")
        row["expected"] = "reject-before-user"
        result.append(row)
    # Preserve every curve label. Identical complete controls can share one
    # sampling population, explicitly referenced rather than counted twice.
    for shape in SHAPES:
        for temperature in TEMPERATURES:
            for variant in VARIANTS:
                result.append(case(variant, "deployment", variant, shape=shape, temperature=temperature))
                for size in SIZES:
                    result.append(case(variant, "size", size, size=size, shape=shape, temperature=temperature))
                for depth in (1, 2, 4):
                    if shape == "callback" and depth == 1:
                        continue
                    result.append(case(variant, "depth", depth, depth=depth, shape=shape, temperature=temperature))
                for ratio in (0, 50, 100):
                    result.append(case(variant, "external-ratio", ratio, ratio=ratio, shape=shape, temperature=temperature))
            for declared in SIZES:
                result.append(case("group", "declaration", declared, size=8, declared=declared,
                                   shape=shape, temperature=temperature))
    require(len({c["id"] for c in result}) == len(result), "duplicate E03 case")
    return result


def sampling_aliases(selected):
    """Map logical performance labels to the first case with identical controls.

    Only plot identity (id/factor/value) is ignored. In particular deployment,
    artifact flavor, declared members, temperature and expected semantics must
    match; any newly added control participates automatically. The controller
    also checks sealed artifact hashes before admitting a shared population.
    """
    representatives, aliases = {}, {}
    for row in selected["cases"]:
        if row["factor"] not in PERFORMANCE_FACTORS:
            continue
        require(row["id"] not in aliases, "duplicate performance case identity")
        controls = encoded({key: value for key, value in row.items() if key not in ("id", "factor", "value")})
        aliases[row["id"]] = representatives.setdefault(controls, row["id"])
    return aliases


def canonical_performance_cases(selected):
    """Return each independent population once, preserving frozen case order."""
    aliases = sampling_aliases(selected)
    return [row for row in selected["cases"] if aliases.get(row["id"]) == row["id"]]


def comparison_pairs(selected):
    """Match each reported deployment contrast on the same workload controls."""
    controls = ("factor", "size", "declared", "command", "temperature", "access", "kind", "flavor")
    for baseline in selected["cases"]:
        if baseline["factor"] not in PERFORMANCE_FACTORS or baseline["variant"] != "separate":
            continue
        for candidate in selected["cases"]:
            if candidate["variant"] in ("group", "static") and all(candidate[k] == baseline[k] for k in controls):
                yield baseline["id"], candidate["id"]


def plan(profile, scope=None, *, sampling_revision=CURRENT_SAMPLING_REVISION, paper_samples=None):
    name = profile if isinstance(profile, str) else profile["name"]
    require(name in ("quick", "debug", "perf", "paper"), "unsupported E03 profile")
    require(type(sampling_revision) is int and sampling_revision in (1, 2, 3), "unknown E03 sampling revision")
    require(paper_samples is None or name == "paper", "paper sample count is specific to paper")
    selected = cases()
    require(scope is None or name in DEVELOPMENT_PROFILES.get(scope, ()),
            "unsupported E03 development scope/profile")
    if scope == "runtime-protection":
        selected = [row for row in selected if row["kind"] == "fault"
                    or (row["kind"] == "sharing" and row["variant"] == "separate")]
    elif scope is not None:
        kinds = {"business", "business-failure", "grant-denied"}
        if scope == "business-material":
            kinds.add("material")
        selected = [row for row in selected if row["kind"] in kinds
                    or (row["kind"] == "sharing" and row["variant"] in ("group", "static"))]
    if name in ("quick", "debug"):
        blocks, samples, warmup = 1, 1, 0
    elif name == "perf":
        blocks, samples, warmup = 3, 20, 2
    else:
        samples = (500 if sampling_revision == 1 else 50) if paper_samples is None else paper_samples
        require(type(samples) is int and samples in ((500,) if sampling_revision == 1 else (50, 100)),
                "unregistered E03 paper sample count")
        blocks, warmup = 20, 8
    version = sampling_revision if name == "paper" or sampling_revision == 3 else 1
    tails = dict(p95_minimum=1000, clusters_minimum=20)
    if version < 3:
        tails["p99_minimum"] = 10000
    return dict(schema=f"txplane.domain-tradeoff.plan.v{version}", workload_id="W-DOMAIN-TRADEOFF",
                **({"sampling_revision": version} if version > 1 else {}),
                **(dict(primary="paired differences with 95% CI", tail_completion_gate=False,
                        automatic_extension=False) if name == "paper" and version >= 2 else {}),
                **({"reported_quantiles": ["p50", "p95"]} if version == 3 else {}),
                profile=name, cases=selected, blocks=blocks, measured_transactions=samples,
                **({"case_scope": scope} if scope else {}),
                performance_aliases=sampling_aliases({"cases": selected}),
                warmup_transactions=warmup, probe_modes=["off", "count", "trace"],
                object_bytes=4096, business_operations=8, resource_limit=5_000_000,
                tails=tails,
                stopping="fixed blocks; pilot separately frozen before paper; never stop on benefit",
                source_contract_sha256=sha(WORKLOAD / "contract.json"))


def reference(case, before):
    """Independent byte-level oracle; addresses, gas and artifact IDs excluded.

    Physical evidence and accounting have their own mandatory validators. They
    are not discarded to make this business digest match across deployments.
    """
    data = bytearray.fromhex(before)
    require(len(data) == 4096 and data[4:-1] == bytes(4091) and data[-1] == 7,
            "incorrect frozen input bytes")
    expected = case["expected"]
    events = []
    returned = None
    if expected == "commit" and case["kind"] == "business":
        increment = sum(data[4:]) * 8
        total = (int.from_bytes(data[:4], "little") + increment) % (1 << 32)
        data[:4] = total.to_bytes(4, "little")
        returned = increment
        events = [dict(event_type=3, topics_hex="", payload_hex=increment.to_bytes(4, "little").hex())]
    elif expected == "commit" and case["kind"] == "sharing":
        returned = 0x13572468 + (case["command"] & 1) * 9
    business = dict(status=expected, object_hex=data.hex(), returned=returned, events=events)
    return business | {"semantic_result_digest": hashlib.sha256(encoded(business)).hexdigest()}
