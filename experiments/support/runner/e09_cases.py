"""The checked-in case manifests own E09 identities, build recipes and measurement capabilities."""
from pathlib import Path
import hashlib
import re
try:
    import tomllib
except ImportError:
    import tomli as tomllib

BASE = Path(__file__).resolve().parents[2] / "e09-application"


def toml(path):
    with path.open("rb") as stream:
        return tomllib.load(stream)


def catalog_files():
    index = toml(BASE / "experiment.toml")
    return ["experiments/e09-application/" + p for p in
            ["experiment.toml", *index["cases"], *index["studies"]]]


def study(study_id):
    found = []
    for name in toml(BASE / "experiment.toml")["studies"]:
        path = BASE / name
        if path.parent != BASE / "studies":
            raise ValueError("invalid E09 study path: " + name)
        definition = toml(path)
        if definition["id"] == study_id:
            found.append((path, definition))
    if len(found) != 1:
        raise ValueError("missing or duplicate E09 study: " + study_id)
    return found[0]


def load_cases():
    if not (BASE / "experiment.toml").is_file():
        return {}  # Other experiments also import these helpers in isolated replay.
    rows = {}
    for name in toml(BASE / "experiment.toml")["cases"]:
        path = BASE / name
        if path.parent.parent != BASE / "cases" or path.name != "case.toml":
            raise ValueError("invalid E09 case path: " + name)
        row = toml(path)
        case = row["id"]
        app = row["application"]
        spec = Path(app["spec"])
        workload = app["workload"]
        valid_workload = workload == "e09-application/contracts" or re.fullmatch(r"w-[a-z0-9-]+", workload)
        if (case in rows or not app["members"] or len(set(app["members"])) != len(app["members"])
                or not all(re.fullmatch(r"[a-zA-Z0-9_]+", m) for m in app["members"])
                or spec.parent != Path("expected") or not valid_workload
                or not (BASE / spec).resolve().is_relative_to(BASE)
                or not isinstance(app["service_operations"], list)
                or len(set(app["service_operations"])) != len(app["service_operations"])
                or type(app.get("input_weight", 1)) not in (int, float) or not app.get("input_weight", 1) > 0):
            raise ValueError("invalid E09 case registration: " + case)
        rows[case] = dict(row, slug=path.parent.name, manifest=name)
    return rows


CATALOG = load_cases()
NAMES = {case: row["slug"] for case, row in CATALOG.items()}
# These three workloads use the original sequence adapter for functional checks
# and historical raw replay. Adapter routing is not a paper-sampling capability.
SEQUENCE_CASES = set(NAMES) & {'E09-TRANSFER', 'E09-COUNTER', 'E09-COIN-SPLIT-MERGE'}
SCENARIOS = set(NAMES) - SEQUENCE_CASES
CONTRACTS = {row["contract"] for row in CATALOG.values()}
PRIMARY = {case: row["application"]["service_operations"] for case, row in CATALOG.items()
           if row["status"] == "ready" and row["application"]["service_operations"]}
DEFAULT_SERVICE = sorted((c for c in PRIMARY if "default_service_order" in CATALOG[c]["application"]),
                         key=lambda c: CATALOG[c]["application"]["default_service_order"])


def workload(case):
    return CATALOG[case]["application"]["workload"]


def specification(case):
    return "experiments/e09-application/" + CATALOG[case]["application"]["spec"]


def spec_digest(case):
    row = CATALOG[case]
    path = BASE / row["application"]["spec"]
    if row["status"] != "ready" and not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def members(case):
    return tuple(CATALOG[case]["application"]["members"])


def sources(root, case):
    base = Path(root) / 'experiments'
    directory = base / workload(case) if case in SCENARIOS else base / 'workloads' / workload(case)
    selected = members(case)
    return [p for p in directory.rglob('*') if p.is_file()
            and not {'out', 'target', '__pycache__'}.intersection(p.relative_to(directory).parts)
            and (case not in SCENARIOS or 'modules' not in p.relative_to(directory).parts
                 or any(p.is_relative_to(directory / 'modules' / member) for member in selected))]
