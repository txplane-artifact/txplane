"""Shared result locations; calculating a path never creates or moves data.

The results root may be mounted elsewhere. Below that root, new runs retain
their experiment/profile identity and cannot alias a different directory.
Historical tools and their frozen layouts remain independent of this module.
"""
from pathlib import Path
import re


RESULTS_RELATIVE = Path("experiments/results")
EXPERIMENT_ID = re.compile(r"E(?:0[1-9]|10)\Z")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
BATCH_EXPERIMENTS = frozenset(("E01", "E02", "E08", "E09"))
RESERVED_RUN_IDS = frozenset(("batches",))


def _identifier(value, label):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def _experiment(eid):
    if not isinstance(eid, str) or not EXPERIMENT_ID.fullmatch(eid):
        raise ValueError("invalid experiment ID; expected E01–E10")
    return eid


def _contained(results, *parts):
    base = Path(results).resolve()
    destination = base.joinpath(*parts)
    current = base
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("result directory must not traverse a symlink: " + str(current))
    resolved = destination.resolve()
    if not resolved.is_relative_to(base):
        raise ValueError("result directory escapes results root")
    return resolved


def run_directory(results, eid, profile, run_id):
    """Return results/<E>/<profile>/<run-id>; E10 is a layout reservation only."""
    _experiment(eid)
    _identifier(profile, "profile")
    _identifier(run_id, "run ID")
    if run_id in RESERVED_RUN_IDS:
        raise ValueError("run ID is reserved for batch storage: " + run_id)
    return _contained(results, eid, profile, run_id)


def batch_parent(results, eid, profile):
    """Return the existing dedicated batch namespace for E01/E02/E08/E09."""
    _experiment(eid)
    if eid not in BATCH_EXPERIMENTS:
        raise ValueError("experiment has no dedicated batch layout: " + eid)
    _identifier(profile, "profile")
    return _contained(results, eid, profile, "batches")


def batch_directory(results, eid, profile, batch_id):
    batch_parent(results, eid, profile)
    _identifier(batch_id, "batch ID")
    return _contained(results, eid, profile, "batches", batch_id)


def release_directory(results, release_id):
    _identifier(release_id, "release ID")
    return _contained(results, "releases", release_id)


def release_index_path(results, release_id):
    release_directory(results, release_id)
    return _contained(results, "releases", release_id, "index.json")
