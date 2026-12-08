"""Cooperative perf serialization and outside-window host observations, not isolation."""
from contextlib import contextmanager, ExitStack
import fcntl
from contextvars import ContextVar
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from t6_scan import require


from workspace_paths import repository_root


ROOT = repository_root(__file__)
LEASE_ENV = 'TXPLANE_EXPERIMENT_LEASE'
_ACTIVE_LEASE = ContextVar('txplane_active_performance_lease', default=None)


class HostBusy(ValueError):
    """A cooperating process already owns a native host reservation."""


def active_lease():
    """Explicitly delegate the current coordinator lock to an internal scheduler."""
    return _ACTIVE_LEASE.get()


def inherited_lease(environment=None):
    """An explicit coordinator lease, never a substitute lock or a lock bypass.

    Descriptors are transferred with pass_fds; exclusive() checks the actual
    open-file descriptions against both existing locks before accepting them.
    A child may narrow its CPU set, but may not escape its registered lane.
    """
    value = (os.environ if environment is None else environment).get(LEASE_ENV)
    if value is None:
        return None
    record = json.loads(value)
    require(record.get('schema') == 'txplane.experiment-lease.v1'
            and set(record) == {'schema', 'fds', 'cpus', 'cohort'}, 'invalid coordinator lease record')
    fds, cpus = record['fds'], record['cpus']
    require(isinstance(fds, list) and len(fds) == len(set(fds)) == 2
            and all(type(fd) is int and fd >= 3 for fd in fds), 'invalid coordinator lease descriptors')
    require(isinstance(cpus, list) and cpus and len(cpus) == len(set(cpus))
            and all(type(cpu) is int and cpu >= 0 for cpu in cpus), 'invalid coordinator CPU allocation')
    require(isinstance(record['cohort'], str) and record['cohort'], 'missing coordinator cohort')
    require(os.sched_getaffinity(0) <= set(cpus), 'process escaped its coordinator CPU allocation')
    for fd in fds:
        os.fstat(fd)  # Closed descriptors fail instead of acquiring a new lock.
    return tuple(fds)


def lease_environment(lease, cpus, cohort):
    """Prepare a worker's launch setting; the parent still owns both locks."""
    with exclusive(lease=lease):
        require(set(cpus) <= os.sched_getaffinity(0), 'worker CPUs outside coordinator affinity')
        return {LEASE_ENV: json.dumps(dict(schema='txplane.experiment-lease.v1',
                    fds=list(lease), cpus=sorted(cpus), cohort=cohort), sort_keys=True)}


def selected_cpu():
    """Explicit run-wide choice, not an adaptive search for a passing sample."""
    allowed = os.sched_getaffinity(0)
    value = os.environ.get("TXPLANE_PERF_CPU")
    require(value is None or (value.isascii() and value.isdecimal()),
            "TXPLANE_PERF_CPU must be a single nonnegative CPU number")
    cpu = min(allowed) if value is None else int(value)
    require(cpu in allowed, "TXPLANE_PERF_CPU is outside allowed affinity")
    return cpu


def optional_text(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def frequency_policy(cpu):
    base = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq")
    return {name: optional_text(base / name) for name in (
        "scaling_driver", "scaling_governor", "scaling_min_freq", "scaling_max_freq",
        "related_cpus")} | {
        "boost": optional_text("/sys/devices/system/cpu/cpufreq/boost"),
        "intel_no_turbo": optional_text("/sys/devices/system/cpu/intel_pstate/no_turbo")}


def cpu_list(value):
    """Linux cpulist syntax; unavailable topology stays unknown, not empty."""
    if value is None:
        return None
    result = set()
    for item in value.split(","):
        ends = item.split("-")
        require(1 <= len(ends) <= 2 and all(x.isascii() and x.isdecimal() for x in ends),
                "invalid CPU topology list")
        low, high = int(ends[0]), int(ends[-1])
        require(low <= high, "reversed CPU topology range")
        result.update(range(low, high + 1))
    return sorted(result)


def check_snapshot(frozen_topology, observed):
    # Old sealed records did not capture this field; do not fabricate it on replay.
    if "frequency_policy" in frozen_topology:
        require(observed.get("frequency_policy") == frozen_topology["frequency_policy"],
                "frozen CPU frequency policy changed or missing; preserve run, do not retry")


def check_attempt(environment, attempt):
    for name in ("host_before", "host_after"):
        check_snapshot(environment.get("topology", {}), attempt.get(name, {}))


def topology(cpu):
    base = Path(f"/sys/devices/system/cpu/cpu{cpu}")
    memory = optional_text("/proc/meminfo") or ""
    return {"online_cpus": optional_text("/sys/devices/system/cpu/online"),
            "cpu_core_id": optional_text(base / "topology/core_id"),
            "cpu_package_id": optional_text(base / "topology/physical_package_id"),
            "thread_siblings": optional_text(base / "topology/thread_siblings_list"),
            "numa_nodes": sorted(p.name for p in base.glob("node*")),
            "numa_online": optional_text("/sys/devices/system/node/online"),
            "mem_total": next((line for line in memory.splitlines() if line.startswith("MemTotal:")), None),
            "boost": optional_text("/sys/devices/system/cpu/cpufreq/boost"),
            "intel_no_turbo": optional_text("/sys/devices/system/cpu/intel_pstate/no_turbo"),
            "frequency_policy": frequency_policy(cpu),
            "coordination": "shared cache-root activity lock plus legacy checkout lock; external processes not isolated"}


def snapshot(cpu):
    stats = {line.split()[0]: line for line in (optional_text("/proc/stat") or "").splitlines()
             if line.startswith("cpu")}
    siblings = cpu_list(optional_text(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"))
    return {"unix_ns": time.time_ns(), "load_average": list(os.getloadavg()),
            "frequency_khz": optional_text(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_cur_freq"),
            "frequency_policy": frequency_policy(cpu),
            "cpu_stat": stats.get(f"cpu{cpu}"),
            "sibling_cpu_stats": None if siblings is None else
                {str(c): stats.get(f"cpu{c}") for c in siblings if c != cpu},
            "note": "outside guest timing; host diagnostics only, no frequency/contention control"}


def coordination_root(root):
    """Linked worktrees and local clones share the source host's reservation.

    Retain the main checkout's existing lock path so an older running worker
    and a newer worktree cannot silently acquire two different host locks.
    """
    root = Path(root).resolve()
    seen = set()
    while True:
        common = Path(subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "--path-format=absolute", "--git-common-dir"],
            text=True).strip()).resolve()
        require(common.name == ".git" and common.is_dir(), "host coordination requires a main non-bare checkout")
        root = common.parent
        require(root not in seen, "cyclic local clone coordination")
        seen.add(root)
        origin = subprocess.run(["git", "-C", str(root), "config", "--get", "remote.origin.url"],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        parent = Path(origin.stdout.strip())
        # Independent local clones still execute on the original measurement
        # host. Follow only an existing absolute local checkout, never a URL.
        if origin.returncode or not parent.is_absolute() or not (parent / ".git").exists():
            return root
        root = parent.resolve()


def lock_paths():
    require(ROOT is not None, "run recorded builds/measurements inside the TxPlane repository; no private fallback lock")
    package_root = repository_root(__file__)
    require(package_root is not None, "shared cache context requires the TxPlane repository")
    scripts = str(package_root / 'scripts')
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    from txplane_build_cache.context import resolve_context
    # A checkout may keep all compiler products locally while cooperating with
    # a different checkout's already-established activity lease. Never create,
    # truncate or replace that externally owned lock. This overrides only the
    # reservation, not the build cache or the legacy checkout lock.
    external = os.environ.get('TXPLANE_ACTIVITY_LOCK')
    if external:
        shared = Path(external)
        require(shared.is_absolute() and not shared.is_symlink() and shared.is_file(),
                'explicit activity lock must be an existing absolute regular file')
    else:
        shared = Path(resolve_context(ROOT)['cache_root']) / 'locks/activity.lock'
        shared.parent.mkdir(parents=True, exist_ok=True)
    directory = coordination_root(ROOT) / "target"
    directory.mkdir(exist_ok=True)
    path = directory / "opt004-performance.lock"
    return shared, path


@contextmanager
def exclusive(*, lease=None, wait=False):
    if lease is None:
        lease = inherited_lease()
    paths = lock_paths()
    if lease is not None:
        require(len(lease) == len(paths), "invalid inherited performance lease")
        for fd, path in zip(lease, paths):
            require(type(fd) is int and not path.is_symlink(), "invalid performance lease descriptor")
            actual, expected = os.fstat(fd), path.stat()
            require((actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino),
                    "inherited performance lease refers to another lock")
            # A separately opened descriptor must be blocked; the inherited
            # open-file description must already own that same lock.
            with path.open('r' if os.environ.get('TXPLANE_ACTIVITY_LOCK') and path == paths[0] else 'a') as probe:
                try:
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    raise ValueError("inherited performance lease is not held")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("inherited descriptor does not own performance lease") from None
        yield tuple(lease)
        return
    # Same ordering as Stable: shared activity, legacy checkout, then build locks.
    with ExitStack() as stack:
        handles = []
        for lock in paths:
            require(not lock.is_symlink(), "performance lock cannot be a symlink")
            mode = 'r' if os.environ.get('TXPLANE_ACTIVITY_LOCK') and lock == paths[0] else 'a'
            handle = stack.enter_context(lock.open(mode))
            try:
                fcntl.flock(handle, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise HostBusy("another recorded build/perf measurement is active; run serially") from None
            handles.append(handle.fileno())
        token = _ACTIVE_LEASE.set(tuple(handles))
        try:
            yield tuple(handles)
        finally:
            _ACTIVE_LEASE.reset(token)


@contextmanager
def lane(cpu):
    """Additional physical-core lease within the parent's global reservation."""
    info = topology(cpu)
    package, core = info["cpu_package_id"], info["cpu_core_id"]
    require(package is not None and core is not None, "unknown physical core")
    require(package.isdecimal() and core.isdecimal(), "invalid physical core")
    path = lock_paths()[0].parent / f"e06-core-{package}-{core}.lock"
    require(not path.is_symlink(), "lane lock cannot be a symlink")
    with path.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("another E06 worker owns this physical core") from None
        yield


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Resolve the common local measurement lock root.')
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument('--coordination-root', type=Path)
    actions.add_argument('--validate-inherited-lease', action='store_true')
    args = parser.parse_args()
    if args.validate_inherited_lease:
        lease = inherited_lease()
        require(lease is not None, 'no inherited coordinator lease')
        with exclusive(lease=lease):
            print(*lease)
    else:
        print(coordination_root(args.coordination_root))
