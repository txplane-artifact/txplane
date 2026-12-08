"""Generate timestamped performance output paths using the Shanghai date.

MMU diagnostics use performance_output(root, name) for their default path under
target/Txplane-perf-record/YYYY-MM-DD. Callers handle explicit paths and create
the directories. Quick-perf, its paired runner and build caches use their own
paths. Resume or redraw a previous run from its original directory.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path

SHANGHAI = timezone(timedelta(hours=8), name="Asia/Shanghai")


def performance_output(root, name, *, now=None):
    moment = now if now is not None else datetime.now(timezone.utc)
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("performance archive time requires an explicit timezone")
    local = moment.astimezone(SHANGHAI)
    return (Path(root) / "target/Txplane-perf-record" / local.strftime("%Y-%m-%d")
            / f"{name}-{local.strftime('%H%M%S%f')}")
