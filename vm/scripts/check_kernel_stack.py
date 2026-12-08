#!/usr/bin/env python3
"""Check the shared ABI GK service stack against real acceptance logs. Missing observations fail the check."""

import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from txplane_config.integration import project

RECORD = re.compile(
    r"txplane-k20-stack-v1;transaction_id=\d+;scope=observer;"
    r"peak_bytes=(\d+);capacity=(\d+)"
)


def check(directory):
    # Bind capacity to the same resolved input as Rust, linker and boot assembly.
    expected_capacity = project(ROOT)["values"]["kernel"]["stack_bytes"]
    samples = []
    for path in sorted(directory.glob("run-*.log")):
        for line in path.read_text().splitlines():
            # Consume only raw observation rows. The trace text for the same result would double-count it.
            if not line.startswith(("TXPLANE_ACCEPTANCE_EVENT ", "TXPLANE_SUITE4_ACCEPTANCE_EVENT ")):
                continue
            match = RECORD.search(line)
            if match:
                peak, capacity = map(int, match.groups())
                if capacity != expected_capacity or not 0 < peak <= capacity - 256:
                    raise ValueError(f"unsafe service stack: {path.name}: {match[0]}")
                samples.append(peak)
    if not samples:
        raise ValueError("missing real Kernel stack observations")
    peak = max(samples)
    print(f"K20_STACK PASS samples={len(samples)} peak_bytes={peak} capacity={expected_capacity} margin_bytes={expected_capacity - peak}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    check(parser.parse_args().directory)
