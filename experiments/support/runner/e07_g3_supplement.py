"""Supplement frozen G3 v1 statistics; never claims a fresh measurement or raw replay."""
import argparse
import hashlib
import json
from pathlib import Path
from e07_g3_report import builtin_host_comparisons


def supplement(path):
    raw = Path(path).read_bytes()
    return dict(schema='txplane.e07.g3-builtin-host-supplement.v1',
                status='SUMMARY_REANALYSIS_NOT_NEW_MEASUREMENT',
                source_sha256=hashlib.sha256(raw).hexdigest(),
                raw_replayed=False, multiplicity_adjusted=False,
                timing_scope='whole transaction; not boundary cost',
                results=builtin_host_comparisons(json.loads(raw)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--statistics', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = supplement(args.statistics)
    # Never silently overwrite a historical result.
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
