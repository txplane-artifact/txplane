"""Adversarial oracle checks against this batch's real raw; no generated PASS fixtures."""
import copy
import json
from pathlib import Path
import sys

from e08_oracle import verify_data
from e08_adapter import artifacts_for


def run(profile_root, binding, selected=None):
    rejected = []
    for case in selected or ("E08-A", "E08-C", "E08-D"):
        if case not in binding["runs"]:
            continue
        root = profile_root / binding["runs"][case]
        sample = next((root / "raw").glob("*/result.json")).parent
        raw = json.loads((sample / "result.json").read_text())
        expected = json.loads((root / "config/inputs/experiments/e01-functional/expected/w-smoke-v1.json").read_text())
        _, manifest = artifacts_for(root, binding)
        probe_spec=root / "config/inputs/experiments/e08-consistency/expected/probes.json"
        modes=json.loads(probe_spec.read_text())['modes'] if probe_spec.exists() else None
        verify_data(raw, expected, manifest, sample, modes)
        variants = []
        changed = copy.deepcopy(raw)
        changed["variants"].pop()
        variants.append(("missing-variant", changed))
        changed = copy.deepcopy(raw)
        changed["variants"][0]["deployment"]["kernel_sha256"] = "0" * 64
        variants.append(("mixed-artifact", changed))
        changed = copy.deepcopy(raw)
        entry = changed["variants"][0]
        x = entry["execution"] if case == "E08-D" else entry["actual"]
        x["receipt"]["fee"]["amount"] += 1
        variants.append(("wrong-fee", changed))
        changed = copy.deepcopy(raw)
        if case == "E08-A":
            changed["variants"][0]["reference"]["transaction_bytes"][0] ^= 1
        elif case == "E08-C":
            changed["variants"][0]["unauthorized_rejected"] = False
        else:
            changed["variants"][0]["observer_attached"] = True
        variants.append(("invalid-treatment", changed))
        if case=='E08-D' and modes and 'count-only' in modes:
            for label,field,value in [('count-missing','probe_counts',None),('count-drift','after',{})]:
                changed=copy.deepcopy(raw)
                row=next(v for v in changed['variants'] if v['variant']=='count-only')
                row['execution'][field]=value
                variants.append((label,changed))
        for name, changed in variants:
            try:
                verify_data(changed, expected, manifest, sample, modes)
            except (ValueError, KeyError, TypeError, IndexError, StopIteration):
                rejected.append(case + ":" + name)
            else:
                raise ValueError("oracle accepted mutation: " + case + ":" + name)
    return {"schema_version": 1, "status": "pass", "tests": rejected, "count": len(rejected)}


if __name__ == "__main__":
    plan = json.loads(Path(sys.argv[1]).read_text())
    print(json.dumps(run(Path(sys.argv[2]), plan["binding"], json.loads(sys.argv[3]) if len(sys.argv) > 3 else None)))
