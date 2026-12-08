"""Check the frozen E02 oracle against isolated changes to recorded write epochs.

Run with python3 -B experiments/e02-authorization/verify_lineage_mutations.py BATCH_DIR.
The original records stay sealed. The report on stdout lists each epoch and rejection reason.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys


def rejected(oracle, case, observations, proof, staged, row, field):
    original = row[field]
    row[field] = original ^ 1
    try:
        oracle.write_lineage(case, observations, proof, staged)
    except AssertionError as error:
        return str(error)
    finally:
        row[field] = original
    raise ValueError(f"{case['id']}: frozen oracle accepted changed {field}")


def origin_byte(observations, deployment, object_id, cutoff):
    # Read the byte from the same recorded input the frozen oracle sees at STAGE.
    watch, = (w for w in deployment["watches"] if w["tag"] == 9)
    offset = object_id * watch["layout"]["row_bytes"] + 2 * 4
    for event in reversed(observations["vm"]):
        change = event.get("write")
        if event["sequence"] <= cutoff and change and change["tag"] == 9:
            index = offset - change["offset"]
            if 0 <= index < len(change["bytes"]):
                return change["bytes"], index
    return watch["initial"], offset


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    args = parser.parse_args()
    batch = args.batch.resolve()
    frozen = batch / "inputs/experiments/e02-authorization"
    sys.path.insert(0, str(frozen))
    import pipeline
    import oracle

    for module in (pipeline, oracle):
        if Path(module.__file__).resolve().parent != frozen:
            raise ValueError("expected the original batch's verifier")
    pipeline.verify_source(batch)
    pipeline.verify_artifacts(batch)
    tasks, keys = pipeline.expected_tasks(pipeline.read(batch / "contract.json"))
    if {p.stem for p in (batch / "records").glob("*.json")} != keys:
        raise ValueError("record set differs from the frozen sample inventory")
    rows = []
    reasons = Counter()
    origins = Counter()
    for task in tasks:
        record, raw = pipeline.load_record(batch, task, recheck=True)
        baseline = record["oracle"]["metrics"].get("write_lineage")
        if not baseline:
            continue
        case = task["case"]
        proof = pipeline.read(batch / "raw" / record["deployment"])
        observations = raw["execution"]["observations"]
        snapshot, = observations["grant_snapshots"]
        effect, = observations["effects"]
        staged = effect["objects"]
        if oracle.write_lineage(case, observations, proof, staged) != baseline:
            raise ValueError(f"{record['id']}: baseline lineage differs")
        sample = []
        for obj in staged:
            for epoch, write in enumerate(obj["writes"]):
                frame = snapshot["frames"]["Ok"][write["frame"]]
                grant = snapshot["records"]["Ok"][write["grant"]]
                mutations = {}
                origin, offset = origin_byte(observations, proof, obj["id"], snapshot["sequence"])
                for label, row, field in (("epoch_grant", write, "grant"), ("epoch_frame", write, "frame"),
                                          ("frame_parent", frame, "parent"), ("grant_rights", grant, "rights"),
                                          ("object_origin", origin, offset)):
                    reason = rejected(oracle, case, observations, proof, staged, row, field)
                    mutations[label] = reason
                    reasons[label] += 1
                checked_origin = baseline[len(sample)]["origin"]
                origins[checked_origin] += 1
                sample.append(dict(object=obj["id"], epoch=epoch, origin=checked_origin, changes=mutations))
        if len(sample) != len(baseline):
            raise ValueError(f"{record['id']}: staged epoch count differs")
        rows.append(dict(id=record["id"], raw_sha256=record["raw_sha256"],
                         deployment_sha256=record["deployment_sha256"], epochs=sample))
    if not rows:
        raise ValueError("no recorded write lineage in this batch")
    print(json.dumps(dict(schema="txplane.e02.observation-mutations.v1", batch=batch.name,
                          oracle_sha256=pipeline.sha(frozen / "oracle.py"), records=len(keys),
                          samples_with_lineage=len(rows), epochs=sum(len(s["epochs"]) for s in rows),
                          rejected_by_field=reasons, checked_origins=origins, samples=rows), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
