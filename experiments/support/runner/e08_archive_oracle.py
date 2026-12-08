"""Validate the actual relocated files, not just a successful rebuild exit."""
import json
import os
from pathlib import Path
import sys

from e01_build import sha
from e01_oracle import check
from e08_oracle import verify_sample, digest


def verify_archive(run, sample):
    value = json.loads((sample / "result.json").read_text())
    config = json.loads((run / "config/effective.json").read_text())
    refs, rebuilt = value["references"], value["rebuilt"]
    cases = {"E08-A", "E08-B", "E08-C", "E08-D"}
    if "E08-E" in config["e08"]["runs"]:
        cases.add("E08-E")
    check(len(refs) == len(rebuilt) == len(cases) and {r["case_id"] for r in refs} == cases, "archive inventory incomplete")
    check(value.get("archive_profile", "quick") == config.get("profile", {}).get("name", "quick"), "archive profile mismatch")
    rows = []
    for ref, row in zip(refs, rebuilt):
        check(ref["run_id"] == row["run_id"] == config["e08"]["runs"][ref["case_id"]], "mixed archive identity")
        relative = Path(ref["run_id"])
        check(len(relative.parts) == 1 and relative.name not in (".", ".."), "unsafe run ID")
        source = run.parent / relative
        archived = sample / "archive/experiments/results/E08" / value.get("archive_profile", "quick") / relative
        for root in (source, archived):
            check(sha(root / "checksums.json") == ref["checksums_sha256"], "different raw archive")
            files = json.loads((root / "checksums.json").read_text())["files"]
            for name, checksum in files.items():
                target = (root / name).resolve()
                check(target.is_relative_to(root.resolve()) and sha(target) == checksum, "archive checksum mismatch")
        check(sha(source / "derived/verification.json") == ref["verification_sha256"], "source verification changed")
        check(sha(archived / "derived/verification.json") == row["verification_sha256"], "rebuilt verification changed")
        check(sha(archived / "tables/gate.tsv") == row["table_sha256"] == ref["table_sha256"] == sha(source / "tables/gate.tsv"), "table did not rebuild identically")
        if "engineering_tables" in ref:
            check(row.get("engineering_tables") == ref["engineering_tables"], "engineering table inventory differs")
            for name, checksum in ref["engineering_tables"].items():
                check(Path(name).name == name, "unsafe table path")
                check(sha(source / "tables" / name) == sha(archived / "tables" / name) == checksum,
                      "engineering table did not rebuild identically")
        source_report = json.loads((source / "derived/verification.json").read_text())
        archive_report = json.loads((archived / "derived/verification.json").read_text())
        check(archive_report == source_report and archive_report["status"] == "verified", "derived differs after relocation")
        actual = []
        for verdict in archive_report["verdicts"]:
            if verdict["status"] == "interrupted":
                continue
            child = (archived / verdict["sample"]).resolve()
            check(child.parent == archived.resolve() / "raw", "unsafe archived sample")
            actual.append(verify_sample(archived, child)["semantic_sha256"])
        check(sorted(set(actual)) == row["semantic_sha256"], "archive oracle digest mismatch")
        rows.append({"case": ref["case_id"], "digests": sorted(set(actual))})
    from e08_adapter import artifacts_for
    from build_storage import verify_provenance
    from e08_mwe import verify as verify_mwe
    artifacts, _ = artifacts_for(run, config["e08"])
    mwe = verify_mwe(sample / "mwe", verify_provenance(artifacts))
    check(value["source_build_reproduced"] is True and value["mwe"] == mwe and value["long_term_archive"] is False,
          "MWE or archive qualification differs")
    rows.append(dict(case="clean-checkout-MWE",digests=[mwe["semantic_sha256"]]))
    return digest(rows)


def main():
    try:
        run, sample = Path(os.environ["TXPLANE_RUN_DIR"]), Path(os.environ["TXPLANE_SAMPLE_DIR"])
        value = json.loads((sample / "result.json").read_text())
        check((value["case_id"], value["seed"], value["iteration"]) ==
              ("E08-F", int(os.environ["TXPLANE_SEED"]), int(os.environ["TXPLANE_ITERATION"])), "archive sample identity mismatch")
        semantic = verify_archive(run, sample)
        print(json.dumps({"schema_version": 1, "status": "pass", "semantic_sha256": semantic,
                          "reason": "native clean-checkout MWE and relocated raw verified; long-term archive and full-event remain separate"}))
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        print(json.dumps({"schema_version": 1, "status": "semantic-fail", "reason": str(error)}))
        sys.exit(1)


if __name__ == "__main__":
    main()
