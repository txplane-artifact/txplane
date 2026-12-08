"""Opt-in real orchestration regression; invokes run.sh, never fabricates E02 raw.

Runs complete paper at 4/1 workers, then interrupts/resumes a third batch.
Exit 0 means orchestration invariants hold, NOT that C1 is true.
"""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import uuid

BASE = Path(__file__).resolve().parents[1]
ROOT = BASE.parents[1]
sys.path.insert(0, str(BASE))
from build import dump, read, sha
from contract import manifest


def main():
    report = ROOT / "experiments/results/E02/validation" / ("orchestration-" + uuid.uuid4().hex[:8])
    report.mkdir(parents=True)

    def run(label, extra, interrupt=False):
        command = [str(ROOT / "experiments/run.sh"), "--profile", "paper", *extra]
        batch = None
        started = time.monotonic()
        stopped = False
        with (report / (label + ".log")).open("x") as log:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       text=True, start_new_session=True)
            try:
                for line in process.stdout:
                    log.write(line)
                    log.flush()
                    if line.startswith("Batch: "):
                        batch = Path(line.removeprefix("Batch: ").strip())
                    if interrupt and not stopped and re.match(r"E02 [3-9][0-9]/[0-9]+ ", line):
                        process.send_signal(signal.SIGTERM)
                        stopped = True
                code = process.wait(timeout=30)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=20)
        assert batch is not None, f"no batch: {label}"
        if interrupt:
            assert stopped and code == 2, (label, stopped, code)
        else:
            assert code in (0, 1), (label, code)
        print(label, batch.name, code, round(time.monotonic() - started, 2), flush=True)
        return batch

    def canonical(batch):
        summary = read(batch / "summary.json")
        spec=manifest("paper")
        assert summary["samples"] == len(spec["cases"])*len(spec["conditions"]) and summary["evidence_complete"]
        assert summary["native_status"] == summary["replay_status"] == "PASS"
        return {p.stem: read(p)["oracle"] for p in (batch / "records").glob("*.json")}

    four = run("parallel", ["--jobs", "4", "all", "E02"])
    one = run("serial", ["--jobs", "1", "all", "E02"])
    assert sha(four / "source.json") == sha(one / "source.json"), "source changed between scheduling trials"
    assert read(four / "contract.json") == read(one / "contract.json")
    first_build,second_build=(read(batch/"artifacts.json") for batch in (four,one))
    assert second_build["cache_hit"] and first_build["cache_key"]==second_build["cache_key"], "identical new batch rebuilt artifacts"
    for batch in (four,one):
        assert not (batch/"source").exists(), "new batch created a full source snapshot"
        assert read(batch/"artifacts.json")["directory"]=="artifacts", "batch still depends on external artifacts"
        assert (batch/"source.patch").is_file() and (batch/"inputs.json").is_file()
        assert all(read(path)["batch"]==batch.name for path in (batch/"raw").glob("*.json") if not path.name.startswith("deployment-")), "copied old execution evidence"
    assert canonical(four) == canonical(one), "serial and parallel oracle results differ"

    interrupted = run("interrupted", ["--jobs", "4", "all", "E02"], interrupt=True)
    records = {p.name: sha(p) for p in (interrupted / "records").glob("*.json")}
    raw = {p.name: sha(p) for p in (interrupted / "raw").glob("*.json")}
    assert 0 < len(records) < len(manifest("paper")["cases"])*3, "interruption did not leave a partial batch"
    restored = run("resumed", ["--resume", "--jobs", "4", "all", "E02", "--batch-id", interrupted.name])
    assert restored == interrupted
    for directory, hashes in (("records", records), ("raw", raw)):
        assert all(sha(restored / directory / n) == h for n, h in hashes.items()), "resume rewrote completed evidence"
    assert canonical(four) == canonical(restored), "resume changed outcomes"
    sealed = {str(p.relative_to(restored)): sha(p) for d in ("records", "raw")
              for p in (restored / d).iterdir() if p.is_file()}
    run("offline", ["verify", "E02", "--batch-id", restored.name])
    run("skip-existing", ["--skip-existing", "all", "E02", "--batch-id", restored.name])
    assert all(sha(restored / n) == h for n, h in sealed.items()), "verify/skip rewrote evidence"
    dump(report / "result.json", dict(status="PASS", scope="orchestration, not C1",
         parallel=str(four), serial=str(one), resumed=str(restored), preserved_records=len(records),
         source_sha256=sha(four / "source.json"), samples_per_batch=len(manifest("paper")["cases"])*3))
    print("ORCHESTRATION PASS", report / "result.json", flush=True)


if __name__ == "__main__":
    main()
