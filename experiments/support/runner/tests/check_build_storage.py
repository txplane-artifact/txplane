#!/usr/bin/env python3
"""Opt-in real storage acceptance. Never imported as a unit test or auto-run.

Run only after recorded performance sampling has stopped:
  python3 -B experiments/support/runner/tests/check_build_storage.py --directory NEW_DIR

Executes fresh E01/E02 quick batches, E03 builds/quick matrices/export replay,
and E08 A/B/C/D/F. Retains all original evidence and every failed command log.
This validates storage/execution isolation, not scientific or release approval.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime,timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import uuid

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[4]
RUNNER=ROOT/"experiments/support/runner"
RESULTS=ROOT/"experiments/results"
sys.path.insert(0,str(RUNNER))
from build_storage import prebuilt_payload,source_identity,source_layout
from process_budget import terminate_group


def require(ok,message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(Path(path).read_text())


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write(path,value):
    temporary=path.with_name(path.name+".pending")
    temporary.write_text(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
    temporary.replace(path)


def footprint():
    """Track ignored outputs too, without rereading existing multi-GB caches.

    Linux ctime/mtime/inode/size/mode detect mutations of ignored large files;
    the separate source inventory hashes all source bytes before and after.
    Directory membership detects even newly created empty output directories.
    """
    result={}
    locks={"target/opt004-performance.lock","experiments/.storage.lock"}
    def failed(error):
        raise error
    for base,dirs,files in os.walk(ROOT,followlinks=False,onerror=failed):
        directory=Path(base)
        dirs[:]=[name for name in dirs if name!=".git"
                 and directory/name!=RESULTS and not prebuilt_payload(str((directory/name).relative_to(ROOT)))]
        for name in dirs+files:
            path=directory/name;relative=path.relative_to(ROOT).as_posix()
            if relative in locks or prebuilt_payload(relative):
                continue
            stat=path.lstat()
            if path.is_symlink():
                result[relative]=dict(kind="symlink",mode=stat.st_mode,target=os.readlink(path),
                                      inode=stat.st_ino,mtime_ns=stat.st_mtime_ns,ctime_ns=stat.st_ctime_ns)
            elif path.is_dir():
                result[relative]=dict(kind="directory",mode=stat.st_mode)
            else:
                result[relative]=dict(kind="file",mode=stat.st_mode,size=stat.st_size,inode=stat.st_ino,
                                      device=stat.st_dev,mtime_ns=stat.st_mtime_ns,ctime_ns=stat.st_ctime_ns)
    return result


def no_source_snapshot(directory):
    for path in Path(directory).rglob("*"):
        require(path.name!=".git" and path.name!="source.tar.gz",f"full source snapshot retained: {path}")
        if path.is_dir():
            require(not ((path/"Cargo.toml").is_file() and (path/"chain/txplane-chain/Cargo.toml").is_file()),
                    f"full workspace copied: {path}")
    require(not (Path(directory)/"source").exists(),f"source snapshot retained: {directory}")


def unpack(archive,destination):
    seen=set()
    with tarfile.open(archive,"r:gz") as stream:
        for item in stream:
            relative=Path(item.name)
            require(item.name not in seen and not relative.is_absolute() and ".." not in relative.parts
                    and (item.isdir() or item.isfile()),"unsafe or duplicate exported archive member")
            seen.add(item.name)
            target=destination/relative
            if item.isdir():
                target.mkdir(parents=True,exist_ok=True)
            else:
                target.parent.mkdir(parents=True,exist_ok=True)
                with stream.extractfile(item) as source,target.open("xb") as output:
                    shutil.copyfileobj(source,output)
                target.chmod(item.mode&0o777)


class Acceptance:
    def __init__(self,directory,timeout):
        self.directory=directory;self.timeout=timeout
        self.tag="storage-"+datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S-")+uuid.uuid4().hex[:6]
        self.allowed_provenance=set()
        self.report=dict(schema="txplane.build-storage-acceptance.v1",status="RUNNING",id=self.tag,
                         started_unix_ns=time.time_ns(),commands=[],checks={},science_pass=False,
                         scope="actual new experiments and portable replay; no strict T1-T10 or scientific admission")
        self.save()

    def save(self):
        write(self.directory/"acceptance.json",self.report)

    def command(self,label,argv,allowed=(0,),cwd=ROOT):
        log=self.directory/(label+".log")
        row=dict(label=label,argv=list(map(str,argv)),cwd=str(cwd),log=log.name,started_unix_ns=time.time_ns())
        self.report["commands"].append(row);self.save()
        print(label,flush=True)
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1",RUSTUP_AUTO_INSTALL="0",TXPLANE_STRICT_SOURCE="1",PYTHONPATH="")
        with log.open("xb") as output:
            process=subprocess.Popen(row["argv"],cwd=cwd,env=env,stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
            row["pid"]=process.pid;self.save()
            try:
                row["returncode"]=process.wait(timeout=self.timeout)
            except BaseException:
                terminate_group(process)
                row["returncode"]=process.poll()
                raise
            finally:
                row["ended_unix_ns"]=time.time_ns()
                row["elapsed_seconds"]=(row["ended_unix_ns"]-row["started_unix_ns"])/1e9
                row["log_sha256"]=sha(log);self.save()
        require(row["returncode"] in allowed,f"{label} exited {row['returncode']}; see {log}")
        return row

    def run_cli(self,label,eid,bid,allowed=(0,)):
        step=self.command(label,[ROOT/"experiments/run.sh","--profile","quick","all",eid,"--batch-id",bid],allowed)
        batch=RESULTS/eid/"quick/batches"/bid
        require(batch.is_dir(),f"batch not produced: {batch}")
        no_source_snapshot(batch)
        return batch,step

    def provenance(self,eid,runs):
        for run in runs:
            self.allowed_provenance.add(f"experiments/provenance/{eid}/quick/{Path(run).name}.json")

    def ordinary_attempts(self,runs,step):
        samples={}
        for case,directory in runs.items():
            run=Path(directory)
            no_source_snapshot(run)
            for path in sorted((run/"raw").glob("*/attempt.json")):
                row=read(path)
                require(row["state"]=="executed" and row["outcome"]=="finished" and row["returncode"]==0,
                        f"missing real executed sample: {path}")
                started=datetime.fromisoformat(row["started_at"]).timestamp()
                ended=datetime.fromisoformat(row["ended_at"]).timestamp()
                require(step["started_unix_ns"]/1e9-1<=started<=ended<=step["ended_unix_ns"]/1e9+1,
                        "attempt was not executed during the fresh CLI command")
                key=case+":"+row["sample"]
                require(key not in samples,"duplicate fresh sample")
                samples[key]=dict(attempt_sha256=sha(path),raw_sha256=sha(path.parent/"result.json"),
                                  command=row["command"],started_at=row["started_at"],ended_at=row["ended_at"])
        require(samples,"no executed samples")
        return samples

    def e01(self):
        rows=[]
        for index in (1,2):
            batch,step=self.run_cli(f"e01-{index}","E01",f"{self.tag}-e01-{index}")
            result=read(batch/"design-verification.json");meta=read(batch/"batch.json")
            require(result["status"]=="PASS" and result["evidence_complete"] and result["h0_pass"],"E01 complete quick matrix failed")
            require(set(meta["runs"])==set(meta["required_cases"]),"E01 case selection incomplete")
            self.provenance("E01",meta["runs"].values())
            artifacts=read(batch/"artifacts/manifest.json")
            rows.append(dict(batch=str(batch),cache_key=artifacts["cache_key"],cache_hit=artifacts["cache_hit"],
                             source_sha256=sha(batch/"artifacts/source.json"),
                             products={name:artifacts["artifacts"][name] for name in ("driver","kernel.elf","kernel-symbols.txt","workload.bpa")},
                             samples=self.ordinary_attempts(meta["runs"],step)))
        require(rows[1]["cache_hit"] and rows[0]["cache_key"]==rows[1]["cache_key"] and rows[0]["products"]==rows[1]["products"],"E01 identical build was not reused")
        require(rows[0]["source_sha256"]==rows[1]["source_sha256"] and not set(rows[0]["samples"])&set(rows[1]["samples"]),"E01 source changed or reused sample identity")
        hidden_paths=[Path(rows[0]["batch"])]
        if not rows[0]["cache_hit"]:
            hidden_paths.append(RESULTS/"build-cache"/artifacts["recipe"]/rows[0]["cache_key"])
        preserved={str(path):sha(path) for run in meta["runs"].values() for path in (Path(run)/"raw").rglob("*") if path.is_file()}
        # Only directories first created by this harness may be hidden. Restore
        # them even on timeout/failure; never move an existing shared cache hit.
        with ExitStack() as restore:
            for path in hidden_paths:
                hidden=path.with_name(path.name+".temporarily-hidden-"+self.tag)
                require(path.is_dir() and not hidden.exists(),"cannot temporarily hide owned build evidence")
                path.rename(hidden);restore.callback(hidden.rename,path)
            self.command("e01-independent-verify",[ROOT/"experiments/run.sh","--profile","quick","verify","E01","--batch-id",batch.name])
        require(read(batch/"design-verification.json")["evidence_complete"] and all(sha(Path(path))==value for path,value in preserved.items()),"E01 independent verification changed/lost raw evidence")
        self.report["checks"]["E01"]=dict(status="PASS",batches=rows,old_batch_unavailable_during_verify=True,
                    cache_unavailable_during_verify=not rows[0]["cache_hit"],temporary_paths_restored=True);self.save()

    def e02(self):
        rows=[]
        for index in (1,2):
            batch,_=self.run_cli(f"e02-{index}","E02",f"{self.tag}-e02-{index}",(0,1))
            result=read(batch/"summary.json");spec=read(batch/"contract.json")
            required=len(spec["cases"])*len(spec["conditions"])
            require(result["evidence_complete"] and result["coverage_complete"] and result["samples"]==required
                    and result["native_status"]==result["replay_status"]==result["controls_status"]=="PASS","E02 complete real evidence failed")
            binding=read(batch/"artifacts.json");artifacts=read(batch/"artifacts/manifest.json")
            require(binding["directory"]=="artifacts","E02 retained external artifact dependency")
            raw={}
            for path in sorted((batch/"raw").glob("*.json")):
                if path.name.startswith("deployment-"):
                    continue
                value=read(path)
                require(value["batch"]==batch.name and isinstance(value["pid"],int) and value["pid"]>0,"E02 foreign/invalid worker identity")
                raw[path.name]=dict(pid=value["pid"],sha256=sha(path))
            require(len(raw)==required,"E02 raw count differs")
            rows.append(dict(batch=str(batch),source_sha256=sha(batch/"source.json"),cache_key=binding["cache_key"],cache_hit=binding["cache_hit"],
                             c1_status=result["c1_status"],samples=raw,
                             products={n:h for n,h in artifacts["files"].items() if n in {"driver","kernel.elf","kernel-symbols.txt","workload.bpa"} or n.startswith("policy-")}))
        require(rows[1]["cache_hit"] and rows[0]["cache_key"]==rows[1]["cache_key"] and rows[0]["products"]==rows[1]["products"],"E02 identical build was not reused")
        require(rows[0]["source_sha256"]==rows[1]["source_sha256"],"E02 source changed between batches")
        require(not {r["pid"] for r in rows[0]["samples"].values()}&{r["pid"] for r in rows[1]["samples"].values()},"E02 reused worker PID; cannot establish distinct processes")
        relocated=Path(tempfile.mkdtemp(prefix=self.tag+"-e02-replay-"))
        self.report["e02_replay_directory"]=str(relocated);self.save()
        copy=relocated/batch.name;shutil.copytree(batch,copy)
        self.command("e02-relocated-replay",[sys.executable,"-B",copy/"inputs/experiments/e02-authorization/pipeline.py","--internal",copy,"--action","verify"],(0,1),cwd=relocated)
        proof=read(max(copy.glob("offline-verification-*.json"),key=lambda p:p.stat().st_mtime_ns))
        require(proof["evidence_complete"] and proof["samples"]==len(rows[1]["samples"]),"E02 relocated verification incomplete")
        require(all(sha(copy/"raw"/name)==row["sha256"] for name,row in rows[1]["samples"].items()),"E02 replay changed raw")
        shutil.copy2(max(copy.glob("offline-verification-*.json"),key=lambda p:p.stat().st_mtime_ns),self.directory/"e02-relocated-verification.json")
        shutil.rmtree(relocated)
        self.report["checks"]["E02"]=dict(status="PASS",batches=rows,relocated_replay=True,temporary_replay_removed=True);self.save()

    def e03(self):
        bundles=[]
        for profile in ("quick","perf"):
            bundle=self.directory/("e03-build-"+profile)
            self.command("e03-build-"+profile,[sys.executable,"-B",RUNNER/"t6_build.py","build","--workload","domain","--profile",profile,"--directory",bundle])
            no_source_snapshot(bundle)
            record=read(bundle/"build.json")
            products={n:h for n,h in record["files"].items() if n in {"driver","kernel.elf","kernel-symbols.txt","capabilities.json","packages.json","artifact-tools.json","static-symbols.json"} or n.startswith(("artifacts/","members/","generated/","packages/"))}
            bundles.append(dict(path=str(bundle),cache_key=record["cache_key"],cache_hit=record["cache_hit"],products=products))
        require(bundles[1]["cache_hit"] and bundles[0]["cache_key"]==bundles[1]["cache_key"] and bundles[0]["products"]==bundles[1]["products"],"E03 quick/perf recompiled the same artifacts")
        runs=[]
        for index,bundle in enumerate(bundles,1):
            rid=f"{self.tag}-e03-{index}"
            self.command(f"e03-quick-{index}",[ROOT/"experiments/run.sh","--profile","quick","all","E03","--run-id",rid,"--domain-build",bundle["path"]])
            run=RESULTS/"E03/quick"/rid;no_source_snapshot(run)
            result=read(run/"derived/summary.json")
            require(result["matrix_complete"] and not result["failures"] and result["verified_cases"]==193
                    and result["verified_sequences"]==453,"E03 complete quick matrix failed")
            samples={}
            for path in sorted((run/"raw").glob("*/sequence.json.gz")):
                with gzip.open(path,"rt") as stream:
                    raw=json.load(stream)
                process=raw["process_instance_id"]
                require(process and process not in samples,"E03 duplicate process instance")
                samples[process]=dict(raw_sha256=sha(path),sequence_id=raw["sequence_id"])
            require(len(samples)==453,"E03 missing fresh raw sequences")
            runs.append(dict(path=str(run),samples=samples,summary_sha256=sha(run/"derived/summary.json")))
        require(not set(runs[0]["samples"])&set(runs[1]["samples"]),"E03 reused process instances")
        archive=self.directory/"e03-quick-replay.tar.gz"
        script="import sys,json;from pathlib import Path;sys.path.insert(0,sys.argv[1]);from domain_experiment import export;print(json.dumps(export(Path(sys.argv[2]),Path(sys.argv[3]))))"
        self.command("e03-export",[sys.executable,"-B","-c",script,RUNNER,runs[1]["path"],archive])
        relocated=Path(tempfile.mkdtemp(prefix=self.tag+"-e03-replay-"))
        self.report["e03_replay_directory"]=str(relocated);self.save()
        unpack(archive,relocated);no_source_snapshot(relocated)
        self.command("e03-relocated-replay",[sys.executable,"-B",relocated/"verify.py"],cwd=relocated)
        original=read(Path(runs[1]["path"])/"derived/summary.json")
        regenerated=read(relocated/"run/derived/summary.json")
        require(regenerated==original,"E03 relocated raw produced a different complete summary")
        shutil.copy2(relocated/"run/derived/summary.json",self.directory/"e03-relocated-summary.json")
        shutil.rmtree(relocated)
        self.report["checks"]["E03"]=dict(status="PASS",bundles=bundles,runs=runs,relocated_replay=True,
                                                  full_summary_equal=True,export_sha256=sha(archive),temporary_replay_removed=True);self.save()

    def e08(self):
        batch,step=self.run_cli("e08","E08",f"{self.tag}-e08",(0,1))
        result=read(batch/"summary.json");meta=read(batch/"batch.json")
        required={"E08-A","E08-B","E08-C","E08-D","E08-F"}
        require(required<=result["cases"].keys() and all(result["cases"][case]["state"]=="verified" for case in required),"E08 A/B/C/D/F regression failed")
        for case,row in result["cases"].items():
            require(case in required or case=="E08-E" and row.get("eligibility")=="conditional","unexpected E08 failure")
        runs={case:str(RESULTS/"E08/quick"/rid) for case,rid in meta["binding"]["runs"].items()}
        self.provenance("E08",runs.values())
        samples=self.ordinary_attempts(runs,step)
        replay=[]
        for path in (Path(runs["E08-F"])/"raw").glob("*/result.json"):
            raw=read(path)
            require(len(raw["references"])==len(raw["rebuilt"])==4 and raw["source_build_reproduced"] is False
                    and raw["long_term_archive"] is False,"E08-F scope/evidence changed")
            replay.append(dict(path=str(path),sha256=sha(path),rebuilt=raw["rebuilt"]))
        require(replay,"E08-F did not replay actual archived evidence")
        self.report["checks"]["E08"]=dict(status="PASS",batch=str(batch),native_cases=sorted(required),
                    overall_status=result["status"],samples=samples,replay=replay,H6_S="NOT_VERIFIED",H6_A="NOT_VERIFIED");self.save()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory",type=Path,required=True,help="new evidence directory, preferably experiments/results/validation/...")
    parser.add_argument("--timeout-seconds",type=int,default=7200,help="per real command timeout; no retries")
    args=parser.parse_args()
    destination=args.directory.resolve()
    require(args.timeout_seconds>0,"timeout must be positive")
    require(not destination.is_relative_to(ROOT) or destination.is_relative_to(RESULTS),"put harness outputs under experiments/results or outside the checkout")
    require(not destination.exists(),"acceptance output exists; choose a new directory")
    # Check before scanning files; never run this suite beside formal sampling.
    from performance_host import exclusive
    with exclusive():
        pass
    destination.mkdir(parents=True)
    acceptance=Acceptance(destination,args.timeout_seconds)
    before=layout=before_disk=None
    success=False
    try:
        before=source_identity(ROOT);layout=source_layout(ROOT,before);before_disk=footprint()
        write(destination/"source-before.json",dict(files=before,layout=layout))
        write(destination/"footprint-before.json",before_disk)
        acceptance.e01();acceptance.e02();acceptance.e03();acceptance.e08()
        success=True
    except BaseException as error:
        acceptance.report["failure"]=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
        print(traceback.format_exc(),file=sys.stderr)
    finally:
        try:
            require(before is not None and layout is not None and before_disk is not None,"initial source audit did not complete")
            after=source_identity(ROOT);after_layout=source_layout(ROOT,after);after_disk=footprint()
            write(destination/"source-after.json",dict(files=after,layout=after_layout))
            write(destination/"footprint-after.json",after_disk)
            allowed=acceptance.allowed_provenance
            permitted=lambda name: name not in before_disk and (name in allowed or any(Path(name) in Path(p).parents for p in allowed))
            changes={name:dict(before=before_disk.get(name),after=after_disk.get(name))
                     for name in before_disk.keys()|after_disk.keys() if before_disk.get(name)!=after_disk.get(name)}
            unexpected={name:row for name,row in changes.items() if not permitted(name)}
            write(destination/"source-side-changes.json",dict(unexpected=unexpected,
                    intentional_provenance={n:row for n,row in changes.items() if permitted(n)}))
            unchanged=before==after and layout==after_layout and not unexpected
            acceptance.report["checks"]["source_read_only"]=dict(status="PASS" if unchanged else "FAIL",source_bytes_equal=before==after,
                       source_layout_equal=layout==after_layout,unexpected_paths=sorted(unexpected),
                       intentional_provenance_paths=sorted(n for n in changes if permitted(n)),
                       method="full source SHA256/layout plus ignored-file inode/size/mode/mtime/ctime and directory inventory")
            success=success and unchanged
        except BaseException as error:
            acceptance.report["source_audit_failure"]=dict(type=type(error).__name__,message=str(error));success=False
        acceptance.report.update(status="PASS" if success else "FAIL",ended_unix_ns=time.time_ns())
        acceptance.save()
    print(acceptance.report["status"],destination/"acceptance.json",flush=True)
    return 0 if success else 1


if __name__=="__main__":
    def interrupted(signum,frame):
        raise KeyboardInterrupt(f"signal {signum}")
    signal.signal(signal.SIGTERM,interrupted)
    sys.exit(main())
