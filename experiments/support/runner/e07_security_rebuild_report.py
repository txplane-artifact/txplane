"""Report source-rebuild acceptance and a separate nonempty-write rollback workload."""
import argparse,csv,json,subprocess
from pathlib import Path
from e07_security import check_build,sha
from e07_security_v2 import verify
from e07_security_rollback import verify as rollback_verify

def report(build,acceptance,negative,rollback_build,rollback,out):
    build,acceptance,negative,rollback_build,rollback,out=map(lambda p:Path(p).resolve(),(build,acceptance,negative,rollback_build,rollback,out))
    manifest=check_build(build);a=verify(build,acceptance);n=verify(build,negative);r=rollback_verify(rollback_build,rollback)
    assert a['stage']=='acceptance' and n['stage']=='negative-off'
    mutations=json.loads((rollback/'oracle-mutations.json').read_text());assert mutations['status']=='PASS' and len(mutations['mutations'])==4
    # Independently confirm the archived source bytes are present, not just hashes.
    inventory=json.loads((build/'source-snapshot.json').read_text())
    for name,digest in inventory.items():
        path=(build/'source-snapshot'/name).resolve()
        assert path.is_relative_to(build/'source-snapshot') and sha(path)==digest
    out.mkdir(parents=True,exist_ok=True)
    rows=[]
    for value in r['results']:
        x=value['records'];rows.append(dict(variant=value['variant'],probe=value['probe'],first_status=x[0]['status'],first_gas=x[0]['gas'],read_after_first=x[1]['returned'],normal_write=x[2]['returned'],read_after_recovery=x[3]['returned'],raw_sha256=value['raw_sha256']))
    with (out/'rollback-results.csv').open('w') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    latex=[r'\begin{tabular}{lrrr}',r'\hline',r'Variant & Read after attempt & Normal write & Final read \\',r'\hline']
    for row in rows:
        if row['probe']=='trace':latex.append(f"{row['variant']} & {row['read_after_first']} & {row['normal_write']} & {row['read_after_recovery']} "+r'\\')
    latex += [r'\hline',r'\end{tabular}']
    (out/'rollback-table.tex').write_text('\n'.join(latex)+'\n')
    summary=dict(status='PASS',science_pass=False,acceptance_checks=a['checks'],negative_off_checks=n['checks'],rollback_checks=r['checks'],rollback_mutations=4,source_files=len(inventory),build=str(build),build_sha256=sha(build/'resolved.json'),acceptance=str(acceptance),negative=str(negative),rollback_build=str(rollback_build),rollback=str(rollback),rollback_build_sha256=sha(rollback_build/'resolved.json'),source_snapshot_sha256=sha(build/'source-snapshot.json'))
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    shutil_copy=lambda source,name:(out/name).write_bytes(source.read_bytes())
    shutil_copy(rollback/'oracle-mutations.json','rollback-oracle-mutations.json')
    shutil_copy(acceptance/'oracle-mutations.json','acceptance-oracle-mutations.json')
    dot='''digraph Rollback {
      rankdir=TB;graph [ranksep=0.35];node [shape=box,fontname="Helvetica",style=rounded];
      initial [label="Ledger object 101\nvalue=0, version=1"];
      store [label="A.state: volatile store 42\nTRACE observes real ObjectStore"];
      call [label="A.state -> B.run -> A.run\nCONTRACT-level reentry"];
      reject [label="Kernel / Host / Static\nReject 77; charge metered fee",color="#007a65"];
      keep [label="Ledger stays 0, version=1\nNext read returns 0"];
      recover [label="Normal write succeeds\nLedger = 1, version=2"];
      allow [label="Unbound / explicit library bypass\nCommit 42, version=2",color="#a35b16"];
      positive [label="Read 42; normal increment\nLedger = 43, version=3"];
      initial -> store -> call;call -> reject -> keep -> recover;call -> allow -> positive;
      probe [shape=note,label="OFF / TRACE agree on result and Gas\nNo new performance claim"];
      recover -> probe;positive -> probe;
    }'''
    figures=out/'figures';figures.mkdir(exist_ok=True);path=figures/'write-reentry-rollback.dot';path.write_text(dot)
    for ext in ('svg','pdf','png'):subprocess.run(['dot','-T'+ext,str(path),'-o',str(path.with_suffix('.'+ext))],check=True)
    table='\n'.join(f"| {x['variant']} | {x['first_status']} | {x['read_after_first']} | {x['normal_write']} | {x['read_after_recovery']} |" for x in rows if x['probe']=='trace')
    text=f'''# E07 Security Hooks: Source code reconstruction and non-empty write set rollback testing

## This round’s conclusion

After restoring the v2 build wiring, in the new artifact directory `{build.name}` Built from source using the Cargo compilation cache. Historical Kernel/driver ELF files were excluded. Completed **{a['checks']} Basic acceptance items, {n['checks']} Item off: negative/recovered acceptance**. The write load for independent real objects is completed **{r['checks']} Item check**, The results of the off/trace process are consistent with the charged Gas; all four traces of the re-sealing rollback are identified by the corresponding semantic assertions.

This complements the evidence for source code reconstruction and rejection/recovery in the case of empty write sets.**No additional 15,000 performance steady-state samples were collected in this round**; Previously [Performance report](../v2-report/formal-sampling-and-negative-tests.md) It still belongs to its sealed build and cannot be directly attributed to this batch of source code.

## Construct and reproduce the fix

- Restore six compiled fixed drivers: plain/host × off/count/trace; reject them before execution if the requested probe does not match. The combination of the mutual exclusion feature cannot be compiled.
- Restore normal, Host, static, missing context, damaged context, and clean Kernel; negative features only exist in experimental builds.
- G3 trace uses versioned security evidence pages to avoid relying on the old E04 private table layout. The entry point is uniquely resolved by the actual contract manifest. It does not use the incorrect dependency closure for the A-root entry point.
- Restoring the wall clock/thread CPU calibration and preparing time records, along with the complete 103 sampling capacities and a unified paper entry. The restoration of sampling capabilities does not mean that new performance metrics have been generated in this round.
- Save the build commands, toolchain, artifact summary, source code content snapshot, and snapshot summary. This report will verify each of them one by one **{len(inventory)} One source code file**. The compilation cache and toolchain still belong to the build environment. It is not claimed that the entire toolchain can be rebuilt offline with just reports.

## Non-empty write set experiment

Add `w-security-rollback-v1`, Added with formal writable object parameters for root A only `state` Entrance, B1–B4 use the same base construction for the artifacts; A’s `run` The entrance remains reserved. Five variants share this business version, with mandatory authorization, Gas, and effect submission paths remaining enabled. This load is used for security acceptance and should not be mixed with the original scalar load performance matrix.

Each position can execute four transactions continuously within the same Factory:

1. The initial object 101 is a 4-byte integer with value 0 and version 1. A.state is first written to 42 and then read back. After that, B.run is called, followed by a callback to A.run.
2. After verifying the rejection, the value of reading the ledger object is 0. If there is no binding or explicit bypass of the database comparison, the value is 42.
3. The object increases normally, and the verification can still be submitted. The result is either 1 or 43.
4. Read again to verify the persistent results and version.

The read scenarios share the same writable parameter entry, but only read operations are performed. Oracle requires that the byte, version, and changed sets remain unchanged. The rejection scenario requires errors 77, no business effects, unchanged object bytes and version, and normal settlement of metering fees. Changes in fees cannot be considered as failures in business rollback. The trace must include actual object write events and expected write values. Off must have no diagnostic outputs. Kernel/Host rejects before the target View is published, and static rejects after the target View is published. The original intervention timing differences are still retained.

| location | first result | Read values after rejection/submission | Write return values normally | Read value after restoration |
|---|---|---:|---:|---:|
{table}

![Writing, Rejection, and Recovery](figures/write-reentry-rollback.svg)

## It can be used in the presentation of the paper

In the supplementary load after the object is written across the entry point, Kernel SECURITY, Host reference, and normal static security libraries all reject transactions. The ledger object remains at its initial value and original version. Subsequently, normal writes can be successfully submitted. The same object modifications were submitted without any binding or explicit deletion of static library checks, indicating that the rejected transactions were not actually missing any writes. This result supports the business atomicity of the tested transaction path and the ability to recover from exceptions, while also maintaining the dependencies of static libraries on entry points and late interventions.

This bounded experiment does not cover arbitrary object topologies, CREATE/DELETE/transfer, multi-object write sets, all OOG or host faults, or partial rollback. Native-body versus boundary costs, USER/KERNEL instruction attribution, physical residency and performance regressions before and after clean integration remain open; `science_pass=false` keep.

## Oracle and evidence

`security-rollback-001` The first round of execution failed because the verifier mistakenly treated the host object handle as an import serial number, resulting in no observation association. This issue has been corrected by associating through the real page mapping, and the process has been rerun completely `security-rollback-002`. The first-round original records will be retained and not included in the number of items passed in this report.

`rollback-results.csv` Retain the results of off/trace for each position, as well as the raw SHA256 values; `summary.json` Register the construction, acceptance path, and summary. The four variations involve falsifying the bytes of the object after rejection, deleting the actual write events, deleting the changed objects used as controls, and falsifying the bytes of the object after recovery. Even after recalculating the JSONL seal, it must still be specified with a semantic assertion of rejection. Parsing errors do not count as a pass.

## Rerun command

Execute in the root directory of the warehouse. The output directory must be a new directory:

```sh
python experiments/support/runner/e07_security.py prepare --extended --output experiments/results/E07/<build>
python experiments/support/runner/e07_security_v2.py run --stage acceptance --build experiments/results/E07/<build> --output experiments/results/E07/<acceptance>
python experiments/support/runner/e07_security_v2.py run --stage negative-off --build experiments/results/E07/<build> --output experiments/results/E07/<negative>
python experiments/support/runner/e07_security_rollback.py prepare --build experiments/results/E07/<build> --output experiments/results/E07/<rollback-build>
python experiments/support/runner/e07_security_rollback.py run --build experiments/results/E07/<rollback-build> --output experiments/results/E07/<rollback-raw>
python experiments/support/runner/e07_security_rollback.py selftest --build experiments/results/E07/<rollback-build> --output experiments/results/E07/<rollback-raw>
```

The complete performance lifecycle is available `./experiments/run.sh all E07 --case E07-SEMANTIC-PLACEMENT-SEC --profile full --run-id <new-id>`; It will generate new basic acceptance and official off matrices. The rollback load will use the aforementioned independent entry points to avoid altering the original performance load.
'''
    (out/'source-rebuild-and-nonempty-write-set-rollback.md').write_text(text)
    print(json.dumps(summary))

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('build','acceptance','negative','rollback-build','rollback','out'):p.add_argument('--'+name,required=True)
    a=p.parse_args();report(a.build,a.acceptance,a.negative,a.rollback_build,a.rollback,a.out)
