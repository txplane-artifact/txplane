"""Extend the paper report with off-negative equivalence and source provenance."""
import argparse,csv,json,subprocess
from pathlib import Path
from e07_security import ROOT,sha
from e07_security_v2 import verify
from e07_security_v2_selftest import audit


def report(build, acceptance, negative, output):
    build, acceptance, negative, output=map(lambda p:Path(p).resolve(),(build,acceptance,negative,output))
    output.mkdir(parents=True,exist_ok=True)
    traced=verify(build,acceptance);off=verify(build,negative)
    if traced['stage']!='acceptance' or off['stage']!='negative-off':raise ValueError('wrong stages')
    audit(build,acceptance,output/'oracle-mutations.json')
    def key(r):
        j=r['job'];return j['variant'],j['kind'],j['op'],j['root']
    references={key(r):r for r in traced['results'] if r['job']['probe']=='trace'}
    rows=[]
    for r in off['results']:
        reference=references[key(r)]
        projection=lambda x:[(v['role'],v['status'],v['gas'],v['outcome']) for v in x['records']]
        if projection(r)!=projection(reference):raise ValueError('off/trace negative semantics or Gas differ')
        job=r['job']
        rows.append(dict(variant=job['variant'],kind=job['kind'],root=job['root'],op=job['op'],
                         status=r['records'][0]['status'],gas=r['records'][0]['gas'],
                         recovery=r['records'][1]['status'],trace_job=reference['job']['id'],off_job=job['id'],
                         off_sha256=sha(negative/job['id']/'raw.jsonl'),trace_sha256=sha(acceptance/reference['job']['id']/'raw.jsonl')))
    with (output/'negative-off-equivalence.csv').open('w') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    resolved=json.loads((build/'resolved.json').read_text())
    paths=['experiments/support/transaction-driver/Cargo.toml','experiments/support/transaction-driver/src/control.rs',
           'kernel/Cargo.toml','kernel/src/e07_security.rs','experiments/support/runner/e07_security.py','experiments/support/runner/e07_guests.py']
    drift=[dict(path=p,build_source_sha256=resolved.get('driver_source_sha256') if p.endswith('/src/control.rs') else resolved['source'].get(p),current_sha256=sha(ROOT/p)) for p in paths]
    for row in drift:row['matches']=row['build_source_sha256']==row['current_sha256']
    (output/'source-rebuild-audit.json').write_text(json.dumps(dict(scope='six critical build/producer files; hash difference is not by itself semantic drift',files=drift),indent=2)+'\n')
    summary=dict(status='PASS',checks=off['checks'],pairs=len(rows),science_pass=False,
                 build=str(build),acceptance=str(acceptance),negative_off=str(negative),
                 build_sha256=sha(build/'resolved.json'),negative_plan_sha256=sha(negative/'plan.json'),
                 oracle_sha256=sha(Path(__file__).with_name('e07_security_v2.py')),
                 current_source_matches_build=all(r['matches'] for r in drift))
    (output/'negative-off-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    dot='''digraph Intervention {
      rankdir=LR; graph [label="E07 G3: reentry intervention and evidence boundaries",labelloc=t];
      node [shape=box,style=rounded,fontname="Helvetica"];
      call [label="A -> B -> A\nAttempt reentry"];
      kh [label="Kernel SECURITY / Host\nTrusted CALL_ENTER check"];
      deny [label="Reject 77 BEFORE target View\n2 USER Views published",color="#007a65"];
      publish [label="Static library\nPublish target USER View"];
      guard [label="Trusted context query\nUSER library predicate"];
      late [label="Reject 77 AFTER target View\n3 USER Views published",color="#a35b16"];
      bypass [label="Explicitly delete library call\nCounterfactual artifact only"];
      allow [label="Reentry commits\nNo context query"];
      recovery [label="Next root-only transaction commits\nOFF and TRACE: same outcome / Gas"];
      call -> kh -> deny -> recovery;
      call -> publish -> guard -> late -> recovery;
      publish -> bypass [style=dashed];bypass -> allow -> recovery;
      scope [label="Scalar-return workload\nNo proof of nonempty write-set rollback",shape=note];
      recovery -> scope [style=dotted];
    }'''
    figures=output/'figures';figures.mkdir(exist_ok=True);path=figures/'intervention-evidence.dot';path.write_text(dot)
    for ext in ('svg','pdf','png'):subprocess.run(['dot','-T'+ext,str(path),'-o',str(path.with_suffix('.'+ext))],check=True)
    text=f'''# E07 Safety Hooks: Ablation Evidence Supplement and Replay Audit

> This document retains the audit conclusions before the restoration of the source code. The construction of the gap has been repaired. The new source code construction and the acceptance of the actual write set will be announced later [Latest report](../rebuild-rollback-report/source-rebuild-and-nonempty-write-set-rollback.md). The source of historical samples remains unchanged.

According to the frozen matrix in the design document “04_Sub-experiment Design and Proposition Mapping” §10.1.2, this round of supplementary testing **36 pairs of probe-off negative/recovery sequences, 72/72 passed inspections**; The results, error categories, charged Gas, and recovery results are consistent with those of the historical trace sequences. The new batch is `{negative.name}`, stored `security-build-v3` binary,**Neither recompiled from the current source code, nor re-collected performance samples**.

[Formal sampling report](formal-sampling-and-negative-tests.md) The 15,450 timing records have been reviewed using the enhanced oracle method; the measurement dimensions for 10 paired blocks and 15,000 steady-state samples remain unchanged. The original 170 acceptance criteria have also been met. This retest does not increase the number of performance statistics samples, nor does it generate any new independent scientific credits.

## Design requirements and available evidence

| Design requirements | Existing/Newly Measured Artifacts | Supported conclusions |
|---|---|---|
| Kernel bound/unbound single-factor ablation | Same Kernel ELF, fixed business; 10 paired blocks | The optional binding introduces incremental services, not purely predicate-based time consumption |
| Static/Kernel/Host three-position | Independent five domains, successfully entered on 1/8/18 | Compare the costs of fixing successful loads; security is equivalent to partial |
| Five declarations for re-entry into the entrance | TRACE and the newly added OFF both include recovery functions | Kernel/Host/static: 77 rejections; unbound/Explicit bypass allowed |
| Missing context, incorrect version, forged target | Three independent artifacts. TRACE and OFF both reject 78 | These specific negative examples are fail-closed. Not all abnormal fields are covered |
| Failure of HCALL_CONTEXT during runtime | 4 artifacts that actually hit the TRACE index in normal positions | Failure termination, no settlement, then recovery; OFF: no such injection capability |
| 64 calls | Both TRACE/OFF attempts failed at the common capacity boundary | The resource degradation point cannot be used as a successful sample |
| oracle credibility | 13 types of real records of variations, recalculating the SHA256 footer | Semantic checking can identify listed errors, and does not depend on the failure of the encapsulation summary |
| Code and transportation costs | Actual ELF segment size, KCALL/HCALL counts, and bytes | It cannot replace the costs associated with physical residency, native segmentation, or identity segmentation commands |

![Point of refusal and the boundary between evidence](figures/intervention-evidence.svg)

## Adding experiments and criteria

`negative-off` Select 36 pairs from the existing negative matrix. Exclude those that rely on trace controllers for runtime injection. Keep track of capacity, user failures, all re-entry entries, and four types of static library reference artifacts. After each pair performs a negative transaction, run the root-only recovery process with the same Factory. All off observations must be empty.`negative-off-equivalence.csv` Provide the results for each group, Gas, original record SHA256, and the corresponding trace job. The comparison keys include position, input type, op, and root entry.

The driver rejected the runtime injection requested by `security-v2-negative-off-001` with `invalid transaction recipe`. The incomplete batch is retained and excluded from the pass count. The completed `-002` batch omits that unsupported combination.

Oracle adds a new business function to check the number of CALL KCALL calls, and fixes the policy rejection category to `Rejected(InvalidEffect)`. 13 types of variation errors include receipt return, rejection categories/error codes/root frames, missed injection hits, error fees, fake targets not actually delivered, additional views, missing business calls, and failures in diagnosis and recovery. Each item must meet the specified semantic assertions; exceptions, KeyError, or other reasons for rejection do not count as successful. See the results below `oracle-mutations.json`.

## Results described in the paper

On this reference RV32 interpreter path and frozen workload, each paired service-time increase for bound Kernel NoReentry versus the unbound configuration was positive. For two contracts with 1 call **5.777 ms [4.854, 6.255]**, Two contracts, 8 calls **15.032 ms [14.907, 15.147]**, Five contracts, 8 calls **15.264 ms [15.090, 15.460]**(95% of the block bootstrap confidence interval. This includes binding admission, preparation, and execution. The entire difference cannot be attributed to the rule ontology.

Host used about 8.20%–15.69% less service time than Kernel, and static used about 32.46%–36.92% less, averaging ratios by block. These comparisons cover successful paths in the measured implementations. Static rejects after target View publication, while Kernel/Host reject before it. Removing the static entry check allowed reentry in the control. The successful Kernel workload used no native semantic-service HCALL, whereas Host issued 2/9/9 per transaction. The experiment lacks independent stage timings to apportion the effects of fewer boundary crossings and interpreter cost.

## Current source code replication gap (newly discovered in this round))

Current submission `35748840` It includes the v2 runner and report, but `e07_security.py prepare` remains v1, `materialize` Does not accept v2/fault parameters; driver Cargo is not registered `e07-sec-off/count/trace`, Kernel Cargo has not registered two context failure features. As mentioned in the previous report `prepare --extended` Currently, this operation cannot be performed.`source-rebuild-audit.json` Register the current summaries of six key source code files and historical build summaries; the driver uses the final reconstructed independent summary.

This round of repairs `check_build` The v1/v2 feature set identifies artifacts, still strictly checking the complete artifact summary and build commands, allowing verification and rerunning of sealed artifacts.**This fix does not mean that the missing build implementations have been restored**. This article retains the existing experimental facts, but the current checkout does not have the conditions to reconstruct v2 from scratch, `science_pass=false` Retained. The rollback of the non-empty write set, physical residency, and mutual exclusion phase times have not yet been resolved.

## The artifact has been replicated from the local storage

Run in the root directory of the warehouse (the output directory for the new run must not exist)):

```sh
python experiments/support/runner/e07_security_v2.py run --stage negative-off --build experiments/results/E07/security-build-v3 --output experiments/results/E07/<new-negative-off>
python experiments/support/runner/e07_security_v2_selftest.py --build experiments/results/E07/security-build-v3 --raw experiments/results/E07/security-v2-acceptance-001 --output /tmp/e07-v2-mutations.json
python experiments/support/runner/e07_security_v2_audit_report.py --build experiments/results/E07/security-build-v3 --acceptance experiments/results/E07/security-v2-acceptance-001 --negative experiments/results/E07/security-v2-negative-off-002 --output experiments/e07-conditional-sharing/cases/semantic-placement-sec/v2-report
```

The DOT source is provided in the same directory as SVG/PDF. The original data and executable artifacts are located in the results that are ignored by Git. It is not guaranteed that these artifacts can be obtained by simply cloning the repository. The main table of the paper can be used with existing resources `off-table.tex`, And retain the rejection time point and reproduction boundary of this supplementary report.
'''
    (output/'additional-ablation-evidence-and-reproduction-audit.md').write_text(text)
    print(json.dumps(summary))

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for key in ('build','acceptance','negative','output'):p.add_argument('--'+key,required=True)
    a=p.parse_args();report(a.build,a.acceptance,a.negative,a.output)
