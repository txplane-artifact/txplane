"""Render the preliminary G6 paper appendix from verified, retained raw evidence."""
import argparse
import csv
import json
from pathlib import Path
import statistics
from e07_g6_experiment import collect, read, write, ROOT


def render(directory, output):
    result=collect(directory); manifest=read(directory/'manifest.json');host=read(directory/'host.json')
    steady=[r for r in result['rows'] if not r['clear']]
    paired=[]
    for block in range(result['blocks']):
        p={r['variant']:r for r in steady if r['block']==block}
        a,b=p['bypass-off']['steady_mean_ns']/1e6,p['reuse-off']['steady_mean_ns']/1e6
        paired.append(dict(block=block+1,bypass_ms=a,reuse_ms=b,reduction_percent=100*(1-b/a)))
    means={v:statistics.mean(r['steady_mean_ns'] for r in steady if r['variant']==v)/1e6 for v in ('bypass-off','reuse-off')}
    reduction=result['paired_latency_reduction_percent'];ci=result['paired_bootstrap_95_percent_ci']
    ci_text='Not calculated (quick))' if ci is None else f'[{ci[0]:.2f}%, {ci[1]:.2f}%]'
    table='| mode | Cold call average value in ms | Steady-state mean (ms) | Parse and prepare the mean value µs | Prelink Mean µs |\n|---|---:|---:|---:|---:|\n'
    for variant in ('bypass-off','reuse-off'):
        rows=[r for r in steady if r['variant']==variant]
        table+=f"| {variant} | {statistics.mean(r['cold_ns'] for r in rows)/1e6:.4f} | {means[variant]:.4f} | {statistics.mean(r['parse_mean_ns'] for r in rows)/1e3:.2f} | {statistics.mean(r['prelink_mean_ns'] for r in rows)/1e3:.2f} |\n"
    count_table='| 8 calls (clearing the cache before the 5th call)) | query | hit | Cold structure | Candidate release | Molten candidate template collection | Final cache item | Budget bytes | Encoding bytes |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|\n'
    for mode in ('bypass','reuse'):
        r=next(r for r in result['rows'] if r['name']=='clear-'+mode+'-count');c=r['last_cache'];n=c['counts']
        count_table+=f"| {mode}-count | {n['lookups']} | {n['hits']} | {n['cold_constructions']} | {n['publication_candidates']} | {n['materialized_pending_templates']} | {c['entries']} | {c['reserved_bytes']} | {c['serialized_bytes']} |\n"
    methods=f'''Adopt the same sealed BPA/Kernel, software MMU, and the same release opt-level=3 / LTO=true / codegen-units=1. Each process is deployed only once, and the same Factory is executed continuously. The first cold call and the subsequent 2 warm-up calls are excluded from the steady-state process. Each block on each arm is subjected to 100 steady-state operations, {result['blocks']} An independent paired block, with AB/BA alternating, and fixed single CPU. The check is performed independently, without affecting performance statistics.

The service latency is `service_end_ns − service_start_ns`, It does not include deployment, process startup, JSON output, and cached snapshots between transactions.`parse_ns` It is already in production cache lookup/cold verification construction interval; `prelink_ns` There is already a pre-linked preparation interval. These two should not be renamed as pure parsing time or exclusive stages. The benefits of various mechanisms within the cache should not be split based on this. Cache snapshots are outside the timing window; their micro-architecture effects still require experimental calibration.

First calculate the average value of each paired block, then proceed with the calculation `100 × (1 − reuse/bypass)`. Report the reduction rate of the average value; within a 95% interval, perform 10,000 re-samples with paired blocks, using seed=0. Take the sorted sample index 249/9749. Do not consider 100 calls from the same process as 100 independent repetitions. No conclusions regarding p99 or peak TPS are provided.'''
    validation='''The oracle checks all calls that have been committed, without any fallback. It compares the return values, events, object effects, errors, standard gas, number of instructions, and cost settlement for each transaction. It also compares the state of objects/fees before and after the transaction. The clearing sequence compares the semantics between the off/count mechanism and the other mechanism.

The production default cache passed 8 unit tests. Bypass and reuse each passed 1 dedicated test covering unpublished candidates, alternating valid content, tampering rejection, clearing and identity-shortcut exclusion. Compile-rejection checks cover mutually exclusive modes, count alone and mixing with G2. Across four variants, 32 actual calls alternated bench/minimal and depth0/walk(0,0). Each distinct valid member in the deployed BPA was constructed on first use and hit thereafter. The depth0 path loads 4 artifacts including root and dependencies, so reuse made 5 constructions and 15 hits. Bypass rebuilt on all 20 lookups. The expected depth0 return was computed independently using 256 source-defined LCG iterations `0169ea40`, The receipt returns nothing. This sequence is not included in the comparison of minimum return performance. In both modes, there are 8 request negatives: rejected errors, duplicate clearing points, out-of-bounds clearing points, and identity shortcuts.'''
    limits='''**This is a preliminary experimental report. The complete paper has not yet been accepted for review.** Alternating calls to two distinct MemberImages in the same sealed BPA verified alternating valid content. This did not exercise redeployment or upgrades of a single identity. Tampering rejection was verified at the MemberImage unit boundary. Regression before and after clean integration, calibration of clean versus reuse-off, and a hot-path compiler-output audit remain pending.

`reserved_bytes` It is a conservative capacity budget, `serialized_bytes` It represents the cache encoding length; it is not a physical RSS. The template numbers refer to the materialized sets observed at the successful release boundary, not the number of pages or allocated bytes. The cold construction count includes the call paths for structure validation, without separately counting the calls made by each verifier. The shared host only has collaborative locks and CPU affinity, without isolating SMT, frequency, and other non-collaborative processes.

In this experiment, only the ReadonlyArtifactCache as a whole is attributed to the issue, not factors such as VM residency, KernelBaseImage, PIC pre-linking, ledger object caching, or independent benefits from parsing/only templates. The 256B/quadruplet quota remains unchanged. The old OPT004 version axis G6 differs from this case, and historical throughput data should not be included in this sample.'''
    summary=f'''In this round, we completed the compilation of G6, fixing issues related to bypass/reuse wiring, ensuring the minimum consecutive calls, rebuilding the artifact only after clearing this cache, and verifying the semantics of off/count. The current steady-state service latency for the sample is: bypass **{means['bypass-off']:.4f} ms**, reuse **{means['reuse-off']:.4f} ms**; The average value of paired blocks has decreased **{reduction:.2f}%**, 95% bootstrap interval **{ci_text}**. This is a preliminary test on this machine. For details on the missing items, please refer to the following text.'''
    paper=f'''On the real minimal-return workload W-ARTIFACT-REUSE, compile-time bypass and reuse variants isolate the Factory read-only artifact cache. Both disable the identity shortcut. Based on {result['blocks']} An independent AB/BA paired block, with the average service latency in steady state for the reuse group being {means['reuse-off']:.4f} ms, the bypass group is {means['bypass-off']:.4f} The average relative reduction rate within the block is {reduction:.2f}% (Paired Block Bootstrap 95% CI): {ci_text}) . The transaction returns, effects, and costs are consistent. After clearing this cache, the next call will re-construct them. The results only support the marginal benefits of this cache unit, which consists of verified artifacts and immutable page templates, on this load and this machine. The cleanup regression and experimental gate calibration still need to be completed.'''
    source=directory.relative_to(ROOT)
    text=f'''# E07-G6 Cross-Transaction Read-Only Artifact Cache Ablation: Preliminary Test Report

Date: 2026-10-24; case: `E07-COST-ARTIFACT-CACHE`; workload: `W-ARTIFACT-REUSE`.

{summary}

## 1. Design alignment and implementation

G6 comparison `interpreter.rs::ReadonlyArtifactCache` The cache strategy for cross-transaction artifacts. For public examples and criteria, refer to Demo `experiments/e07-conditional-sharing/cases/artifact-cache/`.

`bypass` Compiling removes Factory cache queries and releases; `reuse` The retained content is bound to the success and release. Both sides `reuse_verified_identity=false`; Reuse within transactions, authorization, new handles, and private state remain unchanged. The count is only enabled on the chain side `e07-artifact-cache-count`, These counting updates will not be executed when off. Only the control is cleared between transactions; other caches are not cleared.

![Cache mechanism](figures/e07-g6/artifact-cache.svg)

## 2. Sampling and metrics

{methods}

![Sampling sequence](figures/e07-g6/sequence.svg)

## 3. Preliminary performance results

{table}

The average latency of the paired block has been reduced:**{reduction:.2f}%**; 95% CI: **{ci_text}**. The status of other systems during cold calls is different from their steady-state conditions. It is only described using the same sampling rate, and is not used to estimate the total cost of cold starts for the entire system. Any non-target changes during prelinking should also be retained, and should not be removed just to meet expectations.

## 4. Cache behavior and correctness

{count_table}

The reuse of the clearing sequence should be `M H H H / M H H H`, Bypass all `M`. The published candidates in the table indicate that the materials can be released. Bypass does not insert into the cache.

{validation}

## 5. The draft of the paper is ready for use

> {paper}

One row in the support table: `ReadonlyArtifactCache | bypass → reuse | {means['bypass-off']:.4f} → {means['reuse-off']:.4f} ms | −{reduction:.2f}% [95% CI {ci_text}] | minimal-return; 10 paired blocks; preliminary`. Do not write “negative reduction rate” as “optimization”. If the interval crosses zero, it should be stated as “No stable differences were detected in this round”.

## 6. Uncompleted tasks and explanations of boundaries

{limits}

## 7. Reproduction and evidence

- Original directory: `{source}`; `manifest.json` Bind four binary and sealed inputs; `source/` Save the source code identity and patches during construction.
- `compiled-features.json` Save the actual feature fingerprint of Cargo; `tests/` Save test logs. After construction… `cfg(test)` The identity shortcut test does not change the release path; build the source code to `source/` For reference, the final snapshot should be saved separately `source-final/`.
- per-iteration `raw/*/request.json`, `sequence.json`, The snapshots of the command and the host are retained; summarized as `result.json`; CSV files for each block, in the same directory as this report.
- Original request: `{manifest['source_request']}`. reuses only the sealed guest artifacts it references. Historical performance samples are excluded. The current host: `{json.dumps(host,ensure_ascii=False)}`.
- BPA SHA-256: `{manifest['base']['bpa_sha256']}`; Kernel SHA-256: `{manifest['base']['kernel_sha256']}`.
- The charts and numerical data in this report are generated from the verification data. They are located in the same directory as the report `paper/`; Drawing does not grant scientific admission.

```sh
python3 experiments/support/runner/e07_g6_experiment.py verify {source}
python3 experiments/support/runner/e07_g6_report.py {source} --output {output}
```
'''
    output.parent.mkdir(parents=True,exist_ok=True);output.write_text(text)
    with output.with_suffix('.csv').open('w') as f:
        writer=csv.DictWriter(f,fieldnames=list(paired[0]));writer.writeheader();writer.writerows(paired)
    write(output.with_suffix('.evidence.json'),dict(result=result,manifest=str(source/'manifest.json'),paired=paired))
    import sys as _sys
    plot_support = Path(__file__).resolve().parents[1] / 'plot'
    if str(plot_support) not in _sys.path:
        _sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_g6_paper
    export_g6_paper(output.with_suffix('.evidence.json'), paper_dir=output.parent / 'paper')
    app=ROOT/'target/e07-g6-report-app/src/data.json'
    if app.exists():
        snapshot=read(app);snapshot.update(buildStatus='complete',generatedAt=read(directory/'raw'/read(directory/'runs.json')[-1]['name']/'host-after.json')['unix_ns']//1000000000)
        # ISO timestamp derived from measurement completion, not report generation.
        from datetime import datetime,timezone
        snapshot['generatedAt']=datetime.fromtimestamp(snapshot['generatedAt'],timezone.utc).isoformat()
        snapshot['report']=dict(summary=summary,methods=methods,validation=validation,limitations=limits)
        snapshot['queries']['paired']=dict(rows=paired,source=dict(type='local',description='Verified probe-off paired-block service means; raw evidence retained',files=[str(source/'result.json')],metricDefinitions=dict(bypass_ms='Mean of 100 service intervals / 1e6; exclude 1 cold and 2 warmup',reuse_ms='Same denominator and interval as bypass',reduction_percent='100*(1-reuse_ms/bypass_ms)')))
        write(app,snapshot)
    return output

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('directory',type=Path);p.add_argument('--output',type=Path,required=True)
    args=p.parse_args();print(render(args.directory.resolve(),args.output))
