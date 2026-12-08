"""Reverify G3 v2 raw and render paper-sized vectors and auditable tables."""
import argparse,csv,json,os,shutil,statistics,subprocess
from pathlib import Path
from e07_security_v2 import verify
from e07_security_paired import interval

def quantile(xs,p):
    xs=sorted(xs);i=(len(xs)-1)*p;lo=int(i);return xs[lo]+(xs[min(lo+1,len(xs)-1)]-xs[lo])*(i-lo)

def report(build,acceptance,paper,out):
    build=Path(build).resolve();out=Path(out).resolve();out.mkdir(parents=True,exist_ok=True)
    acceptance=Path(acceptance).resolve();paper=Path(paper).resolve()
    checks=verify(build,acceptance);measurements=verify(build,paper)
    if checks['stage']!='acceptance' or measurements['stage']!='paper':raise ValueError('wrong report evidence stages')
    write=lambda name,value:(out/name).write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n')
    def export(name,rows):
        with (out/name).open('w') as f:w=csv.DictWriter(f,list(rows[0]));w.writeheader();w.writerows(rows)
    write('acceptance.json',checks)
    shutil.copyfile(paper/'plan.json',out/'paper-plan.json')
    from e07_security import sha
    write('paper-summary.json',dict(status=measurements['status'],checks=measurements['checks'],science_pass=False,raw_directory=str(paper),verification_sha256=sha(paper/'verification.json'),transcripts={str(p.relative_to(paper)):sha(p) for p in paper.glob('*/raw.jsonl')}))
    sizes=[]
    for tag in ('plain','static'):
        identities=json.loads((build/(tag+'-elf-sizes.json')).read_text())
        for member,files in identities.items():
            for name,identity in files.items():
                path=build/('workspace-'+tag)/'modules'/member/'out'/name
                from e07_security import sha
                if sha(path)!=identity['sha256']:raise ValueError('ELF changed')
                sections={line.split()[0]:int(line.split()[1]) for line in subprocess.check_output(['llvm-size','-A',path],text=True).splitlines() if len(line.split())==3 and line.split()[0].startswith('.')}
                sizes.append(dict(variant=tag,member=member,file_bytes=identity['bytes'],text_bytes=sections['.text'],rodata_bytes=sections['.rodata'],sha256=identity['sha256']))
    export('elf-sections.csv',sizes)
    size_table='\n'.join(f"| {r['variant']} | {r['member']} | {r['file_bytes']} | {r['text_bytes']} | {r['rodata_bytes']} |" for r in sizes)
    boundary=[]
    for checked in checks['results']:
        job=checked['job']
        if job['kind']!='equivalence' or job['probe']!='trace':continue
        raw=[json.loads(line) for line in (acceptance/job['id']/'raw.jsonl').read_text().splitlines()][1]['executions'][1]['execution']
        contracts=raw['observations']['input']['contracts']
        if len(contracts)!=5 or len({c['domain'] for c in contracts})!=5 or {c['name'] for c in contracts}!={'e07_a','e07_b1','e07_b2','e07_b3','e07_b4'}:raise ValueError('independent contract domains changed')
        meters=raw['observations']['meters'];instructions=[sum(m['instructions'][i] for m in meters) for i in range(3)]
        traps=[t for m in meters for t in m['traps']];hcalls=[h for m in meters for h in m['hcalls']]
        boundary.append(dict(variant=job['variant'],op=job['op'],business_kcalls=sum(t['gpr'][17]==1 for t in traps),context_queries=sum(t['gpr'][17]==0x707 for t in traps),semantic_hcalls=sum(h[0]==0x85000701 for h in hcalls),native_context_bytes=sum(h[1] for h in hcalls if h[0]==0x85000701),base_instructions=instructions[0],memory_instructions=instructions[1],m_extension_instructions=instructions[2],hcall_counts=json.dumps({hex(code):sum(h[0]==code for h in hcalls) for code in sorted({h[0] for h in hcalls})})))
    export('diagnostic-boundaries.csv',boundary)
    boundary_table='\n'.join(f"| {r['variant']} | {r['op']} | {r['business_kcalls']} | {r['context_queries']} | {r['semantic_hcalls']} | {r['native_context_bytes']} |" for r in boundary)
    block_rows=[];distribution=[]
    for r in measurements['results']:
        j=r['job'];steady=[x for x in r['records'] if x['role']=='steady'];assert len(steady)==100
        block_rows.append(dict(cohort=j['cohort'],block=j['block'],variant=j['variant'],op=j['op'],wall_ms=statistics.median(x['service_ns'] for x in steady)/1e6,cpu_ms=statistics.median(x['cpu_ns'] for x in steady)/1e6,preparation_ms=(r['preparation_ns']+r['vector_preparation_ns'])/1e6,cold_ms=r['records'][0]['service_ns']/1e6,amortized_ms=(r['preparation_ns']+r['vector_preparation_ns']+sum(x['service_ns'] for x in r['records']))/103/1e6))
    export('blocks.csv',block_rows)
    for cohort,variants in (('binding',('kernel-unbound','kernel-bound')),('placement',('contract-static','kernel-bound','host-reference'))):
        for variant in variants:
            for op in (1,8,18):
                selected=[r for r in measurements['results'] if r['job']['cohort']==cohort and r['job']['variant']==variant and r['job']['op']==op]
                ns=[x['service_ns']/1e6 for r in selected for x in r['records'] if x['role']=='steady']
                bs=[r for r in block_rows if r['cohort']==cohort and r['variant']==variant and r['op']==op]
                distribution.append(dict(cohort=cohort,variant=variant,op=op,n=len(ns),median_ms=statistics.median(ns),p95_ms=quantile(ns,.95),mean_preparation_ms=statistics.mean(r['preparation_ms'] for r in bs),mean_cold_ms=statistics.mean(r['cold_ms'] for r in bs),mean_amortized_ms=statistics.mean(r['amortized_ms'] for r in bs),charged_gas=json.dumps(sorted({x['gas'] for r in selected for x in r['records'] if x['role']=='steady'}))))
    export('distribution.csv',distribution)
    contrasts=[]
    for cohort,base,candidate in [('binding','kernel-unbound','kernel-bound'),('placement','kernel-bound','host-reference'),('placement','kernel-bound','contract-static')]:
        for op in (1,8,18):
            indexed={(r['variant'],r['block']):r for r in block_rows if r['cohort']==cohort and r['op']==op}
            result=dict(cohort=cohort,baseline=base,candidate=candidate,op=op)
            for clock in ('wall','cpu'):
                differences=[indexed[candidate,b][clock+'_ms']-indexed[base,b][clock+'_ms'] for b in range(10)]
                mean,low,high=interval(differences)
                result.update({clock+'_delta_ms':mean,clock+'_ci_low_ms':low,clock+'_ci_high_ms':high})
            result['mean_added_percent']=statistics.mean(100*(indexed[candidate,b]['wall_ms']-indexed[base,b]['wall_ms'])/indexed[base,b]['wall_ms'] for b in range(10))
            contrasts.append(result)
    export('contrasts.csv',contrasts)
    figures=out/'figures';figures.mkdir(exist_ok=True)
    dot='''digraph G {
      rankdir=LR; node [shape=box,fontname="Helvetica",style=rounded];
      src [label="Frozen v2 source + toolchain"];
      off [label="Compile-fixed OFF / COUNT / TRACE\nRequest mismatch rejected"];
      normal [label="Performance: normal artifacts only\nKernel bound / unbound; Static / Kernel / Host\n10 blocks x (1 cold + 2 warmup + 100 steady)"];
      faulty [label="Negative artifacts (TRACE only)\nMissing / corrupt query context\nForged target / library bypass"];
      roots [label="Reentry at all 5 declared entries\nRuntime context fault + recovery\n64-call capacity boundary"];
      receipts [label="Independent oracle\nResults + fee + no business effects\nTRACE: fault hit / View timing / reset"];
      stats [label="Wall + thread CPU; paired block CI\nCold / preparation / amortization separate"];
      src -> off;src -> faulty;off -> normal;off -> roots;
      faulty -> receipts;roots -> receipts;normal -> receipts;receipts -> stats;
    }'''
    (figures/'v2-design.dot').write_text(dot)
    for ext in ('svg','pdf'):subprocess.run(['dot','-T'+ext,str(figures/'v2-design.dot'),'-o',str(figures/('v2-design.'+ext))],check=True)
    os.environ.setdefault('MPLCONFIGDIR','/tmp/e07-matplotlib');import matplotlib;matplotlib.use('Agg');import matplotlib.pyplot as plt
    fig,axes=plt.subplots(1,3,figsize=(12,4.5),layout='constrained')
    for ax,candidate,title in zip(axes,('kernel-bound','host-reference','contract-static'),('Kernel bound − unbound','Host − Kernel','Static − Kernel')):
        selected=[r for r in contrasts if r['candidate']==candidate]
        for clock,offset,color in [('wall',-.08,'#007a65'),('cpu',.08,'#a35b16')]:
            means=[r[clock+'_delta_ms'] for r in selected]
            ax.errorbar([i+offset for i in range(3)],means,yerr=[[m-r[clock+'_ci_low_ms'] for m,r in zip(means,selected)],[r[clock+'_ci_high_ms']-m for m,r in zip(means,selected)]],fmt='o',capsize=4,color=color,label=clock)
        ax.axhline(0,color='gray',linewidth=.7);ax.set_title(title);ax.set_xticks(range(3),['2C/1 call','2C/8 calls','5C/8 calls'],rotation=20);ax.set_ylabel('Paired median difference (ms)');ax.legend(frameon=False);ax.spines[['top','right']].set_visible(False)
    fig.suptitle('G3 compile-fixed probe-off measurements\n10 blocks; 100 steady transactions per cell/block; block bootstrap 95% CI')
    for ext in ('svg','pdf','png'):fig.savefig(figures/('v2-off-differences.'+ext),dpi=180)
    plt.close(fig)
    table='\n'.join(f"| {r['baseline']} → {r['candidate']} | {r['op']} | {r['wall_delta_ms']:+.3f} [{r['wall_ci_low_ms']:+.3f}, {r['wall_ci_high_ms']:+.3f}] | {r['cpu_delta_ms']:+.3f} [{r['cpu_ci_low_ms']:+.3f}, {r['cpu_ci_high_ms']:+.3f}] | {r['mean_added_percent']:+.2f}% |" for r in contrasts)
    negative=[]
    for r in checks['results']:
        j=r['job']
        if j['kind']=='equivalence':continue
        a,b=r['records']
        receipt=[json.loads(line) for line in (acceptance/j['id']/'raw.jsonl').read_text().splitlines()][1]['executions'][0]['execution']['receipt']
        code=receipt['failure']['code'] if receipt['failure'] else '—'
        fee=receipt['fee']['amount'] if receipt['fee'] else '—'
        negative.append(f"| {j['variant']} | {j['kind']} / {j['root']} | {a['status']} | {code} | {a['gas']} / {fee} | {a['counts']} | {b['status']} |")
    tex=[r'\begin{tabular}{llrr}',r'\hline',r'Candidate vs baseline & Op & Wall delta (ms) & CPU delta (ms) \\',r'\hline']
    tex += [f"{r['candidate']} vs {r['baseline']} & {r['op']} & {r['wall_delta_ms']:.3f} & {r['cpu_delta_ms']:.3f} " + r'\\' for r in contrasts]
    tex += [r'\hline',r'\end{tabular}'];(out/'off-table.tex').write_text('\n'.join(tex)+'\n')
    text=f'''# E07 G3 report on probe-off measurement and security controls

> Replication status updated: The v2 build process has been resumed, and the new artifact has been accepted. Please refer to…[Source code reconstruction and non-empty write set rollback report](../rebuild-rollback-report/source-rebuild-and-nonempty-write-set-rollback.md). The performance values in this document still refer to the sealed build specified at the end of the document. It is not a newly built sample with resampling.

## Contents completed in this round

This report uses the sealed v2 artifact to complete the compilation of fixed off/count/trace, complete off sampling, five entry reentry negative tests, real-time runtime context failures, static library missing/damaged contexts, forged query targets, and bypassed library counterfactuals. Acceptance **{checks['checks']}/{checks['checks']} PASS**, Performance phase **{measurements['checks']}/{measurements['checks']} PASS**. PASS indicates compliance with independent oracle; failures during the phase also count as successes.

The results of the old trace are retained separately; this report does not consider the difference in time between code replacement, artifact replacement, or trace closure as an optimization gain. This round, there is a sufficient sample size that meets the design requirements, but `science_pass=false`: Has not yet claimed to have completed all P1-Cost / C2 / C4 external acceptance checks.

![Experimental design](figures/v2-design.svg)

## Measure the caliber and isolate from experiments

- Six independent driver artifacts (plain/host × off/count/trace). The probe in the request must match the compiled value. The off option excludes the installation of observers during compilation. Testing for VMs still relies on the dependencies compiled with the common driver, and it is not claimed that the entire binary does not have testing support for symbols.
- use `reference-with-step-quiet` Produce RV32 interpretation paths, software MMU, and the same LTO/codegen settings. This is not a comparison with all interpreter modes or other VMs. Mandatory authorization, billing, and effect exports are retained.
- 10 independent blocks, bound to groups AB/BA in an alternating manner. The three-position groups are rotated according to design specifications. Each process creates a new initial state/Factory at each point: 1 cold, 2 warmup, 100 steady. Each group has 1,000 steady samples for each position. “Cold” refers to the first transaction of a new Factory, not indicating the clearing of OS page cache.
- The service wall clock window is submit_transaction + run_next; the thread’s CPU reads from the area outside the wall clock brackets. Each process records 128 occurrences of wall clocks and CPU empty brackets. The steady-state duration must be more than 10 times the corresponding calibration median, without deducting any constants.
- Fix a CPU quota, holding the warehouse activity/performance mutex lock. Does not exclude external load and frequency variations; the confidence interval does not eliminate system deviations. PMU/cycles has not been measured.
- Cold, preparation, and amortization are as follows: `distribution.csv`. Prepare for artifact reading, seed deployment, and initial state preparation of the vector. The numerator represents these preparations plus 103 service windows, and the denominator is also 103. This does not include the overall process costs such as JSON output, so it cannot be considered a complete E2E process.

## off performance results

First, calculate the median of 100 steady values for each artifact, and then select candidates for reduction from the baseline. The table shows the mean value of the differences between 10 paired blocks. The interval is calculated using 10,000 bootstrap iterations per block, with seed=0. The percentages are calculated and averaged across all blocks.`distribution.csv` Additionally, provide the median/p95 for each transaction. The p95 value is not calculated based on the mean value of the blocks.

| Candidate → Baseline | op | Wall clock difference in milliseconds [95% CI] | Thread CPU Difference in ms [95% CI] | Wall clock increment ratio |
|---|---:|---|---|---:|
{table}

![Off-paired difference](figures/v2-off-differences.svg)

op=1/8 represents 1/8 of the sub-calls for two contracts, while op=18 represents 8 sub-calls for five contracts. The increment binding of the Kernel includes admission/preparation/execution, and cannot be entirely attributed to pure predicates. The native experiment Gas of the Host is different from the RV32 instruction Gas, so cross-location Gas ranking is not performed. Static rejections occur after the target View is published, so it is not possible to rank the three based on the same security attributes.

## Realistic negative experiments and recovery

| artifact | Enter / root entrance | First State | Error code | charged Gas / fee | Observation count | Then, the root-only mode is restored |
|---|---|---|---:|---|---|---|
{chr(10).join(negative)}

1. **All declarations for re-entry from the entrance**: A→B1→A and Bi→A→Bi (i=1…4). All three normal protection locations should reject with 77. The unbound and explicit bypass controls allow the call and return 7. Coverage is limited to these five declared entries.
2. **Runtime context corruption**: The current test controller sets x0 to a non-zero value at the actual HCALL_CONTEXT handover point. It is necessary to record instances of actual hits, failure termination, no business submission, no fee settlement, and recovery. This does not serve as an alternative test for the security library context protocol.
3. **The security query context is missing/damaged**: The separately compiled Kernel reference artifact only returns a length of 0 or an error version 99 in non-root queries; normal static libraries must reject version 78. Normal queries still extract identities from the actual Frame, and failures only occur in explicitly negative artifacts.
4. **Forgery of target parameters**: The separate USER artifact passes the following during the child contract query `0xdeadbeef` Target: The inspected KCALL should be rejected. The normal library mapping is set to 78. USER cannot select the queried Frame.
5. **Bypass the library**: The receipt indicates that the guard call for compiling and deleting individual USER artifacts is allowed without any queries. This result indicates that the static entry wiring dependency cannot be bypassed by an attack on the normal library, nor does it mix with performance samples.
6. **Abnormalities and capacity**: User failures of 79 and 64 calls triggered the limit on the historical capacity of the common Frame. These failures are still considered as separate acceptance points. Capacity failures are not considered NoReentry rejections, and are not counted as zero-time samples.

After each negative input, a root-only recovery is performed in the same Factory. The results of the successful load for off/count/trace must be consistent with the charged Gas. The results of the clean Kernel and the unbound experiment Kernel are also compared with the Gas, and it is checked that the clean symbol does not contain any experimental adapters.

## Diagnostic boundary count (not included in off time))

| artifact | op | Business CALL KCALL | context query | Native Semantic HCALL | Native context input bytes |
|---|---:|---:|---:|---:|---:|
{boundary_table}

The samples come from separate trace acceptance. Successful business CALL counts are 1/8/8. Rule entries include the root entry. Native input bytes describe only the Host bridge. Static library buffer capacity does not measure actual traffic.`diagnostic-boundaries.csv` Still retaining all HCALL frequencies and charging instruction categories: ordinary, memory access, M extension (source) `vm/riscv32_vm/src/core/test_support.rs::instruction`) . These classifications are not based on USER/KERNEL/SECURITY identities, so they cannot be confused.`distribution.csv` Provide the actual charged Gas for each normal artifact. Since the tariffs vary across locations, it is not possible to rank based on this information directly.

## Current v2 artifact code cost

| Linking method | contract | ELF file bytes | .text bytes | .rodata bytes |
|---|---|---:|---:|---:|
{size_table}

This receipt is generated after the real ELF built at present has been verified by the summary process `llvm-size -A` The extracted artifact does not use the same dimensions as the old pilot. The file size includes formatting/alignment overhead; five copies of the linked artifact cannot be directly interpreted as five times the physical residency. Negative artifacts are not included in this cost table.

## Conclusions that cannot be extrapolated

The context-fault tests covered runtime handoff and the static query protocol. They did not exhaust the malformed fields of the RV32 SECURITY SDK or the Host bridge. The workload returns only a scalar and writes no business objects, so observing no business effects does not exercise rollback of a nonempty write set. Physical residency, separate USER/KERNEL instruction counts and disjoint native execution and boundary costs were not measured. A clean same-source comparison does not cover a before-and-after production regression. Completed sampling alone cannot validate these security or performance claims.

## Evidence and reproduction

build: `{build}`. receipt: `{acceptance}`. performance: `{paper}`. The original directory retains the request, sealed JSONL, commands, artifact SHA256, and transaction conclusions; this directory `blocks.csv`, `contrasts.csv`, `distribution.csv` Traceable statistics, DOT/SVG/PDF and `off-table.tex` For paper formatting.

During the development period, smoke identified issues such as the expiration of the E04 private table observer layout, dependencies that were not rooted at the A root, and problems with the list sorting assumption. After fixing these issues, the six fixed probe drivers were recreated and re-sealed. The original records of smoke are retained `experiments/results/E07/security-v2-smoke`, Not intended as a sample paper. This report uses fully reexecuted acceptance and performance batches.

```sh
python experiments/support/runner/e07_security.py prepare --extended --output experiments/results/E07/<new-build>
python experiments/support/runner/e07_security_v2.py run --stage acceptance --build experiments/results/E07/<new-build> --output experiments/results/E07/<new-acceptance>
python experiments/support/runner/e07_security_v2.py run --stage paper --build experiments/results/E07/<new-build> --output experiments/results/E07/<new-paper>
python experiments/support/runner/e07_security_v2_report.py --build experiments/results/E07/<new-build> --acceptance experiments/results/E07/<new-acceptance> --paper experiments/results/E07/<new-paper> --output <report-dir>
```
'''
    (out/'formal-sampling-and-negative-tests.md').write_text(text)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--build',required=True);p.add_argument('--acceptance',required=True);p.add_argument('--paper',required=True);p.add_argument('--output',required=True);a=p.parse_args();report(a.build,a.acceptance,a.paper,a.output)
