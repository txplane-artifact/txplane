"""Paper-ready vector artifacts for a clearly scoped trace replication report."""
import argparse,csv,json,os,shutil,subprocess
from pathlib import Path
from e07_security_paired import summarize

def report(raw,out):
    raw=Path(raw).resolve();out=Path(out).resolve();out.mkdir(parents=True,exist_ok=True)
    rows=summarize(raw);summary=json.loads((raw/'summary.json').read_text());plan=json.loads((raw/'plan.json').read_text())
    for filename in ('e07_security_paired.py','e07_security_oracle.py','e07_security_paired_report.py'):
        shutil.copyfile(Path(__file__).with_name(filename),out/filename)
    for name in ('paired-blocks.csv','paired-contrasts.csv','summary.json','plan.json'):
        shutil.copyfile(raw/name,out/name)
    figures=out/'figures';figures.mkdir(exist_ok=True)
    dot='''digraph G {
      rankdir=LR; node [shape=box,fontname="Helvetica",style=rounded];
      frozen [label="Frozen real RV32 artifacts\nNoReentry(CONTRACT) / trace"];
      binding [label="Cohort 1: 10 independent blocks\nUnbound / Kernel bound\nAB, BA alternating"];
      placement [label="Cohort 2: 10 independent blocks\nStatic / Kernel / Host\nPrespecified Latin order"];
      oracle [label="Each process: 6 inputs\ncold + recovery + 3 samples\nIndependent semantic oracle"];
      success [label="op 1, 8, 18\nWithin-block median differences\nBootstrap blocks, not transactions"];
      failure [label="op 100: reentry; op 101: user failure\nop 64: Frame capacity fault\nRetained outside timing contrasts"];
      limit [label="Diagnostic trace result only\nNot probe-off / not full safety equivalence",color="#b35900"];
      frozen -> binding; frozen -> placement; binding -> oracle; placement -> oracle;
      oracle -> success; oracle -> failure; success -> limit;
    }'''
    (figures/'paired-design.dot').write_text(dot)
    for ext in ('svg','pdf'):
        subprocess.run(['dot','-T'+ext,str(figures/'paired-design.dot'),'-o',str(figures/('paired-design.'+ext))],check=True)
    os.environ.setdefault('MPLCONFIGDIR','/tmp/e07-matplotlib')
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig,axes=plt.subplots(1,3,figsize=(11.8,4),layout='constrained')
    for ax,candidate,title in zip(axes,('kernel-bound','host-reference','contract-static'),('Kernel bound − unbound','Host − Kernel','Static − Kernel')):
        selected=[r for r in rows if r['candidate']==candidate]
        for x,r in enumerate(selected):
            mean=r['mean_delta_ms'];ax.errorbar(x,mean,yerr=[[mean-r['ci95_low_ms']],[r['ci95_high_ms']-mean]],fmt='o',capsize=5,color='#007a65')
        ax.axhline(0,color='#555',linewidth=.7);ax.set_title(title);ax.set_xticks(range(3),['2C / 1 call','2C / 8 calls','5C / 8 calls'],rotation=20)
        ax.set_ylabel('Mean paired block difference (ms)');ax.spines[['top','right']].set_visible(False)
    fig.suptitle('Trace diagnostic replication: 10 independent blocks per contrast\n95% percentile bootstrap CI; historical frozen artifacts')
    for ext in ('png','svg','pdf'):fig.savefig(figures/('paired-differences.'+ext),dpi=180)
    plt.close(fig)
    table='\n'.join(f"| {r['baseline']} → {r['candidate']} | {r['op']} | {r['mean_delta_ms']:+.3f} | [{r['ci95_low_ms']:+.3f}, {r['ci95_high_ms']:+.3f}] | {r['mean_block_percent']:+.2f}% |" for r in rows)
    tex=[r'\begin{tabular}{llrrr}',r'\hline',r'Contrast & Op & Mean delta (ms) & CI low & CI high \\',r'\hline']
    tex += [f"{r['candidate']} vs {r['baseline']} & {r['op']} & {r['mean_delta_ms']:.3f} & {r['ci95_low_ms']:.3f} & {r['ci95_high_ms']:.3f} " + r'\\' for r in rows]
    tex += [r'\hline',r'\end{tabular}'];(out/'paired-table.tex').write_text('\n'.join(tex)+'\n')
    binding=[r for r in rows if r['cohort']=='binding']
    with (raw/'paired-blocks.csv').open() as stream: blocks=list(csv.DictReader(stream))
    largest=max((r for r in blocks if r['cohort']=='binding' and r['op']=='1'),key=lambda r:float(r['delta_ms']))
    ranges=[]
    for op in (1,8,18):
        values=[float(r['delta_ms']) for r in blocks if r['cohort']=='binding' and int(r['op'])==op]
        ranges.append(f"| {op} | {min(values):.3f} | {max(values):.3f} |")
    text=f'''# E07 Safety Hook Ablation Deepening Report: Independent Process Pair Diagnosis Recheck

## Conclusions and Scope of Application

This round has completed the cross-process paired re-testing and input integrity verification, {summary['checks']}/{summary['checks']} The check for each transaction passed. The average block time difference for binding ablation on three successful workloads is as follows: {binding[0]['mean_delta_ms']:.3f}, {binding[1]['mean_delta_ms']:.3f}, {binding[2]['mean_delta_ms']:.3f} ms. What is being measured here is**The trace service time of the sealed historical artifact**, It does not represent the performance of the current HEAD, nor does it qualify one for a formal paper.

The original single-process pilot and the current run have separate datasets. Differences between dates cannot establish a performance gain from a code change.

## How can the experiment be improved?

1. **Bind ablation as a separate group**: 10 independent blocks, each with Kernel unbound/bound executed alternately in AB/BA order, with adjacent execution. At each position, the production driver is restarted, and the initial state/Factory is established. For the same Kernel and USER business artifacts, only the binding is different.
2. **Three-position independent grouping**: 10 pieces, for static/Kernel/Host `ABC,BCA,CAB,CBA,ACB,BAC,ABC,BCA,CAB,CBA` Executed. Each paired block executed a fourth variant to pass the full matrix oracle, but the additional variants did not contribute to the group statistics.
3. **Freeze Scheduling**: All drivers inherit the CPU resources {plan['cpu']} Single CPU affinity. No proof of host exclusivity, no frequency control, or admission without noise. Therefore, the CI only describes the uncertainty of this diagnostic experiment.
4. **Proof integrity**: For each block, verify the transcript digest, the actual ELF/BPA/security module digests, error codes, fees, View publication time and reset. Additional tests cover missing rejection vectors, workload substitution, changed sampling roles, unbalanced samples and a changed probe mode.

![Independent paired experiment design](figures/paired-design.svg)

Each input still has cold, recovery, and 3 samples; recovery is a recovery check with op=1,**It’s not two times the same load preheating**. 20 pieces × 4 variants × 6 inputs × 5 transactions = 2400 checks. The actual result includes {summary['outcomes']['commit']} The success rate is expected to be high, {summary['outcomes']['reject']} The expected user refuses, {summary['outcomes']['capacity']} The expected capacity failed; “PASS” indicates compliance with oracle standards, but does not mean all transactions have been submitted. There were no 2 rounds of preheating and 100 rounds of steady-state testing required by the paper. There was also no use of quick sampling to replace the paper testing process.

## Pairing difference and confidence interval

Within each block, variant and successful input, first take the median of 3 samples and then subtract. The table reports the arithmetic mean of the 10 within-block differences. The 95% interval uses**Independent block difference**Perform percentile bootstrap, 10,000 times, seed=0; do not treat transactions from the same process as independent samples. The percentage is calculated per block `(candidate−baseline)/baseline` It is the average, not the ratio of the means of two populations. The negative sign indicates that the candidate has a lower score in this trace diagnosis. The interval does not eliminate system deviations, nor can it be extrapolated to a trace-free environment.

| Candidate → Baseline | op | Average difference within the block in ms | 95% CI ms | Average increment ratio within the block |
|---|---:|---:|---:|---:|
{table}

![Pairing difference and range](figures/paired-differences.svg)

op=1: Two contracts, 1 sub-call; op=8: Two contracts, 8 sub-calls; op=18: Five contracts, 8 sub-calls. Op=64: All results are retained as Frame historical capacity failures, not included in time average, throughput, or savings ratios. No low sample p95/p99 values reported.

### Inter-block fluctuations and outlier handling

| Bound ablation operation | Minimum difference within the block in milliseconds | Maximum difference within the block in milliseconds |
|---|---:|---:|
{chr(10).join(ranges)}

All 10 blocks are retained, with no removal of high blocks, trimming or selection of the fastest block. The largest within-block difference at the single-child-call point occurred in `binding-{int(largest['block']):02d}`; No evidence has been recorded regarding the host that caused this change in scheduling/frequency/load. Therefore, it is not considered a degradation of the mechanism, nor is it attempted to be corrected by removing the paired block. The paired block reduces some of the cross-time period deviations, but the two processes executed in sequence may still be affected by asymmetric noise.

## Cost explanation and safety implications

The key difference in the three-position result is that the average difference of Host at a single invocation point is {rows[3]['mean_delta_ms']:.3f} ms, the interval is [{rows[3]['ci95_low_ms']:.3f}, {rows[3]['ci95_high_ms']:.3f}] ms; Readers should first check whether the interval contains zero, and then determine whether this batch supports directional differences. The differences in the Hosts at the two 8 calls are as follows: {rows[4]['mean_delta_ms']:.3f}, {rows[5]['mean_delta_ms']:.3f} ms. The three dots in the static library represent {rows[6]['mean_delta_ms']:.3f}, {rows[7]['mean_delta_ms']:.3f}, {rows[8]['mean_delta_ms']:.3f} ms; The differences in security intervention below are necessary conditions to explain these time results.



The difference in kernel binding includes admission, module preparation/loading, rule execution, and additional traces. It is not just a NoReentry predicate or a single trap cost. When fixed at 8 calls, the distribution of artifacts provided by five contracts and two contracts provides a limited comparison. The number of general contracts cannot be inferred from two points.

The three-position difference cannot form a complete security equivalence ranking. Kernel/Host will be rejected before the target View is published, with only two Views being published. Static will be rejected at the USER entrance after the third View is published. Unbound allows the same re-entry input to be submitted, indicating that the hook is canceled, and the protection on that input is also removed. All negative and recovery results are still verified by the transaction-specific oracle, rather than using the process exit code as a substitute.

The host uses native experimental billing, and still retains the admission of secure artifacts. It is not possible to directly compare its Gas with that of RV32 instructions. Static libraries require trusted context queries at each entry point. The current original evidence does not provide mutual exclusivity between native ontologies/boundary segments and physical page attribution. It is not possible to fill in zero for unmeasured items or add nested times together.

## Check each requirement in the design specifications

| Design requirements | current evidence | Conclusion boundary |
|---|---|---|
| Same CONTRACT rules, independent contract domain | Three-position and unbound real RV32 path | Fixed inputs have been covered |
| 1/8/64 times, with a total of 8 times for four targets | Retained all, 64 admission failures | No 64 successful performance points have been obtained |
| Recovery after re-entry rejection and stage/continuous failure | Each artifact is executed in real time. Costs/reset/View oracle | The path A→B1→A has been covered, but the user failed |
| Negative coverage at all entries | Normal calls will overwrite A/B1–B4, while reentrancy is only applicable to A | Normal admission coverage does not equal rejection coverage for each entry |
| Missing/damaged context, forged parameters | There is still no complete and accurate guest failure injection | Oracle file tampering tests cannot replace this process |
| Clearly bypassing the anti-fact artifact of the static library | Not yet constructed | It cannot be claimed that the entrance is impossible to bypass |
| Atomicity failure after writing | Currently, only scalar values are returned/there is no business effect | Unable to prove that the non-empty write set can be rolled back |
| ELF code incremental update | The old report has .text/.rodata fields that are verified using hashing | It does not represent the physical residency page |
| 10 independent paired blocks | Two new independent groups have been added in this round | Trace diagnosis is confirmed; the paper sampling is not closed |
| Compile fixed off/count/trace, clean, and return to origin | Not closed yet | science_pass=false |
| Boundary/Entity/Preparation/Amortization for Complete Cost Allocation | Currently, only the service window and event count are being measured | It cannot be attributed solely to boundary benefits |

## The preliminary draft of the paper can be described as follows

> We conducted independent process pairing diagnostics on frozen RV32 artifacts, focusing on optional NoReentry bindings and secure semantic placement. Each group consisted of 10 repeated blocks. Binding ablation was performed alternately between AB and BA, and the three-position arrangement was rotated in a predefined order. The difference intervals were calculated using blocks as the unit of sampling. The results showed differences in transaction service time under trace-enabled conditions, and the involvement of system hooks and static libraries was distinguished based on the point of reentry rejection. This experiment did not interpret the overall increment of optional bindings as purely predicate costs, nor did it consider static libraries and system hooks as fully secure equivalents. Additionally, it did not extrapolate the results to indicate no-probe performance.

## Reproducible evidence

- Original execution directory: `{raw}`; Keep the request, JSONL, commands, exit status of each process, as well as the verification results for each transaction.
- Build directory: `{plan['build']}`; resolved SHA256: `{plan['build_sha256']}`.
- `e07_security_*.py` It is an audit source code snapshot. The execution entry still uses the original path of the repository and its dependencies; `plan.json` Freezing order and CPU; `summary.json` Contains 80 transcript SHA256 entries.
- `paired-blocks.csv` It is statistical input; `paired-contrasts.csv` To derive the results; `paired-table.tex` For paper formatting.
- `figures/paired-design.dot` As a source for design drawings; SVG/PDF are vectorized artifacts. The difference map is generated from `e07_security_paired_report.py` generate.

```sh
python experiments/support/runner/e07_security_paired.py run --build experiments/results/E07/security-build-v2 --output experiments/results/E07/<new-id>
python experiments/support/runner/e07_security_paired_report.py --raw experiments/results/E07/<new-id> --output experiments/e07-conditional-sharing/cases/semantic-placement-sec/paired-report
```

These two entries will not modify the original pilot. The statistical reconstruction will re-verify all blocks. The re-testing depends on the aforementioned historical build directory. To evaluate the current source code, it is necessary to create a new artifact and register the version separately. The old binary cannot be reused to claim that the current source code performance has been restored.
'''
    (out/'extended-test-report.md').write_text(text)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--raw',required=True);p.add_argument('--output',required=True);a=p.parse_args();report(a.raw,a.output)
