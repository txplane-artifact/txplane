"""Derived, descriptive ablation contrasts from verified E07 pilot evidence."""
import csv
import os
import subprocess


def analyze(result, destination, raw):
    if result['status'] != 'PASS':
        raise ValueError('Ablation interpretation requires verified evidence')
    summary = {(r['variant'], r['op']): r for r in result['summary']}
    labels = {1: '2 contracts / 1 call', 8: '2 contracts / 8 calls', 18: '5 contracts / 8 calls'}
    counts = {r['n'] for r in result['summary'] if r['median_ns'] is not None}
    if len(counts) != 1:
        raise ValueError('Expected a balanced successful-sample matrix')
    n = counts.pop()
    total = len(result['records'])
    negative_counts = {}
    for variant in ('kernel-unbound', 'kernel-bound', 'host-reference', 'contract-static'):
        selected = [r for r in result['records'] if r['variant'] == variant and r['op'] == 100]
        negative_counts[variant] = f"{sum(r['pass_'] for r in selected)}/{len(selected)}"
    rows = []
    for op in labels:
        off, on = (summary[v, op] for v in ('kernel-unbound', 'kernel-bound'))
        assert off['n'] == on['n'] == n and n > 0
        assert len(off['gas']) == len(on['gas']) == 1
        delta = on['median_ns'] - off['median_ns']
        rows.append(dict(op=op, protected_entries=2 if op == 1 else 9,
                         off_ms=off['median_ns']/1e6, on_ms=on['median_ns']/1e6,
                         delta_ms=delta/1e6, added_percent=100*delta/off['median_ns'],
                         removed_percent=100*delta/on['median_ns'],
                         delta_gas=on['gas'][0]-off['gas'][0],
                         gas_added_percent=100*(on['gas'][0]-off['gas'][0])/off['gas'][0]))
    with (destination/'ablation-contrasts.csv').open('w') as stream:
        writer = csv.DictWriter(stream, list(rows[0])); writer.writeheader(); writer.writerows(rows)
    table = '\n'.join(f"| {r['op']} | {r['off_ms']:.3f} | {r['on_ms']:.3f} | +{r['delta_ms']:.3f} | +{r['added_percent']:.2f}% | {r['removed_percent']:.2f}% | +{r['delta_gas']:,} ({r['gas_added_percent']:.2f}%) |" for r in rows)
    placement = []
    for op in labels:
        kernel = summary['kernel-bound',op]['median_ns']
        for variant in ('host-reference','contract-static'):
            r = summary[variant,op]
            placement.append(f"| {op} | {variant} | {r['median_ns']/1e6:.3f} | {(r['median_ns']-kernel)/1e6:+.3f} | {100*(r['median_ns']-kernel)/kernel:+.2f}% |")
    text = f'''# E07 Comparative Analysis of Safety Hook Ablation

This section directly answers the question:**How much transaction costs are reduced by removing the optional security hook, and what protections are lost as a result?** The data comes from `{raw.name}` Verified execution records, {total}/{total} Check passed. The following are descriptive differences under the condition of trace enabled. These are not formal performance acceleration ratios or significant conclusions.

## 1. Ablating variables and controlling conditions

The main ablation is `kernel-bound` to `kernel-unbound`: Keep Kernel ELF, USER ELF, business input, mandatory authorization, Gas, and effectiveness checks unchanged. Only remove the binding of Optional Module91 NoReentry and its corresponding activation. Thus, what is measured is**The overall increment of the admission, loading, initialization, rule execution, and their traces involved in the binding process**, It cannot be attributed entirely to a single security predicate or a single cross-border call.

The three-position comparison is listed in Section 3: It changes the execution position, context acquisition, and intervention point simultaneously. It does not belong to the above single-variable removal experiments.

![Safe hook ablation and safety costs](figures/security-ablation.svg)

## 2. The quantitative effect of removing hooks

ΔT = median(T_bound) − median(T_unbound). The increase ratio is calculated using unbound as the denominator; the reduction ratio is calculated using bound as the denominator. Since the denominators are different, they cannot be used together. n = per interval {n}, From the same sequence of inputs; this is the difference in medians,**It is not the median of the differences between pairs of samples**.

| op | Unbound MS | There is a binding MS | ΔT ms | Adding hooks increases | Remove hooks to save resources | Δ Charged Gas (Relative Unbound)) |
|---|---:|---:|---:|---:|---:|---:|
{table}

op=1 indicates two contracts, 1 sub-call; op=8 indicates two contracts, 8 sub-calls; op=18 indicates five contracts, 8 sub-calls. The number of rule entrances includes the root entrance, which are 2, 9, 9 respectively.

![Ablation diagnostic measurement](figures/security-ablation-timing.svg)

- Add a hook to increase the number of artifacts at a single sub-call point {rows[0]['delta_ms']:.3f} ms ({rows[0]['added_percent']:.2f}%);  removal saves {rows[0]['removed_percent']:.2f}%. This represents the overall incremental cost of the transaction, including the preparation and initial activation costs.
- At two contract points and 8 sub-calls, the increment is {rows[1]['delta_ms']:.3f} ms ({rows[1]['added_percent']:.2f}%). Compared to a single invocation point, the absolute increment is significant, but it cannot be proven to be linear in complexity based on just two points. The amortization is divided equally among 2/9 of the protected entries {rows[0]['delta_ms']/2:.3f}/{rows[1]['delta_ms']/9:.3f} The amortization value is not a single, independently measured cost.
- Fixed 8 sub-calls; after changing to five contracts, the increment becomes {rows[2]['delta_ms']:.3f} ms, differs from the two contract points {rows[2]['delta_ms']-rows[1]['delta_ms']:+.3f} ms. This difference may also be affected by artifact preparation, caching, and running noise. The current samples are not sufficient to determine the effect of contract quantity.
- The incremental amounts of Gas within the Kernel are as follows: {rows[0]['delta_gas']:,}, {rows[1]['delta_gas']:,}, {rows[2]['delta_gas']:,}; It describes the billing cost of the workload under the same billing system. The two increments for 8 calls are the same, allowing for observation of billing increments changing with the entry path. This does not constitute a universal proof for any call graph.

## 3. Comparative analysis of secure semantic placement

The difference in the following table is based on the kernel-bound reference. The negative sign indicates that the median value of this batch of traces is smaller.

| op | Reference positions | median value | Relative difference with respect to Kernel in milliseconds | Relative difference ratio compared to Kernel |
|---|---|---:|---:|---:|
{chr(10).join(placement)}

The observation time does not decrease for Host at a single invocation point, but is lower at 8 invocations. Therefore, this batch of data does not support the condition “Host is always faster”. Host still loads security artifacts to establish binding identities, and this does not completely eliminate the minimum Host cost after canceling RV32 artifacts. The billing uses the experimental native tariff, which is different from the RV32 instruction gas. It is not possible to compare the performance based on raw gas metrics.

The time for the three successful attempts to access the static library in this batch is all less than the Kernel binding path. However, each access requires a trusted context query, and the denial occurs after the target view is released. The Kernel/Host denies access before release; therefore, they do not have exactly the same intervention properties, and the time difference cannot be interpreted as a net benefit under equivalent security guarantees.

## 4. The safety costs of ablation and the coverage boundary

| Re-entry: A→B1→A (op=100)) | Cold + sample results | Released View | Supported conclusions |
|---|---|---:|---|
| kernel-unbound | {negative_counts['kernel-unbound']} Allow and submit, return 7 | 3 | After the optional hook is removed, this input loses the NoReentry rejection |
| kernel-bound | {negative_counts['kernel-bound']} Rejection 77 | 2 | Reject before publishing to the target View again |
| host-reference | {negative_counts['host-reference']} Rejection 77 | 2 | Reject before publishing to the target View again |
| contract-static | {negative_counts['contract-static']} Rejection 77 | 3 | Reject at the USER entry point, before the business action |

The above pass rate is a repeated acceptance of a fixed vector, and cannot be described as a 100% detection rate that can withstand any attack. Currently, there is no state being written to the system, so it cannot be used to prove that the non-empty write set can be rolled back. The static library only covers the declared entry points, and has not yet covered methods to bypass the library or other counterfactual scenarios. With op=64, the Frame historical capacity limit is triggered in all variants. There are no successful time samples, so it does not contribute to the calculation of the ablation ratio. It cannot be considered as zero time or a security hook rejection.

## 5. Result paragraphs that can be used in the initial draft of the paper

> On the actual RV32 execution path, we removed the optional NoReentry binding. For 1, 8 two-contract calls, and 8 five-contract calls, the median increment in service time for the bound versus unbound artifacts was respectively {rows[0]['delta_ms']:.3f}, {rows[1]['delta_ms']:.3f}, {rows[2]['delta_ms']:.3f} ms; removing the binding reduces respectively {rows[0]['removed_percent']:.2f}%, {rows[1]['removed_percent']:.2f}%, {rows[2]['removed_percent']:.2f}% of the observation transaction time. At the same time, the fixed re-entry vector has changed from being rejected before the release of the target View to being allowed to be submitted, demonstrating the protective effect of this hook and its overall activation cost. These values come from the trace setting, per grid {n} The repeated preliminary measurements within the sub-process are not used to infer probe-free performance or statistical significance.

The formal performance conclusions still require probe-off construction, cross-process paired blocks, noise control, and confidence intervals. If we want to attribute the cost to pure predicates, we also need to add a no-op SECURITY control under the same loading and binding conditions. It’s necessary to separate the admission/preparation process from the rule ontology. Currently, without a binding control, this decomposition cannot be achieved.

Machine-readable data: `ablation-contrasts.csv`; Paper form: `table-ablation.tex`; Source and vector artifacts: `figures/security-ablation*.dot/svg/pdf` (The time chart is generated by the report generator. All original values and failure boundaries can be found here [Preliminary test report](preliminary-test-report.md).
'''
    (destination/'security-hook-ablation-comparison.md').write_text(text)
    tex = [r'\begin{tabular}{rrrrrr}',r'\hline',r'Op & Unbound (ms) & Bound (ms) & $\Delta$ (ms) & Added (\%) & Removed (\%) \\',r'\hline']
    tex += [f"{r['op']} & {r['off_ms']:.3f} & {r['on_ms']:.3f} & {r['delta_ms']:.3f} & {r['added_percent']:.2f} & {r['removed_percent']:.2f} " + r'\\' for r in rows]
    tex += [r'\hline',r'\end{tabular}', f'% Trace-enabled diagnostic pilot; n={n} within-process samples per cell.']
    (destination/'table-ablation.tex').write_text('\n'.join(tex)+'\n')
    figures = destination/'figures'
    dot = '''digraph ablation {
  rankdir=LR; graph [bgcolor="white", label="E07: optional security binding ablation", labelloc=t];
  node [shape=box, style="rounded", fontname="Helvetica"];
  input [label="Same Kernel + USER ELF\\nSame business inputs"];
  off [label="Unbound\\nMandatory checks retained"];
  on [label="Bound: Module91 NoReentry\\nAdmission + preparation + rule + trace"];
  allow [label="A -> B1 -> A allowed\\n3 Views published", color="#b35900"];
  deny [label="Reentry rejected (77)\\n2 Views published", color="#007a65"];
  input -> off; input -> on; off -> allow; on -> deny;
  off -> on [label="Add optional binding\\nMeasure whole-transaction delta", style=dashed];
}'''
    (figures/'security-ablation.dot').write_text(dot)
    for ext in ('svg','pdf'):
        subprocess.run(['dot',f'-T{ext}',str(figures/'security-ablation.dot'),'-o',str(figures/f'security-ablation.{ext}')],check=True)
    os.environ.setdefault('MPLCONFIGDIR','/tmp/e07-matplotlib')
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(1,2,figsize=(10,4.2),layout='constrained')
    x = list(range(3))
    axes[0].bar([i-.18 for i in x],[r['off_ms'] for r in rows],.36,label='Unbound',color='#738397')
    axes[0].bar([i+.18 for i in x],[r['on_ms'] for r in rows],.36,label='Kernel bound',color='#007a65')
    axes[0].set_ylabel('Transaction median (ms)'); axes[0].legend(frameon=False)
    bars=axes[1].bar(x,[r['delta_ms'] for r in rows],.55,color='#b35900')
    axes[1].bar_label(bars,labels=[f"+{r['delta_ms']:.2f} ms\n+{r['added_percent']:.1f}%" for r in rows],padding=4)
    axes[1].set_ylabel('Bound minus unbound (ms)');axes[1].set_ylim(0,max(r['delta_ms'] for r in rows)*1.3)
    for ax in axes:
        ax.set_xticks(x,['2 contracts\n1 call','2 contracts\n8 calls','5 contracts\n8 calls'])
        ax.spines[['top','right']].set_visible(False)
        ax.set_axisbelow(True); ax.grid(axis='y',alpha=.2)
    fig.suptitle(f'E07 security-hook ablation — trace-enabled diagnostic pilot\nn={n} within-process samples per cell; no confidence interval')
    for ext in ('svg','pdf','png'):
        fig.savefig(figures/f'security-ablation-timing.{ext}',dpi=180)
    plt.close(fig)
    return text
