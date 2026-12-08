"""G1 frozen paired-block estimates; quick never grants latency-tail claims."""
from collections import defaultdict
import csv
import html
import random
import statistics
from pathlib import Path

from benchmark_stats import quantile
from e05_experiment import write


def paired(values, paper, expected_blocks=10):
    if not isinstance(expected_blocks, int) or isinstance(expected_blocks, bool) or expected_blocks < 1:
        raise ValueError('expected paired block count must be a positive integer')
    estimate = statistics.median(values)
    ci = None
    if paper and len(values) == expected_blocks:
        rng = random.Random(0)
        draws = [statistics.median(rng.choices(values, k=len(values))) for _ in range(10000)]
        ci = [quantile(draws, .025), quantile(draws, .975)]
    return dict(estimate=estimate, ci95=ci, independent_pairs=len(values),
                qualification="paired-block-ci" if ci else "quick-correctness-only")


def analyze(metadata, samples):
    paper = metadata['profile'] == 'paper'
    grouped = defaultdict(dict)
    distributions, diagnostics, negative, measurements = [], [], [], []
    for sample in samples:
        job, rows = sample['job'], sample['transactions']
        calibration=sample['measurement']['calibration']
        wall_bracket=statistics.median(calibration['wall_bracket_ns'])
        cpu_bracket=statistics.median(calibration['thread_cpu_bracket_ns'])
        formal=job['group'] in ('ablation','gate-calibration')
        measured=[r for r in rows if r['role']=='measure']
        wall_fraction=wall_bracket/min(r['service_ns'] for r in measured) if measured else None
        cpu_fraction=cpu_bracket/min(r['thread_cpu_ns'] for r in measured) if measured else None
        measurements.append(dict(job_id=job['id'],variant=job['variant'],formal_timing_eligible=formal,
            counter_availability=sample['measurement']['counter_availability'],
            resolution=sample['measurement']['resolution'],calibration=calibration,
            maximum_wall_timer_fraction=wall_fraction,maximum_cpu_timer_fraction=cpu_fraction,
            timer_qualified=bool(measured and max(wall_fraction,cpu_fraction)<=metadata['measurement']['maximum_timer_fraction']),
            preparation_ns=sample['preparation_ns'],preparation_breakdown=sample['preparation_breakdown'],
            sequence_ns=sample['sequence_ns'],full_sequence_ns=sample['full_sequence_ns'],
            amortization=sample['amortization'],timing_boundaries=sample['timing_boundaries']))
        if job['group'] == 'reset-negative':
            negative.append(dict(job_id=job['id'], path=job['path'], scenario=job['scenario'],
                                 variant=job['variant'], statuses=[r['status'] for r in rows]))
            continue
        times = [r['service_ns'] for r in rows if r['role'] == 'measure']
        if job['group'] == 'diagnostic':
            diagnostics.append(dict(job_id=job['id'], variant=job['variant'], path=job['path'],
                business_pages=job['business_pages'], rows=[dict(role=r['role'], counters=r['diagnostics']) for r in rows],
                diagnostic_service_ns=times, formal_timing_eligible=False))
            continue
        key = (job['group'], job['workload'], job['path'], job['business_pages'])
        grouped[key].setdefault(job['variant'], []).append((job['block'], times, sample))
    comparisons = []
    for (group, workload, path, pages), variants in grouped.items():
        left, right = {'ablation': ('full-off', 'dirty-off'),
            'gate-calibration': ('clean', 'dirty-off')}[group]
        if set(variants) != {left, right} or sorted(x[0] for x in variants[left]) != sorted(x[0] for x in variants[right]):
            raise ValueError(f'G1 paired block mismatch: {group}/{workload}/{path}/{pages}')
        pairs = []
        for (block, av, a), (other, bv, b) in zip(sorted(variants[left]), sorted(variants[right])):
            if block != other:
                raise ValueError('G1 paired block mismatch')
            am, bm = statistics.median(av), statistics.median(bv)
            ac=statistics.median(r['thread_cpu_ns'] for r in a['transactions'] if r['role']=='measure')
            bc=statistics.median(r['thread_cpu_ns'] for r in b['transactions'] if r['role']=='measure')
            pairs.append(dict(block=block, baseline_job=a['job']['id'], candidate_job=b['job']['id'],
                              baseline_ns=am, candidate_ns=bm, delta_ns=bm-am,
                              change_percent=(bm/am-1)*100,baseline_thread_cpu_ns=ac,candidate_thread_cpu_ns=bc,
                              thread_cpu_delta_ns=bc-ac,thread_cpu_change_percent=(bc/ac-1)*100))
        row = dict(group=group, workload=workload, path=path, business_pages=pages,
                   baseline=left, candidate=right, pairs=pairs,
                   delta_ns=paired([p['delta_ns'] for p in pairs], paper),
                   change_percent=paired([p['change_percent'] for p in pairs], paper),
                   thread_cpu_delta_ns=paired([p['thread_cpu_delta_ns'] for p in pairs], paper),
                   thread_cpu_change_percent=paired([p['thread_cpu_change_percent'] for p in pairs], paper))
        row['regression_detected'] = bool(row['delta_ns']['ci95'] and row['delta_ns']['ci95'][0] > 0)
        row['difference_detected'] = bool(row['delta_ns']['ci95'] and
            (row['delta_ns']['ci95'][0] > 0 or row['delta_ns']['ci95'][1] < 0))
        comparisons.append(row)
        for variant, blocks in variants.items():
            all_values = [x for _, values, _ in blocks for x in values]
            all_cpu=[r['thread_cpu_ns'] for _,_,s in blocks for r in s['transactions'] if r['role']=='measure']
            distributions.append(dict(group=group, workload=workload, path=path, business_pages=pages,
                variant=variant, steady_transactions=len(all_values), median_ns=statistics.median(all_values),
                p95_ns=quantile(all_values,.95) if paper else None,
                thread_cpu_median_ns=statistics.median(all_cpu),thread_cpu_p95_ns=quantile(all_cpu,.95) if paper else None,
                qualification='paper-sampling' if paper else 'quick-no-tail-claim',
                cold_service_ns=[r['service_ns'] for _,_,s in blocks for r in s['transactions'] if r['role']=='cold'],
                warmup_service_ns=[r['service_ns'] for _,_,s in blocks for r in s['transactions'] if r['role']=='warmup'],
                sequence_ns=[s['sequence_ns'] for _,_,s in blocks],
                preparation_ns=[s['preparation_ns'] for _,_,s in blocks],
                preparation_breakdown=[s['preparation_breakdown'] for _,_,s in blocks],
                full_sequence_ns=[s['full_sequence_ns'] for _,_,s in blocks],
                amortized_ns_per_successful_transaction=[s['amortization']['numerator_ns']/s['amortization']['successful_transactions'] for _,_,s in blocks],
                amortized_ns_per_logical_call=[s['amortization']['numerator_ns']/s['amortization']['logical_calls'] for _,_,s in blocks],
                peak_rss_kib=[s['peak_rss_kib'] for _,_,s in blocks]))
    probe_overheads=[]
    for sample in samples:
        job=sample['job']
        if job['group']!='diagnostic':
            continue
        policy=job['variant'].split('-')[0]
        baseline=next(s for s in samples if s['job']['group']=='ablation' and s['job']['block']==0 and
                      s['job']['variant']==policy+'-off' and s['job']['path']==job['path'] and
                      s['job']['business_pages']==job['business_pages'])
        # Same invocation ordinal. In paper the first post-cold off invocation
        # is warmup; a one-pair probe diagnostic is never a steady-tail estimate.
        a=[r for r in baseline['transactions'] if r['role']!='deploy']
        b=[r for r in sample['transactions'] if r['role']!='deploy']
        for ordinal,(left,right) in enumerate(zip(a,b)):
            probe_overheads.append(dict(path=job['path'],business_pages=job['business_pages'],
                variant=job['variant'],baseline_job=baseline['job']['id'],diagnostic_job=job['id'],
                invocation_ordinal=ordinal,baseline_role=left['role'],diagnostic_role=right['role'],
                off_service_ns=left['service_ns'],probe_service_ns=right['service_ns'],
                delta_ns=right['service_ns']-left['service_ns'],
                qualification='single-pair probe-build diagnostic; no confidence or formal timing claim'))
    return dict(schema='txplane.e07.cleanup.statistics.v2', run_id=metadata['run_id'],
        statistics=metadata['sampling'], comparisons=comparisons, distributions=distributions,
        measurements=measurements,timer_qualified=all(r['timer_qualified'] for r in measurements if r['formal_timing_eligible']),
        timer_correction='none; raw brackets and empty loops retained; formal limit is 10 percent of the shortest measured transaction',
        cpu_scope='synchronous service thread; includes external wall reads/pending check; excludes background threads',
        amortization_scope='full prepared sequence including deploy/cold/warmup divided by all successful non-deploy transactions; resident has two logical calls per transaction',
        diagnostics=diagnostics, probe_overheads=probe_overheads, negative=negative, science_pass=False,
        scope='Marginal recovery-set cost with canonical dirty tracking retained; resident/store separate',
        metric='candidate minus baseline; negative delta means lower cost')


def render(directory, metadata, result, chart):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    write(directory/'chart-data.json', chart)
    fields = ['group','workload','path','business_pages','baseline','candidate','delta_ns','ci95_low_ns','ci95_high_ns','pairs','qualification']
    with (directory/'comparisons.tsv').open('w') as stream:
        writer=csv.DictWriter(stream,fieldnames=fields,delimiter='\t')
        writer.writeheader()
        for row in chart['comparisons']:
            ci=row['delta_ns']['ci95']
            writer.writerow({**{k:row[k] for k in fields[:6]}, 'delta_ns':row['delta_ns']['estimate'],
                'ci95_low_ns':ci[0] if ci else '', 'ci95_high_ns':ci[1] if ci else '',
                'pairs':len(row['pairs']), 'qualification':row['delta_ns']['qualification']})
    fields=['group','workload','path','business_pages','variant','steady_transactions','median_ns','p95_ns',
            'thread_cpu_median_ns','thread_cpu_p95_ns','preparation_median_ns','full_sequence_median_ns',
            'amortized_median_ns_per_successful_transaction','amortized_median_ns_per_logical_call']
    with (directory/'costs.tsv').open('w') as stream:
        writer=csv.DictWriter(stream,fieldnames=fields,delimiter='\t')
        writer.writeheader()
        for row in chart['distributions']:
            writer.writerow({**{k:row[k] for k in fields[:10]},
                'preparation_median_ns':statistics.median(row['preparation_ns']),
                'full_sequence_median_ns':statistics.median(row['full_sequence_ns']),
                'amortized_median_ns_per_successful_transaction':statistics.median(row['amortized_ns_per_successful_transaction']),
                'amortized_median_ns_per_logical_call':statistics.median(row['amortized_ns_per_logical_call'])})
    support=dict(schema='txplane.e07.support-row.v1', case_id=metadata['case_id'], mechanism='private-page-recovery',
        source_commit=metadata['source_commit'], source_patch_sha256=metadata['source_patch_sha256'],
        run_id=metadata['run_id'], profile=metadata['profile'], status=result['status'],
        semantic_pass=result['semantic_pass'], science_pass=False,
        paths=['resident','store'], comparisons=[r for r in chart['comparisons'] if r['group']=='ablation'],
        missing=result['pending'])
    write(directory/'support-row.json',support)
    rows=support['comparisons']
    width,height=1060,110+len(rows)*42
    extent=max([1]+[abs(r['delta_ns']['estimate']) for r in rows]+[abs(x) for r in rows for x in (r['delta_ns']['ci95'] or [])])*1.1
    x=lambda v:550+v/extent*270
    parts=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/><g font-family="sans-serif" font-size="14">',
        '<text x="20" y="28">G1: dirty minus full recovery cost (ns/transaction)</text>',
        f'<text x="20" y="52">{html.escape(metadata["profile"])}; paired block medians; negative means lower cost</text>',
        f'<line x1="550" x2="550" y1="68" y2="{height-20}" stroke="#999"/>']
    for i,row in enumerate(rows):
        y=86+i*42; value=row['delta_ns']['estimate']; ci=row['delta_ns']['ci95']
        parts.extend([f'<text x="20" y="{y+5}">{row["path"]}, business writes={row["business_pages"]}</text>',
            f'<circle cx="{x(value):.2f}" cy="{y}" r="5" fill="#245d98"/>',
            f'<text x="850" y="{y+5}">{value:+.0f}; n={len(row["pairs"])}</text>'])
        if ci:
            parts.append(f'<line x1="{x(ci[0]):.2f}" x2="{x(ci[1]):.2f}" y1="{y}" y2="{y}" stroke="#245d98" stroke-width="2"/>')
    parts.append('</g></svg>\n')
    (directory/'cleanup.svg').write_text('\n'.join(parts))
    (directory/'report.md').write_text(f'# E07 G1 {metadata["run_id"]}\n\nStatus: **{result["status"]}**. '
        f'Semantic checks: `{result["semantic_pass"]}`; paper ready: `false`.\n\n'
        f'Source: `{metadata["source_commit"]}`; patch: `{metadata["source_patch_sha256"]}`.\n\n'
        'The only ablated mechanism is the private-page recovery set. Both sides retain dirty tracking and canonical Gas. '
        'Diagnostic staging/publish measurements are separate from probe-off transaction latency.\n\n'
        f'Transaction timer qualification: `{result["timer_qualified"]}`; paper sampling: `{result["paper_sampling_qualified"]}`; '
        f'clean regression qualification: `{result["clean_regression_qualified"]}`. '
        'Raw clock brackets and empty loops are retained without subtraction. CPU values cover the synchronous service thread; '
        'host cycles and PMU are unavailable. Preparation includes artifact validation and fresh Factory/genesis. '
        'Amortized costs include deployment, cold and warmup and use all successful non-deploy transactions as the denominator; '
        'resident executes two logical calls per transaction.\n\n'
        '![Recovery comparison](cleanup.svg)\n\n'
        '[Numerical source](chart-data.json) · [Paired values](comparisons.tsv) · [CPU/preparation/amortized costs](costs.tsv) · [Support row](support-row.json)\n\n'
        'Pending: '+', '.join(result['pending'])+'.\n')
    import sys as _sys
    plot_support = Path(__file__).resolve().parents[1] / 'plot'
    if str(plot_support) not in _sys.path:
        _sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_g1_paper
    export_g1_paper(directory)
