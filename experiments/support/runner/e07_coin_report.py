"""Data-driven Markdown report and shared explanations for E07-G4."""
import json
from pathlib import Path


OPERATIONS = {0: 'Fib(10) baseline', 1: 'transfer', 2: 'split', 3: 'merge (join)'}
ROUTES = ('A', 'C', 'B')


def cold_timing_explanation(blocks):
    return f'''The median first-call latency is in **ms/transaction**. This table uses N=1 Coin operation. For each route and scenario, each block starts a fresh environment and deploys USER. We measure service time for the first business transaction after deployment and take the **median of {blocks} first transactions across {blocks} blocks**. The 100 steady-state transactions per block and isolated Coin function time are separate measurements.

| Measurement | Start and end | Relation to first-transaction service time |
| --- | --- | --- |
| `genesis_ns` | From entry into environment construction through Runner/Factory setup, configuration, module registration and ledger initialization | Timed separately before deployment and the first transaction. Excludes earlier artifact reads, hashing and decoding. |
| `deploy_end_ns - deploy_start_ns` | From just before the deployment transaction calls `run_next()` until it returns the deployment receipt | Measures deployment service only. Excludes deployment request encoding and enqueueing and the subsequent first business transaction. |
| `service_end_ns - service_start_ns` | From just before the first business transaction calls `run_next()` until its final receipt returns | Includes image/module preparation, USER, Coin, shared checks, atomic commit and fee settlement when they occur. Excludes business request encoding, enqueueing and receipt JSON output. |

The sequence is **genesis → deployment transaction → first business transaction (cold call) → warm-up → steady-state measurement**. The first three have separate timing windows. First-transaction service includes its own module preparation and other internal stages. Adding those stages again would double-count them.

To measure time from environment creation through the first completed business transaction, subtract the actual timestamps within each block. Include request encoding and enqueueing between windows. **Adding the three stage medians does not give the median end-to-end time** across blocks.
'''


def size_explanation(footprint):
    rows = {r['route']: r for r in footprint['rows']}
    c = rows['C']
    elf, prefix = footprint['module_elf_bytes'], footprint['txar_prefix_bytes']
    if elf + prefix != c['coin_txar_bytes']:
        raise ValueError('Coin module ELF and TXAR prefix sizes do not match TXAR size')
    return f'''**Kernel ELF** denotes the kernel executable for each route. For C this is **{c['kernel_elf_bytes']} B**. The **Coin module ELF is {elf} B**, and its **TXAR container and declaration prefix is {prefix} B**, giving a **complete Coin TXAR of {c['coin_txar_bytes']} B**. The TXAR already includes the module ELF. C totals `{c['kernel_elf_bytes']} + ({elf} + {prefix}) = {c['packaged_guest_artifacts_bytes']} B`. A statically links Coin into the Kernel ELF. B runs native Coin in the Host driver. Neither ships a separate Coin TXAR.

**The table totals the Kernel ELF and the separate Coin TXAR. It excludes the shared USER BPA ({footprint['common_user_bpa_bytes']} B) and the probe-off Host driver ({footprint['common_probe_off_host_driver_bytes']} B).** All three routes use the same Host driver. It contains the native Coin service, which A and C leave idle.

The table reports file sizes in bytes. Physical residency, Host RSS and derived Profile size were not measured. ELF PT_LOAD logical pages do not measure physical residency.
'''


def load_footprint(api, out, sampling):
    candidates = [out / 'build']
    if sampling.get('build'):
        candidates.append(Path(sampling['build']))
    for build in candidates:
        if (build / 'footprint.json').is_file() and (build / 'manifest.json').is_file():
            if api.sha(build / 'manifest.json') != sampling['manifest_sha256']:
                raise ValueError('report footprint build does not match sampling manifest')
            footprint = api.read_json(build / 'footprint.json')
            for row in footprint['rows']:
                expected = (build / row['route'] / 'kernel.elf').stat().st_size
                txar = (build / 'coin-function.txar').stat().st_size if row['route'] == 'C' else 0
                if (row['kernel_elf_bytes'], row['coin_txar_bytes'], row['packaged_guest_artifacts_bytes']) != (expected, txar, expected + txar):
                    raise ValueError('report footprint differs from frozen artifact sizes')
            for field, name in [('common_user_bpa_bytes', 'user.bpa'), ('common_probe_off_host_driver_bytes', 'driver-off')]:
                if footprint[field] != (build / name).stat().st_size:
                    raise ValueError('report common artifact size mismatch')
            return footprint
    return None


def call_and_failure_section(api, out, raw_runs=None):
    text = '''## 6 Call counts, diagnostics and failures

### 6.1 Expected calls by route

The table counts Coin calls for **one successful transaction executing N Coin operations**. Counts are per transaction.

| Coin call | A built-in | C standalone module | B Host |
| --- | ---: | ---: | ---: |
| USER → Kernel Coin KCALL | N | N | N |
| Kernel → Coin FUNCTION module call | 0 | N | 0 |
| Kernel → Host dedicated Coin HCALL | 0 | 0 | N |

For 8 split operations, every route issues 8 Coin KCALLs. C also makes 8 module calls, and B makes 8 dedicated Coin HCALLs. Fib does not call Coin and all three counts are 0. **Transactions with 0 Coin HCALLs can still issue other HCALLs** for memory, object import and effect commit. The ledger `hcalls` field counts only part of HCALL traffic. Diagnostic handler counts exclude CONTEXT and preflight rejections.

### 6.2 Formal and diagnostic timing

| Data | Probe state | Use |
| --- | --- | --- |
| Formal service time | probe-off | Steady-state mean/median/p95, cold calls and performance comparisons. The timer starts before `run_next()` and stops after the final receipt returns. |
| Internal diagnostic timing | probe-on, separate diagnostic build | Measures Coin KCALL, Coin HCALL handlers, Host native execution and chain stages. These observations include probe overhead and are excluded from formal samples. |

On route B, the Coin KCALL contains the Coin HCALL, whose handler contains Host native execution. **These spans are nested. Adding them would double-count time.** Formal transaction timing is measured separately. A native time in microseconds from one diagnostic sequence is a single observation.

**The plot shows one `batch=1` diagnostic transaction after the cold call for each parameter point. Its vertical axis sums the specified call spans within that transaction. It does not show a mean or median across transactions or end-to-end service time.** The left panel sums inclusive Coin KCALL time in ms. For `split 8`, it sums 8 Coin KCALLs without dividing by 8. The right panel shows cumulative native execute and Coin HCALL handler times on B in μs. The handler includes native execution, so the orange and blue lines overlap in scope. Section 3 reports the mean and median for the 1000 formal steady-state transactions.


'''
    diag = out / 'diagnostic'
    summary_path = diag / 'diagnostic-summary.json'
    if summary_path.is_file():
        observations = api.read_json(summary_path)
        valid = [r for r in observations if r['operation'] in (1, 2, 3)
                 and r['count'] in (1, 8) and r['batch'] == 1 and r['status'] == 'Committed']
        text += 'Observed diagnostic counts for this run use the `batch=1` transaction after the cold call at each successful parameter point. Each point contributes one diagnostic transaction, excluded from formal timing.\n\n'
        text += '| Operation | N | Route | Coin KCALL | Coin module calls | Coin HCALL | Matches design |\n| --- | ---: | --- | ---: | ---: | ---: | --- |\n'
        observed_cells = set()
        for r in valid:
            key = r['operation'], r['count'], r['route']
            if key in observed_cells:
                raise ValueError('duplicate diagnostic counter cell')
            observed_cells.add(key)
            kcalls = sum(c['returned_calls'] for c in r.get('coin_kcalls', []))
            hcalls = sum(h['calls'] for h in r.get('hcall_handlers', []) if h['id'] == 0x85000001)
            modules = r.get('function_calls')
            n, route = r['count'], r['route']
            match = (kcalls, modules, hcalls) == (n, n if route == 'C' else 0, n if route == 'B' else 0)
            match = match and not r.get('observation_error') and not r.get('stage_error')
            text += f"| {OPERATIONS[r['operation']]} | {n} | {route} | {kcalls} | {modules} | {hcalls} | {'PASS' if match else 'FAIL'} |\n"
        expected = {(op, n, route) for op in (1, 2, 3) for n in (1, 8) for route in ROUTES}
        text += f'\nSuccessful Coin diagnostic points covered: {len(observed_cells)} / {len(expected)}. Coverage is ' + ('complete.' if observed_cells == expected else 'incomplete. Some call counts across the three routes remain unverified.') + '\n'
        text += '\nSee [diagnostic-summary.json](diagnostic/diagnostic-summary.json) for records, input/output bytes, handler times, VM steps and stage spans.\n'
        if (diag / 'diagnostic-boundaries.png').is_file():
            text += '\n![Cumulative time within one batch=1 diagnostic transaction](diagnostic/diagnostic-boundaries.png)\n'
    else:
        text += '**No diagnostic count records were supplied**. Section 6.1 describes the design. This run has no measured pass for call counts, and the formal receipt ledger cannot establish the total number of Coin HCALLs. Archived runs can supply `--quick-results` and `--diagnostic-results` together.\n'
    equivalence_path = diag / 'probe-equivalence.json'
    if equivalence_path.is_file():
        eq = api.read_json(equivalence_path)
        text += f"\nSame-input off/diagnostic comparison: **{eq['status']}** across {len(eq['cells'])} parameter points. It checks business effects, errors and rollback, Gas, VM instructions and ledger counts. Wall time and Host traces may differ. See [probe-equivalence.json](diagnostic/probe-equivalence.json).\n"
    else:
        text += '\nNo same-input off/diagnostic equivalence record was supplied. Probe equivalence remains unverified for this run.\n'
    text += '''
### 6.3 Why 64 operations have no successful timing

At the shared capacity limit, transfer and merge exceed `MAX_IMPORTED_OBJECTS=20`. The boot object table rejects them before Coin starts. Split reaches object/Grant capacity after completing some operations and returns Coin resource error `0x434f1003`. The table extracts rejections and rollback results from the formal receipts and reports unrecognized failures separately.

'''
    if raw_runs is None:
        raw_runs = [(item, api.read_json(out / item['raw'])) for item in api.read_json(out / 'index.json')] if (out / 'index.json').is_file() else []
    failures = {}
    for item, raw in raw_runs:
        if item['count'] != 64 or item['operation'] not in (1, 2, 3):
            continue
        for tx in raw['transactions']:
            receipt = tx['receipt']
            if receipt['status'] == 'Committed':
                continue
            code = (receipt.get('failure') or {}).get('error_code')
            if item['operation'] in (1, 3) and receipt.get('failure') is None and 'object table rejected' in str(receipt.get('trace', [])):
                reason = 'Rejected by the boot object table before Coin (KernelFault, no typed Coin error)'
            elif item['operation'] == 2 and code == 0x434f1003:
                reason = 'Coin resource exhaustion (0x434f1003)'
            else:
                reason = f"Unrecognized failure: {receipt.get('raw_status', receipt['status'])}, code={code}"
            key = item['operation'], item['route'], reason
            counts = failures.setdefault(key, [0, 0])
            counts[0] += 1
            counts[1] += tx.get('rollback_equal') is True
    if failures:
        text += '| Operation | Route | Rejected transactions | Stage/error | Business snapshot rollbacks verified |\n| --- | --- | ---: | --- | ---: |\n'
        for (op, route, reason), (count, rolled_back) in sorted(failures.items()):
            text += f'| {OPERATIONS[op]} | {route} | {count} | {reason} | {rolled_back} / {count} |\n'
        total = sum(c[0] for c in failures.values())
        rolled_back = sum(c[1] for c in failures.values())
        text += f'\nThe run recorded **{total} rejected transactions**. Business snapshot rollback count (true): **{rolled_back}**. The formal oracle verifies the raw receipts and pre/post business state. Fees follow their own settlement rules and may still apply after business rollback.\n'
    else:
        text += 'No N=64 rejection was found in this run. The historical count of 90 does not apply. The capacity limits above describe the implementation. Use this run’s receipts to establish observed outcomes.\n'
    text += '\nA rejected transaction did not complete all 64 operations. Points without successful steady-state samples are marked **R**. They have no success mean/median/p95 or throughput. No steady-state samples are imputed.\n'
    text += '\n### 6.4 Scope of functional and authorization acceptance\n\n'
    functional = out / 'functional' / 'verification.json'
    if functional.is_file():
        record = api.read_json(functional)
        text += f"Attached functional acceptance: **{record['status']}**. The record covers {record['routes']} routes with {record['cases_per_route']} cases per route, {record['routes']*record['cases_per_route']} cases in total. See [functional verification](functional/verification.json). Generating this report reads the record without rerunning functional acceptance.\n"
    else:
        text += 'No functional acceptance record was supplied. Performance sampling cannot establish full functional or authorization acceptance.\n'
    text += '\nCorrectness records verify business effects, authorization rejections and failure rollback. Performance samples are separate. These records do not establish a new run of T1–T10 or acceptance of all of OPT-007.\n'
    return text


def render_report(api, out, summary, pairs, raw_runs=None):
    sampling = api.read_json(out / 'sampling.json')
    rows = {(r['operation'], r['count'], r['route']): r for r in summary}
    text = f'''# E07-G4 measurement report

Generated by `e07_coin.py report` from raw records in this directory. Recomputing statistics executes no transactions. Sampling profile `{sampling['profile']}`, blocks {sampling['blocks']}. A=kernel-builtin, C=kernel-module, B=host-reference.

## 1 Data and timing

See [sampling.json](sampling.json) for configuration, [index.json](index.json) for raw sequences, [samples.csv](samples.csv) for per-transaction data and [summary.json](summary.json) for the machine-readable summary. Full transaction service time runs from just before `run_next()` until the final receipt returns, including commit and fee settlement. Mean, median and p95 use this boundary. A return from Coin to USER precedes the final commit.

## 2 Statistical method

Successful steady-state observations are grouped by operation, operations per transaction and route. Cold calls, warm-up and failed transactions are excluded. Outliers are retained. The mean is the arithmetic mean of eligible transaction service times, and p95 is their 95th percentile. Transactions containing multiple Coin operations are timed as a whole. Resource rejections without successful samples are marked R.

## 3 Steady-state commit latency

Values are in ms/transaction. Each cell shows **mean / median / p95 (sample count)**.

| Operation | Operations per transaction | A built-in | C module | B Host |
| --- | ---: | ---: | ---: | ---: |
'''
    for op, n in sorted({(r['operation'], r['count']) for r in summary}):
        cells = []
        for route in ROUTES:
            r = rows[op, n, route]
            cells.append('R (0)' if not r['steady_samples'] else
                         ' / '.join(f"{r[k] / 1e6:.3f}" for k in ('mean_ns', 'median_ns', 'p95_ns')) + f" ({r['steady_samples']})")
        text += f'| {OPERATIONS[op]} | {n} | ' + ' | '.join(cells) + ' |\n'
    text += '''
### 3.1 Median transaction latency

Each median is computed from the ordered successful steady-state transaction service times and describes a typical complete transaction, in ms/transaction.

![Median transaction latency](latency.png)

### 3.2 Mean transaction latency

The arithmetic mean includes slower transactions in the same successful steady-state cohort, in ms/transaction. Both plots use whole transactions. N=8 denotes one transaction containing 8 operations. R marks a capacity rejection with no successful timing sample.

![Mean transaction latency](latency-mean.png)

## 4 Paired differences

### 4.1 Paired differences in median transaction latency

Each block contributes its steady-state median before pairing. The 95% CI resamples entire blocks and applies to median differences. See [paired-deltas.json](paired-deltas.json).

| Operation | Count | Comparison | Median difference (ms) | 95% CI (ms) |
| --- | ---: | --- | ---: | --- |
'''
    for r in pairs:
        lo, hi = r['ci95_ns']
        text += f"| {OPERATIONS[r['operation']]} | {r['count']} | {r['pair']} | {r['median_delta_ns']/1e6:.3f} | [{lo/1e6:.3f}, {hi/1e6:.3f}] |\n"
    text += '\n![Paired differences in median transaction latency](paired-deltas.png)\n\nEach point is the median of the 10 within-block differences in medians. The vertical lines and caps show its 95% confidence interval. They quantify uncertainty in the estimate, separately from the observed minimum and maximum.\n'
    if (out / 'paired-mean-deltas.json').is_file():
        mean_pairs = api.read_json(out / 'paired-mean-deltas.json')
        text += '''
### 4.2 Paired differences in mean transaction latency

Each block contributes the mean latency of 100 successful steady-state transactions. Differences are C−A and C−B. A point is the arithmetic mean of 10 paired-block differences. To obtain the 95% CI, bootstrap whole paired blocks 10,000 times with seed=0 and average the resampled differences. The median-difference interval is calculated separately. With equal sample sizes per block, the point estimate also equals the difference in means over all 1000 transactions.

A positive difference means C takes longer, a negative difference means C takes less time. An interval crossing 0 leaves the direction unresolved. The horizontal axis is the operation count N, and the vertical axis shows ms per complete transaction. N=64 has no successful steady-state samples and no plotted difference.

![Paired differences in mean transaction latency](paired-mean-deltas.png)

Each point is the arithmetic mean of the 10 within-block differences in means. The vertical lines and caps show its 95% confidence interval and quantify uncertainty in the estimate. The observed range is a different statistic.

| Operation | Count | Comparison | Mean difference (ms) | 95% CI (ms) |
| --- | ---: | --- | ---: | --- |
'''
        for r in mean_pairs:
            if r['operation'] == 0 or r['pair'] == 'A-B':continue
            lo, hi = r['ci95_ns']
            text += f"| {OPERATIONS[r['operation']]} | {r['count']} | {r['pair']} | {r['mean_delta_ns']/1e6:.3f} | [{lo/1e6:.3f}, {hi/1e6:.3f}] |\n"
        text += '\nFull paired mean results are in [paired-mean-deltas.json](paired-mean-deltas.json).\n'
    text += '\n## 5 Cold calls, baseline and artifact sizes\n\n'
    text += cold_timing_explanation(sampling['blocks'])
    text += '\n| Scenario | A ms | C ms | B ms |\n| --- | ---: | ---: | ---: |\n'
    for op in (1, 2, 3, 0):
        text += f'| {OPERATIONS[op]} | ' + ' | '.join(f"{rows[op,1,r]['cold_median_ns']/1e6:.2f}" for r in ROUTES) + ' |\n'
    text += '\n![Median first-transaction service time](cold-first-call.png)\n\n'
    text += '| Scenario/route | Median genesis (ms) | Median deployment (ms) | Median first service (ms) |\n| --- | ---: | ---: | ---: |'
    for op in (1, 2, 3, 0):
        for route in ROUTES:
            r = rows[op, 1, route]
            text += f'| {OPERATIONS[op]} / {route} | ' + ' | '.join(f"{r[k]/1e6:.2f}" for k in ('genesis_median_ns', 'deploy_median_ns', 'cold_median_ns')) + ' |\n'
    text += '\nFib(10) does not call Coin and measures the execution environment baseline. Differences between routes can include costs outside Coin. Section 3 reports its steady-state statistics.\n\n'
    footprint = load_footprint(api, out, sampling)
    if footprint is None:
        text += 'No frozen build footprint matched this sampling run. Artifact sizes are unavailable for this run.\n'
    else:
        text += '| Route | Kernel ELF (B) | Standalone Coin TXAR (B) | Kernel ELF + Coin TXAR (B) |\n| --- | ---: | ---: | ---: |\n'
        for r in footprint['rows']:
            text += f"| {r['route']} | {r['kernel_elf_bytes']} | {r['coin_txar_bytes']} | {r['packaged_guest_artifacts_bytes']} |\n"
        text += '\n' + size_explanation(footprint)
    text += '\n' + call_and_failure_section(api, out, raw_runs)
    text += '\n## 7 Scope of the results\n\nThese results cover the sampled workloads and effective capacity range. Cold calls and steady state are reported separately. Internal diagnostic spans can overlap. Only the end-to-end timer measures full service latency. Full paper qualification and general acceptance of the module mechanism remain outside this measurement.\n'
    (out / 'experiment-report.md').write_text(text)
