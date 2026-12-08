"""G3-F report generator for verified X5 datasets, never historical pilot timings.

The CLI replays the existing semantic/timing verification before rendering. Unit
fixtures are labelled TOOL TEST and are not accepted by the formal data loader.
"""
import argparse
import csv
from dataclasses import asdict
import json
import math
from pathlib import Path
import statistics

from e05_comp import write
from e07_security import sha
from e07_g3_matrix import PLACEMENTS, S_POINTS, R_POINTS, N_POINTS
import e07_g3_sampling as sampling
from real_evidence import require

LABELS = dict(zip(PLACEMENTS, ('Kernel builtin', 'Kernel module', 'Host reference', 'Contract static (limited scope)')))
COLORS = dict(zip(PLACEMENTS, ('#4c566a', '#0072b2', '#d55e00', '#009e73')))


def statistics_version(data):
    schemas = {f'txplane.e07.g3-x5-statistics.v{v}': v for v in (1, 2, 3, 4)}
    require(data.get('schema') in schemas, 'unsupported G3 statistics schema')
    return schemas[data['schema']]


def mixed_statistics(data):
    return statistics_version(data) >= 3


def validate_acceptance(data):
    """A complete numerical table alone never confers R04 eligibility."""
    from e07_g3_r04_admission import REQUIRED_GATES
    acceptance = data.get('acceptance', {})
    require(acceptance.get('schema') == 'txplane.e07.g3-r04-acceptance.v1', 'missing R04 acceptance')
    require(acceptance.get('status') in ('PASS', 'INCOMPLETE'), 'invalid R04 acceptance status')
    eligible = acceptance.get('formal_timing_eligible')
    require(type(eligible) is bool and data.get('formal_timing_eligible') is eligible,
            'formal qualification differs from acceptance')
    require(type(acceptance.get('sampling_eligible')) is bool, 'missing sampling qualification')
    gates, gaps = acceptance.get('gates'), acceptance.get('gaps')
    require(isinstance(gates, dict) and gates and all(v in ('PASS', 'MISSING', 'FAIL') for v in gates.values()),
            'missing or invalid acceptance gates')
    require(set(gates) == set(REQUIRED_GATES), 'wrong R04 acceptance gate catalog')
    require(isinstance(gaps, list) and all(isinstance(g, str) and g for g in gaps), 'invalid acceptance gaps')
    require(len(gaps) == len(set(gaps)) and set(gaps) == {name for name, status in gates.items() if status != 'PASS'},
            'acceptance gaps differ from unresolved gates')
    passed = acceptance['sampling_eligible'] and all(v == 'PASS' for v in gates.values()) and not gaps
    require(eligible is bool(passed) and (acceptance['status'] == 'PASS') is eligible,
            'formal qualification does not follow the evidence gates')
    return acceptance


def validate_statistics(data, mode='four-positions'):
    version = statistics_version(data)
    require(data.get('status') == 'PASS', 'not successful X5 statistics')
    require(data.get('mode') == mode, 'main comparison and unbound calibration must remain separate')
    config = dict(mode=mode, protocol_version=version, capacity_policy=data.get('capacity_policy'),
                  sampling_revision=data.get('sampling_revision', 1))
    if version >= 2:
        require(data.get("comparisons") == sampling.comparisons(config), "wrong comparison direction or role")
    if version >= 3:
        validate_acceptance(data)
    expected = sampling.timing_scenarios(config)
    if data.get('capacity_policy') is not None:
        require(data.get('registered_scenario_count') == len(sampling.selected_scenarios(config)) and
                data.get('capacity_scenarios') == json.loads(json.dumps(sampling.capacity_rows(config))),
                'registered capacity coverage changed or missing')
    require(data.get('scenario_count') == len(expected) and data.get('cell_count') == len(expected) * 12 * len(sampling.positions(config, 0)), 'incomplete matrix')
    if version >= 3:
        require(data.get('steady_sample_count') == data['cell_count'] * sampling.roles(config).count('steady') and
                data.get('cold_sample_count') == data['cell_count'] and
                data.get('warmup_sample_count') == data['cell_count'] * 2, 'incorrect cold/warmup/steady counts')
    require([r['scenario'] for r in data['results']] == [asdict(s) | {'axes': list(s.axes)} for s in expected], 'scenario order/parameters differ')
    require(data['timing_window'] == 'submit_transaction + run_next', 'different timing window')
    locations = sampling.positions(config, 0)
    for result in data['results']:
        require(set(result['block_steady_ms']) == set(locations), 'missing or extra position')
        for placement, values in result['block_steady_ms'].items():
            require(len(values) == 12 and all(type(x) in (int, float) and math.isfinite(x) and x > 0 for x in values), 'invalid independent block values')
            require(result['median_steady_ms'][placement] == statistics.median(values), 'wrong median latency')
            require(result['median_successful_tps'][placement] == statistics.median(1000 / x for x in values), 'wrong latency-equivalent transaction rate')
        if version >= 3:
            require(set(result.get('block_cold_ms', {})) == set(locations), 'missing cold samples')
            for placement, values in result['block_cold_ms'].items():
                require(len(values) == 12 and all(type(x) in (int, float) and math.isfinite(x) and x > 0 for x in values), 'invalid cold block values')
                require(result['median_cold_ms'][placement] == statistics.median(values), 'wrong cold median')
        names = {p['left'] + ' minus ' + p['right'] for p in sampling.comparisons(config)}
        require(set(result['paired_differences_ms']) == names, 'wrong preregistered comparisons')
        for name, comparison in result['paired_differences_ms'].items():
            left, right = name.split(' minus ')
            expected_differences = [a-b for a,b in zip(result['block_steady_ms'][left], result['block_steady_ms'][right])]
            require(comparison['paired_differences'] == expected_differences and comparison['estimate'] == statistics.median(expected_differences), 'unpaired or incorrect difference')
            require(comparison['bootstrap_samples'] == 10000 and comparison['bootstrap_seed'] == 0 and comparison['resampling_unit'] == 'independent paired block', 'incorrect bootstrap protocol')
            ci = comparison['ci95']
            if version >= 2:
                expected_ci = sampling.paired_ci(result['block_steady_ms'][left], result['block_steady_ms'][right])
                require(ci == expected_ci['ci95'], 'confidence interval does not reproduce')
            require(len(ci) == 2 and all(type(x) in (int, float) and math.isfinite(x) for x in ci) and ci[0] <= ci[1], 'invalid confidence interval')
        if version >= 3:
            ordered_names = [p['left'] + ' minus ' + p['right'] for p in sampling.comparisons(config)]
            require(result.get('non_improvements') == [name for name in ordered_names
                        if result['paired_differences_ms'][name]['estimate'] >= 0], 'non-improvements omitted or changed')
    return data


def load_formal(directory, mode='four-positions'):
    """Read-only revalidation, including raw SHA, business oracle and bootstrap."""
    directory = Path(directory).resolve()
    original = sampling.read_saved_result(directory / 'statistics.json')
    validate_statistics(original, mode)
    plan = json.loads((directory / 'plan.json').read_text())
    sampling.validate_plan_protocol(plan)
    require(plan['config'].get('mode', 'four-positions') == mode, 'wrong formal plan')
    require(plan['runner_sha256'] == sha(Path(sampling.__file__)), 'use the frozen sampler source for this dataset')
    require(plan['roles'] == sampling.roles(plan['config']) and plan['order'] == [list(sampling.positions(plan['config'], b)) for b in range(12)], 'sampling schedule differs')
    frozen = sampling.freeze(plan['config'])
    require(frozen == plan['freeze'], 'source/artifact/admission identity changed')
    cells = []
    for scenario in sampling.timing_scenarios(plan['config']):
        for block in range(12):
            for placement in sampling.positions(plan['config'], block):
                cell = directory / scenario.id / f'{block:02}' / placement
                cells.append(sampling.verify_plan_cell(cell, scenario, placement, block, plan))
    recomputed = json.loads(json.dumps(sampling.finalize_statistics(cells, plan['config'], frozen)))
    require(recomputed == original, 'statistics do not reproduce from raw samples')
    provenance = dict(path=str(directory), statistics_sha256=sha(directory / 'statistics.json'),
                      plan_sha256=sha(directory / 'plan.json'), freeze=plan['freeze'])
    effective = original
    if mixed_statistics(original):
        # Late delivery evidence is separate from the frozen sampling decision.
        # Revalidation binds it to these raw cells and these numerical results;
        # the saved PASS flag is never an authority, and no raw/plan is rewritten.
        acceptance, identity = sampling.load_closeout(directory, plan, frozen, original, cells)
        if acceptance is not None:
            require(isinstance(identity, dict) and identity, 'missing closeout identity')
            effective = dict(original, acceptance=acceptance,
                             formal_timing_eligible=acceptance['formal_timing_eligible'])
            validate_acceptance(effective)
            provenance.update(closeout=identity, sampling_acceptance=original['acceptance'])
    return effective, cells, provenance


def verdict(comparison, subject='left side'):
    low, high = comparison['ci95']
    if high < 0:
        return f'{subject} faster; CI excludes zero'
    if low > 0:
        return f'{subject} slower (negative performance benefit); CI excludes zero'
    return 'no statistically resolved difference; CI includes zero'


def builtin_host_comparisons(data):
    """Supplement v1 statistics without rewriting frozen sampling schemas.

    Compute paired block differences directly, never subtract two medians
    or confidence intervals. Summary validation is not raw oracle replay.
    """
    validate_statistics(data)
    return [dict(scenario=r['scenario']['id'],
                 comparison='kernel-builtin minus host-reference',
                 **sampling.paired_ci(r['block_steady_ms']['kernel-builtin'],
                                      r['block_steady_ms']['host-reference']))
            for r in data['results']]


def axis_results(data, axis):
    rule = 'MixedStateScanV2' if mixed_statistics(data) else 'SyntheticGuard'
    results = [r for r in data['results'] if r['scenario']['rule'] == rule and axis in r['scenario']['axes']]
    return sorted(results, key=lambda r: r['scenario'][axis.lower()])


def crossover_notes(data):
    notes = []
    for axis in ('S', 'R', 'N'):
        points = axis_results(data, axis)
        definitions = data.get('comparisons') or sampling.comparisons({})
        for pair in definitions:
            name = pair['left'] + ' minus ' + pair['right']
            resolved = [(r['scenario'][axis.lower()], -1 if r['paired_differences_ms'][name]['ci95'][1] < 0 else 1 if r['paired_differences_ms'][name]['ci95'][0] > 0 else 0) for r in points]
            nonzero = [(x,s) for x,s in resolved if s]
            crossings = [(a[0], b[0]) for a,b in zip(nonzero, nonzero[1:]) if a[1] != b[1]]
            notes.append(dict(axis=axis, comparison=name, observed_sign_change_brackets=crossings,
                conclusion=('Resolved ordering changes between sampled points; exact crossing is not identified.' if crossings else 'No statistically resolved crossover observed in the sampled range.')))
    return notes


def save_csv(path, headers, rows):
    with Path(path).open('w', newline='') as stream:
        writer = csv.writer(stream); writer.writerow(headers); writer.writerows(rows)


def draw_latency_panels(data, out, *, tool_test=False):
    mixed = mixed_statistics(data)
    acceptance = data.get('acceptance') if mixed else None
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'svg.hashsalt': 'txplane-g3-r04-v4'})
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.7))
    specifications = [('S', S_POINTS, 'Payload S (bytes); R=64, N=1'), ('R', R_POINTS, 'Rounds R; S=1 KiB, N=1'), ('N', N_POINTS, 'Calls N; S=1 KiB, R=64')]
    if mixed:
        from e07_mixed_compute import S_POINTS as MIXED_S, R_POINTS as MIXED_R, N_POINTS as MIXED_N
        if statistics_version(data) == 4:
            from e07_g3_mixed import N_POINTS as MIXED_N
        specifications = [('S', MIXED_S, 'Scanned object fields S (bytes); R=1, N=1'),
                          ('R', MIXED_R, 'Scalar rounds R; S=1 KiB, N=1'),
                          ('N', MIXED_N, 'Steps N (2 calls/step); S=1 KiB, R=1' if statistics_version(data) == 4 else 'Real calls N; S=1 KiB, R=1')]
    for ax, (axis, ticks, label) in zip(axes, specifications):
        results = axis_results(data, axis)
        xs = [r['scenario'][axis.lower()] for r in results]
        require(xs == list(ticks), 'missing registered axis point')
        for placement in PLACEMENTS:
            ax.plot(xs, [r['median_steady_ms'][placement] for r in results], color=COLORS[placement], marker='o', linewidth=1.5, markersize=4, label=LABELS[placement])
        if axis in ('S', 'R'):
            ax.set_xscale('log', base=2 if axis == 'S' or mixed else 4)
        ax.set_xticks(ticks, [str(x) if x < 1024 else f'{x//1024}K' for x in ticks])
        if mixed:
            ax.tick_params(axis='x', labelrotation=45, labelsize=8)
        ax.set_xlabel(label); ax.set_ylabel('Whole transaction latency (ms)')
        ax.grid(alpha=.25); ax.set_ylim(bottom=0)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc='lower center', ncol=4, fontsize=9)
    title = 'G3 MixedStateScanV2' if mixed else 'G3 SyntheticGuard'
    qualification = ' — eligibility incomplete' if mixed and not acceptance['formal_timing_eligible'] else ''
    fig.suptitle('TOOL TEST — NOT MEASURED RESULTS' if tool_test else title + ': median of 12 block steady medians' + qualification)
    fig.tight_layout(rect=(0, .09, 1, .94))
    plot_name = 'mixed-three-panels' if mixed else 'synthetic-three-panels'
    for extension in ('svg', 'pdf', 'png'):
        metadata = {'Creator': 'E07-G03 X5 report generator'}
        if extension == 'svg':
            metadata['Date'] = None
        elif extension == 'pdf':
            metadata.update(CreationDate=None, ModDate=None)
        fig.savefig(out / (plot_name + '.' + extension), dpi=180, metadata=metadata)
    plt.close(fig)
    return plot_name


def render(data, cells, out, provenance, calibration=None, tool_test=False):
    validate_statistics(data)
    mixed = mixed_statistics(data)
    acceptance = data.get('acceptance') if mixed else None
    if mixed:
        # Cold samples must remain attached to the same independent blocks.
        expected = {(r['scenario']['id'], p, b): values[b]
                    for r in data['results'] for p, values in r['block_cold_ms'].items()
                    for b in range(12)}
        actual = [(c['scenario'], c['placement'], c['block']) for c in cells]
        require(len(actual) == len(set(actual)) and set(actual) == set(expected), 'cold cell coverage differs')
        for cell in cells:
            require(cell['cold_ms'] == expected[(cell['scenario'], cell['placement'], cell['block'])], 'cold cell differs from statistics')
            require(all(type(cell[k]) in (int, float) and math.isfinite(cell[k]) and cell[k] >= 0
                        for k in ('preparation_ns', 'vector_preparation_ns')), 'invalid preparation time')
    out = Path(out); out.mkdir(parents=True, exist_ok=False)
    plot_name = draw_latency_panels(data, out, tool_test=tool_test)
    pairs = []
    for result in data['results']:
        for name, comparison in result['paired_differences_ms'].items():
            pairs.append([result['scenario']['id'], name, comparison['estimate'], *comparison['ci95'], verdict(comparison, name.split(' minus ')[0])])
    pair_headers = ['scenario','comparison','median_paired_delta_ms','ci95_low_ms','ci95_high_ms','interpretation']
    comparison_roles = {p['left'] + ' minus ' + p['right']: p['role'] for p in data.get('comparisons', [])}
    save_csv(out / 'paired-differences.csv', pair_headers + (['role'] if mixed else []),
             [row + [comparison_roles[row[1]]] for row in pairs] if mixed else pairs)
    real = [r for r in data['results'] if r['scenario']['rule'] in ('NoReentry', 'GrantShapeGuard')]
    real_rows = [[r['scenario']['id'], p, r['median_steady_ms'][p], r['median_successful_tps'][p]] for r in real for p in PLACEMENTS]
    save_csv(out / 'real-seven-points.csv', ['scenario','placement','median_block_latency_ms','median_block_latency_equivalent_tx_per_s'], real_rows)
    cold = [[c['scenario'],c['placement'],c['block'],c['cold_ms'],c['preparation_ns']/1e6,c['vector_preparation_ns']/1e6] for c in cells]
    save_csv(out / 'cold-and-preparation.csv', ['scenario','placement','block','cold_ms','driver_preparation_ms','vector_preparation_ms'], cold)
    if mixed:
        save_csv(out / 'capacity-boundaries.csv', ['scenario','status','placement','successful_tps'],
                 [[row['scenario']['id'],row['status'],place,None]
                  for row in data.get('capacity_scenarios',[]) for place in row['placements']])
        mixed_rows = [[r['scenario']['id'], r['scenario']['s'], r['scenario']['r'], r['scenario']['n'],
                       p, r['median_steady_ms'][p], r['median_successful_tps'][p], r['median_cold_ms'][p]]
                      for r in data['results'] if r['scenario']['rule'] == 'MixedStateScanV2' for p in PLACEMENTS]
        mixed_filename = 'mixed-36-points.csv' if statistics_version(data) == 4 else 'mixed-38-points.csv'
        save_csv(out / mixed_filename, ['scenario','S_bytes','R_rounds','N_calls','placement',
                 'median_block_latency_ms','median_block_latency_equivalent_tx_per_s','median_cold_ms'], mixed_rows)
    notes = crossover_notes(data)
    write(out / 'crossover-observations.json', notes)
    opening = 'The data is re-verified with the original records through the transaction-specific oracle. The following is the official X5 sample for probe-off.'
    if mixed:
        opening = ('The data has been re-verified with the transaction oracle and the original records; statistical integrity is confirmed. R04 is officially qualified:' +
                   ('PASS.' if acceptance['formal_timing_eligible'] else '**INCOMPLETE. It cannot be considered a paper that has passed all admission requirements.**'))
        if data.get('capacity_scenarios'):
            endpoints = sorted({row['scenario']['n'] for row in data['capacity_scenarios']})
            opening += (f" {data['registered_scenario_count']} All scenarios are retained; N= pre-registered and verified" +
                        '/'.join(map(str, endpoints)) +
                        ' The capacity rejection is listed separately in capacity-boundaries.csv and is not included in the successful transaction rate.' +
                        f"the rest {data['scenario_count']} Statistics on paired blocks in each scenario.")
    lines = ['# G3 Security Semantic Placement Ablation Comparison', '', '**Tool test data: cannot be used as part of the experimental results.**' if tool_test else opening, '',
             f"There are 12 independent paired blocks per scenario. For each location, a new initial state/Factory is created, with 1 cold cycle and 2 warmup cycles, {20 if data.get('sampling_revision') == 2 else 100} substeady." + ' The chart uses the median value within each block, and then the median value across blocks is taken. The latency-equivalent tx/s is calculated as 1000 / block steady median(ms) per block, and the median value across blocks is then used. This represents the equivalent delay for successful transactions, not the saturated throughput, concurrent throughput, or the number of blocks completed divided by the time taken. The number of sub-requests is not included in this rate calculation.', '',
             'Static only protects the own entrance of normal wiring, and cannot force those that are not connected to the contract. It intervenes later, so it should not be used as a global security enforcement mechanism.', '',
             '## Real Rules: Seven Points', '', '| scene | Builtin ms / latency-equivalent tx/s | Module ms / latency-equivalent tx/s | Host ms / latency-equivalent tx/s | Static (limited range) ms/latency-equivalent tx/s |', '|---|---:|---:|---:|---:|']
    for r in real:
        lines.append('| ' + r['scenario']['id'] + ' | ' + ' | '.join(f"{r['median_steady_ms'][p]:.4f} / {r['median_successful_tps'][p]:.2f}" for p in PLACEMENTS) + ' |')
    lines += ['', '## ' + ('MixedStateScanV2' if mixed else 'SyntheticGuard') + ' single-variable curve', '', f'![S/R/N]({plot_name}.svg)', '',
              'Three curves share a common reference point, with only one copy taken. The fixed items for each panel are indicated on the horizontal axis. The S/R horizontal axis is logarithmic, while N is linear. The line segments are merely for visual reference and do not represent actual measurements of intermediate points.', '',
              '## Modularization and position difference', '', 'Δ = difference between the left and right names. A negative value indicates that the left side is faster. The 95% confidence interval is re-sampled 10,000 times using 12 independent paired blocks, with seed=0. If the confidence interval includes 0, it means that no difference was detected in the current sample, which does not mean that the performance is the same. The intervals are calculated by comparing 95% confidence intervals, not simultaneously. No multiple comparison correction was applied. This explanation only covers the differences in the entire transaction. It cannot be considered as Host boundary overhead.', '',
              '| scene | comparison | Δ ms | 95% CI ms | Explanation |', '|---|---|---:|---|---|']
    if mixed:
        lines[lines.index('## Modularization and position difference') + 2:lines.index('## Modularization and position difference') + 2] = [
            'The fixed primary comparison is builtin − Host, module − builtin, module − Host; module − static is the secondary comparison. Both TxPlane positions are fully rendered, without selecting the faster one and merging them point by point.', '',
            f'See the mixing matrix {mixed_filename}, Also listed are the real rules: NR three points and GS four points.', '']
    lines += [f'| {scenario} | {comparison} | {delta:.5f} | [{low:.5f}, {high:.5f}] | {interpretation} |' for scenario, comparison, delta, low, high, interpretation in pairs]
    supplementary = builtin_host_comparisons(data)
    save_csv(out / 'builtin-host-paired.csv',
             ['scenario', 'comparison', 'median_paired_delta_ms', 'ci95_low_ms', 'ci95_high_ms'],
             [[r['scenario'], r['comparison'], r['estimate'], *r['ci95']] for r in supplementary])
    lines += ['', '## Supplementary comparison: Builtin − Host', '',
              'Resample builtin − Host directly within each block. This differs from subtracting medians or their CIs. The three original v1 comparisons stand. For V1 this comparison is supplemental. V2/V3 preregistered it as a primary comparison. Pointwise intervals have no multiple-comparison adjustment.', '',
              '| scene | Δ ms | 95% CI ms | Explanation |', '|---|---:|---|---|']
    lines += [f"| {r['scenario']} | {r['estimate']:.5f} | [{r['ci95'][0]:.5f}, {r['ci95'][1]:.5f}] | {verdict(r, 'builtin')} |" for r in supplementary]
    lines += ['', '## Cross points and negative gains', '']
    for note in notes:
        intervals = ', '.join(f'[{a}, {b}]' for a,b in note['observed_sign_change_brackets'])
        lines.append(f"- {note['axis']} / {note['comparison']}: {note['conclusion']} {intervals}")
    slower = sum(' slower ' in row[-1] for row in pairs)
    unresolved = sum(row[-1].startswith('no statistically') for row in pairs)
    lines += ['', f'All the listed comparisons, {slower} One point shows a significantly slower performance on the left side; {unresolved} The point CI contains 0. The results are fully retained, and no points with negative gains or unparseable differences are excluded.', '',
              '## Cold preparation and attribution boundaries', '', 'Cold call, driver preparation, and vector preparation are listed in detail in cold-and-preparation.csv. These preparations are not directly additive during the exclusive phase. This tool does not generate a total sum of overlapping phases. Phase projection, SDK, rule ontology, and boundary decomposition must reference independent count/trace attribution materials.', '',
              'The report measures ELF files separately from physical residency. Successful functional tests establish only their tested enforcement scope.', '']
    if mixed:
        lines += ['## R04 Qualifications and Independent Diagnosis', '',
                  f"Formal qualifications: {acceptance['status']}; sampling_eligible={str(acceptance['sampling_eligible']).lower()}; formal_timing_eligible={str(acceptance['formal_timing_eligible']).lower()}. The statistics for PASS only indicate that the recalculation of samples and values is complete.", '',
                  '| Admission items | status |', '|---|---|']
        lines += [f'| {name} | {status} |' for name, status in acceptance['gates'].items()]
        if acceptance['gaps']:
            lines += ['', 'Not closed yet:', ''] + ['- ' + gap for gap in acceptance['gaps']]
        lines += ['', 'Fixed diagnostic points are S=64 B/1 KiB/64 KiB/1 MiB, R=4096, N=64. For factual preparation, borrowing descriptions, Host encoding, static queries, transportation/decoding, scanning/computation, and unexplainable parts, separate evidence must be cited. Fields that have not been measured are kept as null. Nested windows are not added together. Diagnostic time is not deducted from the official time of this diagram.', '',
                  'Observed values include the HCALL length and count, borrowed address and length, and rule count. Mark modeled scan and encoding bytes as derived. They do not measure CPU memory traffic. The Host series represents this generic marshaling implementation, with Kernel encoding and Host decoding and evaluating the full rule.', '']
    if calibration is not None:
        validate_statistics(calibration, 'unbound-calibration')
        lines += ['## Unbound cost calibration (non-security equivalent solution))', '', 'Four specified points require an additional 12 paired blocks AB/BA. Artifacts that are not bound will not enter the four-position main graph, nor will they be used in security equivalence conclusions. Here, Δ = Module − unbound: A positive value represents the additional delay of bound modules compared to unbound ones. A negative value indicates that Module is faster in this sample. If CI crosses 0, it means the difference is not resolved, and the cost is not equal to zero. This difference is not the modular cost (Module − Builtin)).', '', '| scene | Module − unbound ms | 95% CI ms |', '|---|---:|---|']
        calibration_rows = []
        for r in calibration['results']:
            c = r['paired_differences_ms']['kernel-module minus kernel-unbound']
            lines.append(f"| {r['scenario']['id']} | {c['estimate']:.5f} | [{c['ci95'][0]:.5f}, {c['ci95'][1]:.5f}] |")
            calibration_rows.append([r['scenario']['id'], c['estimate'], *c['ci95']])
        save_csv(out/'unbound-calibration.csv', ['scenario','module_minus_unbound_ms','ci95_low_ms','ci95_high_ms'], calibration_rows)
    elif mixed:
        if acceptance['gates']['same-mechanism-calibration'] == 'PASS':
            lines += ['The calibration using the same mechanism has passed the admission verification. No additional calibration charts are included in this report. For more information about the evidence, please refer to the reproduction records. The calibration results have not been deducted from the main chart time.', '']
        else:
            lines += ['The calibration using the same mechanism has not been passed yet. The missing items have been listed in the R04 qualification form. Do not use the entire position difference to replace the pure boundary cost.', '']
    else:
        lines += ['No binding cost calibration attached: This report cannot be considered as the completion of all X5 deliveries.', '']
    lines += ['## Recreate the identity', '', '```json', json.dumps(provenance, ensure_ascii=False, indent=2), '```', '']
    (out / 'report.md').write_text('\n'.join(lines))
    write(out / 'report-manifest.json', dict(schema=f'txplane.e07.g3-report.v{statistics_version(data)}', tool_test=tool_test,
          comparisons=data.get('comparisons'),
          **(dict(acceptance=acceptance, formal_timing_eligible=acceptance['formal_timing_eligible']) if mixed else {}),
          source=provenance, files={p.name:sha(p) for p in out.iterdir() if p.is_file()}))
    if mixed and not tool_test:
        import sys as _sys
        plot_support = Path(__file__).resolve().parents[1] / 'plot'
        if str(plot_support) not in _sys.path:
            _sys.path.insert(0, str(plot_support))
        from experiment_hooks import export_g3_paper
        export_g3_paper(out)
    return out


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--samples', required=True); parser.add_argument('--output', required=True)
    parser.add_argument('--calibration')
    args = parser.parse_args()
    data, cells, identity = load_formal(args.samples)
    calibration = None
    if args.calibration:
        calibration, _, calibration_identity = load_formal(args.calibration, 'unbound-calibration')
        require(calibration_identity['freeze']['common_settings'] == identity['freeze']['common_settings'], 'calibration settings differ')
        identity['calibration'] = calibration_identity
    print(render(data, cells, args.output, identity, calibration))
