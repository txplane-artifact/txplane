"""Offline selected-case, multi-variant reports for compare_versions.py.

Uses the measured quick-perf validators and frozen source/artifact evidence.
This module never builds, measures, selects favorable samples, or claims a full
panel admission. The canonical comparator remains the only command entry.
"""
import csv
from datetime import datetime, timezone
import hashlib
import html
import importlib.util
import io
import json
from pathlib import Path
import re
import statistics
import sys
import tarfile

METRICS = ('warm_tps', 'warm_ms', 'cold_ms')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n')


def percent(value, baseline):
    return None if baseline == 0 else (value / baseline - 1) * 100


def same_conditions(a, b):
    for key in ('cpu', 'cpu_topology', 'cpu_conditioning', 'repetitions', 'sampling',
                'panel_version', 'vm_pgo'):
        require(a[key] == b[key], 'Different conditions: ' + key)
    require(a['host']['cpu_model'] == b['host']['cpu_model'], 'Different CPU model')
    definitions = []
    for report in (a, b):
        value = dict(report['definitions'])
        expected = ('timed: ' + report['memory_backend'] + '-only, no compiled observers; '
                    'independent workload-measurement diagnostics excluded')
        require(value.pop('build') == expected, 'Unexpected timing/diagnostic build definition')
        definitions.append(value)
    require(definitions[0] == definitions[1], 'Different timing definitions')


def compatible_loop_validator(name, frozen, live, selected_loop):
    """Prove the one registration-only change for already measured old loops.

    The new guard reads the advertised production loops instead of slicing the
    first two. For these exact old loop names both guards are true; all other
    bytes must match. New-loop measurements require the new frozen validator.
    This does not permit changes to metering, business or timing validation.
    """
    if name != 'experiments/support/runner/execution_protocol.py':
        return False
    if selected_loop not in ('reference-with-step', 'reference-with-step-quiet', 'host-bounded-segment'):
        return False
    old = 'require(instrumented or mode in formal_loops(memory_backend)[:2], "production build requires its formal loop")'
    new = 'require(instrumented or mode in capabilities("workload", instrumented=False, memory_backend=memory_backend)["supported_formal_loops"], "production build requires its formal loop")'
    return frozen.count(old) == 1 and frozen.replace(old, new) == live


def inspect(manifest):
    for command_record in manifest['measurement_commands']:
        path = Path(command_record['path'])
        require(sha(path) == command_record['sha256'], 'Measurement supervisor record changed')
        command = read(path)
        require(command['exit_code'] == 0, 'Measurement supervisor failed')
        require(command['source_identity'] == command['source_identity_after'], 'Source changed during command')
        require(datetime.fromisoformat(command['finished_at']) >= datetime.fromisoformat(command['started_at']), 'Invalid command interval')
    root = Path(manifest['source_root']).resolve()
    sys.path[:0] = [str(root / 'scripts'), str(root / 'experiments/support/runner')]
    from t6_scan import encoded
    if (root / 'scripts/performance/quick_perf_compare.py').is_file():
        from performance.quick_perf_compare import case_evidence, driver_command, comparable_request
    else:
        from quick_perf_compare import case_evidence, driver_command, comparable_request
    from workload_protocol import validate_sequence
    spec = importlib.util.spec_from_file_location('variant_quick', root / 'scripts/quick-perf.py')
    quick = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(quick)
    variants = manifest['variants']
    require(len(variants) >= 2 and len({v['id'] for v in variants}) == len(variants), 'Invalid variants')
    require(manifest['baseline'] in {v['id'] for v in variants}, 'Missing baseline')
    wanted = manifest['cases']
    require(wanted and len(set(wanted)) == len(wanted), 'Invalid selected cases')
    reports, data, references, evidence_cache, all_hashes, inputs_by_id = {}, {}, {}, {}, {}, {}

    for variant in variants:
        evidence = Path(variant['evidence']).resolve()
        require(sha(evidence / 'files.json') == variant['evidence_inventory_sha256'], 'Evidence inventory changed')
        if evidence not in evidence_cache:
            inventory = read(evidence / 'files.json')
            for name, record in inventory.items():
                require(sha(evidence / name) == record['sha256'], 'Frozen evidence changed: ' + name)
            state, audit = read(evidence / 'state.json'), read(evidence / 'audit.json')
            source_files, build_inputs = read(evidence / 'source-files.json'), read(evidence / 'build-inputs.json')
            require(audit['status'] == 'PASS', 'Incomplete artifact/source audit')
            require(hashlib.sha256(encoded(build_inputs)).hexdigest() == state['build_source_identity'], 'Build inventory differs')
            require(hashlib.sha256(encoded(source_files)).hexdigest() == state['source_files_sha256'], 'Source inventory differs')
            with tarfile.open(evidence / 'source.tar.gz') as source:
                actual = {m.name: hashlib.sha256(source.extractfile(m).read()).hexdigest() for m in source.getmembers()}
                require(actual == source_files, 'Source tar differs from inventory')
                # This offline report module is not part of measured quick-perf
                # validation. All imported validators must match, except the
                # exact old-loop-equivalent registration patch proved above.
                for name, digest in source_files.items():
                    if name == 'scripts/performance/perf_variant_report.py':
                        continue
                    if name.startswith(('scripts/', 'experiments/support/runner/')) and name.endswith('.py'):
                        require(sha(root / name) == digest or compatible_loop_validator(
                            name, source.extractfile(name).read().decode(), (root / name).read_text(),
                            variant['interpreter_loop']), 'Measured validator changed: ' + name)
                vm = source.extractfile('vm/riscv32_vm/src/core/vm_state.rs').read().decode()
            slots = int(re.search(r'const DATA_TRANSLATION_CACHE_SLOTS: usize = (\d+);', vm)[1])
            require(slots == state['data_translation_cache_slots'], 'Frozen slot count differs')
            evidence_cache[evidence] = state, audit, build_inputs
        state, audit, build_inputs = evidence_cache[evidence]
        require(state['data_translation_cache_slots'] == variant['compiled_data_cache_slots'], 'Declared slot count differs')
        require(state['commit'] == manifest['commit'] and state['status'], 'Source identity is not declared dirty base')
        backend = variant['backend']
        record = audit['records'][backend]
        folder = Path(variant['result_directory']).resolve()
        summary_path = folder / 'summary.json'
        require(summary_path == Path(record['report']).resolve(), 'Measured report path differs')
        require(sha(summary_path) == record['report_sha256'], 'Measured summary changed')
        report = read(summary_path)
        require(report['status'] == 'PASS' and report['static_validation'] == 'full', 'Incomplete measurement')
        require(report['cpu'] == manifest['cpu'] and report['repetitions'] == manifest['repetitions'] == 3, 'CPU/repetition mismatch')
        require(report['memory_backend'] == backend and report['interpreter_loop'] == variant['interpreter_loop'], 'Backend/loop mismatch')
        require(report['vm_pgo'] == {'enabled': False}, 'This comparison requires PGO off')
        require(report['source_commit'] == manifest['commit'] and report['source_status'], 'Report source mismatch')
        require(not report['source_changed_during_measurement'], 'Sources changed during measurement')
        require(report['build_source_identity'] == report['source_identity_after_measurement'] == state['build_source_identity'], 'Build source mismatch')
        require([c['id'] for c in report['cases']] == wanted, 'Selected case list/order differs')
        if reports:
            same_conditions(next(iter(reports.values())), report)
        reports[variant['id']] = report
        inputs_by_id[variant['id']] = build_inputs

        def frozen(path):
            original = Path(path).resolve()
            for old, new in audit['artifact_path_map'].items():
                if original.is_relative_to(Path(old).resolve()):
                    return Path(new) / original.relative_to(Path(old).resolve())
            raise ValueError('No frozen artifact: ' + str(path))

        timing = report['timing_build']
        require(sha(frozen(timing['path'])) == timing['driver_sha256'], 'Frozen timing driver differs')
        data[variant['id']] = {}
        for case in report['cases']:
            case_id = case['id']
            inputs, results, processes = case_evidence(folder, report, case, quick)
            if case_id in references:
                require((inputs, results) == references[case_id], 'Inputs/business/Gas/instructions differ: ' + case_id)
            else:
                references[case_id] = inputs, results
            build = report['builds'][case['batch']]
            bundle = frozen(build['path'])
            diagnostic_driver = build['diagnostic_driver']
            require(sha(frozen(diagnostic_driver['path'])) == diagnostic_driver['driver_sha256'], 'Frozen diagnostic driver differs')
            diagnostic_folder = folder / 'raw' / case_id / 'diagnostic'
            diagnostic, request, command = [read(diagnostic_folder / n) for n in ('sequence.json', 'request.json', 'command.json')]
            argv = driver_command(command, diagnostic_folder, report)
            require(argv[:3] == ['taskset', '--cpu-list', str(report['cpu'])], 'Diagnostic CPU differs')
            require(Path(argv[3]).resolve() == Path(diagnostic_driver['path']).resolve(), 'Diagnostic executable differs')
            require(command['diagnostic'] is True and command['driver_sha256'] == diagnostic_driver['driver_sha256'], 'Diagnostic identity differs')
            _, selected, cell = quick.make_request(case, bundle, build, 0, folder.name, True)
            if manifest.get('sweep'):
                require(cell.get('sweep') == manifest['sweep']['points'].get(case_id),
                        'Sweep axes differ from frozen Guest input: ' + case_id)
            if case['batch'] == 't6':
                from measurement import validate_sequence as validate_t6
                validate_t6(diagnostic, roles=['deploy'] + ['measure'] * quick.CALLS,
                            driver_sha256=diagnostic_driver['driver_sha256'], entry_id=request['entry_id'], request=request)
                quick.verify_t6(cell, diagnostic, selected['expected'], observed=True)
            else:
                validate_sequence(diagnostic, request, diagnostic_driver['driver_sha256'])
                quick.verify_diagnostic(case, selected, cell, diagnostic, read(bundle / 'handoff/manifest.json'))
            require(diagnostic['configuration']['engine']['memory_backend'] == backend, 'Diagnostic backend differs')
            require(diagnostic['configuration']['engine']['interpreter_loop'] == variant['interpreter_loop'], 'Diagnostic loop differs')
            samples = []
            for repetition in range(1, 4):
                raw = folder / 'raw' / case_id / f'repeat-{repetition:02}'
                timed = read(raw / 'sequence.json')
                command = read(raw / 'command.json')
                require(Path(driver_command(command, raw, report)[3]).resolve() == Path(timing['path']).resolve(), 'Timed executable differs')
                require(quick.comparable_business(case, timed) == quick.comparable_business(case, diagnostic), 'Timing/diagnostic outcome differs')
                samples.append(quick.sequence_statistics(timed))
            stats = {metric: {'median': statistics.median(s[metric] for s in samples),
                              'min': min(s[metric] for s in samples), 'max': max(s[metric] for s in samples),
                              'samples': [s[metric] for s in samples]} for metric in METRICS}
            for metric in METRICS:
                require(stats[metric]['median'] == case[metric], 'Median differs from original summary')
                require(stats[metric]['min'] == case[metric + '_min'] and stats[metric]['max'] == case[metric + '_max'], 'Range differs')
            data[variant['id']][case_id] = {'metrics': stats, 'warm_instructions': case['warm_instructions'], 'warm_gas': case['warm_gas'], 'processes': processes}
        for path in sorted((folder / 'raw').rglob('*')):
            if path.is_file():
                all_hashes[str(path)] = sha(path)
        all_hashes[str(summary_path)] = sha(summary_path)
        variant['source_identity'] = state['build_source_identity']
        variant['timing_driver_sha256'] = timing['driver_sha256']

    baseline_inputs = inputs_by_id[manifest['baseline']]
    for variant in variants:
        actual = inputs_by_id[variant['id']]
        changed = sorted(k for k in baseline_inputs.keys() | actual.keys() if baseline_inputs.get(k) != actual.get(k))
        require(changed == variant['expected_changed_build_inputs'], 'Unexpected source delta: ' + str(changed))
    for variant in variants:
        for case in wanted:
            data[variant['id']][case]['relative_to'] = {
                ref['id']: {metric: percent(data[variant['id']][case]['metrics'][metric]['median'],
                                          data[ref['id']][case]['metrics'][metric]['median']) for metric in METRICS}
                for ref in variants}
    return {'schema': 'txplane.selected-variant-comparison.v1', 'status': 'VALIDATED',
            'created_at': datetime.now(timezone.utc).isoformat(), 'manifest': manifest,
            'conditions': {k: next(iter(reports.values()))[k] for k in ('cpu', 'cpu_topology', 'cpu_conditioning', 'sampling', 'repetitions', 'vm_pgo')},
            'data': data, 'raw_hashes': all_hashes,
            'limitations': ['Selected cases only; no full-panel performance admission.',
                            'Serial three-round medians; min/max are not confidence intervals.',
                            'Interpreter loops are explicitly selected per variant; results include the complete execution path, not isolated MMU hardware cost.',
                            'No hardware TLB or software translation miss counters were measured.']}


def analyze_sweep(result):
    manifest, data = result['manifest'], result['data']
    spec = manifest['sweep']
    left, right = spec['baseline'], spec['candidate']
    require(left == manifest['baseline'] and {left, right} == {v['id'] for v in manifest['variants']},
            'Sweep requires exactly its declared two variants')
    require(set(spec['points']) == set(manifest['cases']), 'Sweep point metadata differs')
    rows = []
    coordinates = set()
    for case in manifest['cases']:
        point = spec['points'][case]
        a, n = point['assets'], point['reuse_count']
        require((a, n) not in coordinates, 'Duplicate sweep coordinate')
        coordinates.add((a, n))
        s = data[left][case]['metrics']['warm_tps']
        h = data[right][case]['metrics']['warm_tps']
        low, high = h['min'] / s['max'], h['max'] / s['min']
        rows.append({'case': case, **point, 'ratio': h['median'] / s['median'],
                     'ratio_low': low, 'ratio_high': high,
                     'range_result': 'Host' if low > 1 else ('Soft' if high < 1 else 'Overlap')})
    assets = sorted({r['assets'] for r in rows})
    persistent = []
    for a in assets:
        cells = sorted((r for r in rows if r['assets'] == a), key=lambda r:r['reuse_count'])
        for i in range(len(cells)-1):
            if all(r['range_result'] == 'Host' for r in cells[i:]):
                persistent.append({'assets':a, 'first_tested_reuse':cells[i]['reuse_count'],
                                   'tested_reuses':[r['reuse_count'] for r in cells[i:]],
                                   'minimum_ratio_envelope':min(r['ratio_low'] for r in cells[i:])})
                break
    if spec.get('presentation') == 'growth-lines':
        crossings = []
        for a in assets:
            cells = sorted((r for r in rows if r['assets']==a), key=lambda r:r['reuse_count'])
            brackets = [{'left_reuse': x['reuse_count'], 'right_reuse': y['reuse_count'],
                         'left_ratio':x['ratio'], 'right_ratio':y['ratio']}
                        for x,y in zip(cells,cells[1:]) if x['ratio'] < 1 <= y['ratio']]
            first = next((r['reuse_count'] for r in cells if r['range_result']=='Host'),None)
            suffix = next((p for p in persistent if p['assets']==a),None)
            crossings.append({'assets':a, 'median_crossing_brackets':brackets,
                              'first_observed_nonoverlap_host':first,
                              'persistent_from':suffix['first_tested_reuse'] if suffix else None,
                              'tested_reuses':[r['reuse_count'] for r in cells]})
        return {'rows':rows, 'persistent_host_at_tested_reuses':persistent, 'crossings':crossings,
                'confirmed_grid_regions':[], 'equal_read_controls':[],
                'envelope_definition':'[Host min / Soft max, Host max / Soft min]; not a confidence interval',
                'scope':'Crossover brackets connect adjacent measured medians. Persistent means every later MEASURED point wins, with at least two points; no extrapolation.'}
    # Confirm only fully sampled rectangles in the declared main grid. No
    # interpolation, significance claim or extrapolation into grey cells.
    grid_reuses = spec['grid_reuses']
    grid_assets = spec['grid_assets']
    lookup = {(r['assets'], r['reuse_count']):r for r in rows}
    require(all((a,n) in lookup for a in grid_assets for n in grid_reuses), 'Incomplete main grid')
    regions = []
    for i, a in enumerate(grid_assets[:-1]):
        for j, n in enumerate(grid_reuses[:-1]):
            cells = [lookup[(aa,nn)] for aa in grid_assets[i:] for nn in grid_reuses[j:]]
            if all(c['range_result'] == 'Host' for c in cells):
                regions.append({'assets_from':a, 'reuse_from':n, 'tested_assets':grid_assets[i:],
                                'tested_reuses':grid_reuses[j:], 'points':len(cells),
                                'minimum_ratio_envelope':min(c['ratio_low'] for c in cells)})
    regions = [r for r in regions if not any(q != r and q['assets_from'] <= r['assets_from']
                and q['reuse_from'] <= r['reuse_from'] for q in regions)]
    controls = sorted((r for r in rows if r['valuation_reads'] == spec['equal_reads']), key=lambda r:r['assets'])
    require([r['assets'] for r in controls] == grid_assets, 'Missing equal-read controls')
    return {'rows':rows, 'persistent_host_at_tested_reuses':persistent, 'confirmed_grid_regions':regions,
            'equal_read_controls':controls, 'envelope_definition':'[Host min / Soft max, Host max / Soft min]; not a confidence interval',
            'scope':'Observed points only. Equal reads do not imply equal instruction counts across shapes.'}


def render_growth_lines(result, output):
    """Generic two-variant growth curves with observed crossover brackets."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    m, analysis, data = result['manifest'], result['sweep_analysis'], result['data']
    spec=m['sweep']; left,right=spec['baseline'],spec['candidate']
    assets=sorted({r['assets'] for r in analysis['rows']})
    require(len(assets)==4, 'Growth-line layout expects four declared working-set curves')
    labels={v['id']:v['label'] for v in m['variants']}
    charts={}
    subtitle=f"Both: {m['commit'][:12]} + dirty {m['variants'][0]['source_identity'][:12]} | CPU {m['cpu']} | PGO off | calls 4-8 / 8 | 3 rounds: median + min/max"
    for ratio_plot,name in ((False,'tps-comparison'),(True,'host-advantage')):
        fig,axes=plt.subplots(2,2,figsize=(22,17))
        fig.subplots_adjust(top=.83,bottom=.24,left=.065,right=.97,wspace=.23,hspace=.95)
        fig.suptitle(spec['scenario_title'],fontsize=21,fontweight='bold',y=.975)
        fig.text(.5,.944,subtitle,ha='center',fontsize=11)
        fig.text(.5,.919,('    |    '.join(f"{v['label']}: {v['interpreter_loop']}" for v in m['variants'])),ha='center',fontsize=12)
        fig.text(.5,.894,'Simulated feed: 32 assets x 1,024 historical prices. Each candidate has a distinct caller-supplied allocation, total weight = 10,000 bp.',ha='center',fontsize=11)
        fig.text(.5,.869,'Batch selects the lowest historical percentage drawdown under the limit. Feed construction and input validation are timed.',ha='center',fontsize=11)
        for a,ax in zip(assets,axes.flat):
            rows=sorted((r for r in analysis['rows'] if r['assets']==a),key=lambda r:r['reuse_count'])
            x=[r['reuse_count'] for r in rows]
            cross=next(c for c in analysis['crossings'] if c['assets']==a)
            if ratio_plot:
                ax.errorbar(x,[r['ratio'] for r in rows],
                    yerr=[[r['ratio']-r['ratio_low'] for r in rows],[r['ratio_high']-r['ratio'] for r in rows]],
                    marker='o',color='#117C6F',capsize=4,label='Host / Soft TPS')
                ax.axhline(1,color='#555',ls='--',label='Equal TPS')
                ax.set_ylabel('Host / Soft (> 1 favors Host)')
            else:
                for variant,color in ((left,'#346CA0'),(right,'#DC7D20')):
                    values=[data[variant][r['case']]['metrics']['warm_tps'] for r in rows]
                    ax.errorbar(x,[v['median'] for v in values],
                        yerr=[[v['median']-v['min'] for v in values],[v['max']-v['median'] for v in values]],
                        marker='o',capsize=4,color=color,label=labels[variant])
                ax.set_ylabel('Complete-batch TPS (higher is better)')
            # Mark an observed interval, not a claimed fractional threshold.
            for bracket in cross['median_crossing_brackets']:
                lo,hi=bracket['left_reuse'],bracket['right_reuse']
                ax.axvspan(lo,hi,color='#AAB4C0',alpha=.20)
                ax.text((lo*hi)**.5,.98,f'Crossing between {lo} and {hi}',transform=ax.get_xaxis_transform(),
                        ha='center',va='top',fontsize=9,bbox=dict(facecolor='white',alpha=.8,edgecolor='none'))
            start=cross['persistent_from']
            if start is not None:
                ax.axvline(start,color='#158145',ls=':',lw=2)
                ax.axvspan(start,x[-1],color='#46A66C',alpha=.10)
                note=f'Host wins all later tested points: R >= {start}'
            elif cross['first_observed_nonoverlap_host'] is not None:
                note=f"First range-separated Host win: R={cross['first_observed_nonoverlap_host']}; no sustained suffix"
            else:
                note='No range-separated Host win in this tested range'
            ax.set_title(f'{a} active assets / price pages\n{note}',fontsize=12,pad=10)
            ax.set_xscale('log',base=2);ax.set_xticks(x,[str(v) for v in x]);ax.set_xlim(.85*x[0],1.16*x[-1])
            ax.set_xlabel('Distinct candidate allocations per snapshot (R)')
            ax.grid(alpha=.22);ax.spines[['top','right']].set_visible(False);ax.margins(y=.19)
            ax.legend(loc='best',fontsize=9)
            cells=[['R',*[str(v) for v in x]],
                   ['Soft TPS',*[f"{data[left][r['case']]['metrics']['warm_tps']['median']:.2f}" for r in rows]],
                   ['Host TPS',*[f"{data[right][r['case']]['metrics']['warm_tps']['median']:.2f}" for r in rows]],
                   ['Host change',*[f"{(r['ratio']-1)*100:+.2f}%" for r in rows]],
                   ['Sample ranges',*[{'Host':'Host wins','Soft':'Soft wins','Overlap':'Overlap'}[r['range_result']] for r in rows]]]
            table=ax.table(cellText=cells,cellLoc='center',colWidths=[.16]+[.84/len(rows)]*len(rows),bbox=[0,-.64,1,.40])
            table.auto_set_font_size(False);table.set_fontsize(8.5)
            for (i,j),cell in table.get_celld().items():
                cell.set_edgecolor('#D9DFE6')
                if i==0 or j==0:cell.set_facecolor('#EFF3F7')
        fig.text(.05,.078,'Gray band: adjacent measured medians cross. Green line: start of a suffix with at least two measured Host wins; green area connects those points only.',fontsize=11)
        fig.text(.05,.055,'Host wins = Host minimum TPS > Soft maximum TPS across the three rounds. Error bars are sample ranges; ratio bars are [Hmin/Smax, Hmax/Smin].',fontsize=11)
        fig.text(.05,.032,'More candidates means more work per transaction: absolute TPS can fall while Host gains relative advantage. These data do not prove unlimited future dominance.',fontsize=11)
        fig.text(.05,.009,'Business scenario: vault pre-trade allocation screening. Fixture prices are simulated; this is not live market data, trade settlement, or isolated MMU cost.',fontsize=11)
        for ext in ('png','svg'):
            path=output/(name+'.'+ext);fig.savefig(path,dpi=150);charts[path.name]=sha(path)
        plt.close(fig)
    write(output/'sweep-analysis.json',analysis)
    write(output/'plot-labels.json',analysis['rows'])
    return charts


def render_sweep(result, output):
    if result["manifest"]["sweep"].get("presentation") == "growth-lines":
        return render_growth_lines(result, output)
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import numpy as np
    from matplotlib.colors import LinearSegmentedColormap, TwoSlopeNorm
    m, analysis, data = result['manifest'], result['sweep_analysis'], result['data']
    spec = m['sweep']; left, right = spec['baseline'], spec['candidate']
    labels = {v['id']:v['label'] for v in m['variants']}
    colors = {left:'#4C78A8', right:'#E78A25'}
    charts = {}
    subtitle = f"{m['commit'][:12]} + dirty {m['variants'][0]['source_identity'][:12]} | CPU {m['cpu']} | PGO off | service calls 4-8/8 | 3 rounds, median and min/max"
    def save(fig, name):
        for ext in ('png','svg'):
            path=output/(name+'.'+ext);fig.savefig(path,dpi=150);charts[path.name]=sha(path)
        plt.close(fig)
    focus = sorted((r for r in analysis['rows'] if r['assets'] == spec['focus_assets']),key=lambda r:r['reuse_count'])
    require(len(focus) >= 3, 'Insufficient focus-curve points')
    fig, axes = plt.subplots(2,2,figsize=(19,13))
    fig.subplots_adjust(top=.83,bottom=.23,left=.07,right=.97,hspace=1.0,wspace=.25)
    fig.suptitle('Portfolio-risk snapshot reuse and active-page crossover',fontsize=18,fontweight='bold',y=.98)
    fig.text(.5,.938,subtitle,ha='center',fontsize=11)
    fig.text(.5,.904,'Both use segments + decoded instructions. Soft data translation: 4 read / 4 write slots.',ha='center',fontsize=11)
    fig.text(.5,.874,'Every transaction initializes the same 128 KiB / 32-asset snapshot; active assets select the read working set.',ha='center',fontsize=10)
    def curves(ax, rows, xfield, metric, per_portfolio=False):
        x=[r[xfield] for r in rows]
        for variant in (left,right):
            values=[data[variant][r['case']]['metrics'][metric] for r in rows]
            scale=[r['reuse_count'] if per_portfolio else 1 for r in rows]
            y=[v['median']/s for v,s in zip(values,scale)]
            low=[v['min']/s for v,s in zip(values,scale)];high=[v['max']/s for v,s in zip(values,scale)]
            ax.errorbar(x,y,yerr=[[yy-ll for yy,ll in zip(y,low)],[hh-yy for hh,yy in zip(high,y)]],
                        marker='o',capsize=3,color=colors[variant],label=labels[variant])
        ax.set_xscale('log',base=2);ax.set_xticks(x,[str(v) for v in x]);ax.grid(alpha=.2)
        ax.spines[['top','right']].set_visible(False)
    def numbers(ax, rows, xfield, metric, per_portfolio=False):
        values = {}
        for variant in (left, right):
            values[variant] = [data[variant][r['case']]['metrics'][metric]['median'] /
                               (r['reuse_count'] if per_portfolio else 1) for r in rows]
        unit = 'TPS' if metric == 'warm_tps' else 'ms / evaluation'
        precision = 2 if metric == 'warm_tps' else 3
        cells = [['', *[str(r[xfield]) for r in rows]],
                 ['Soft ' + unit, *[f'{v:.{precision}f}' for v in values[left]]],
                 ['Host ' + unit, *[f'{v:.{precision}f}' for v in values[right]]],
                 ['Host vs Soft', *[f'{percent(h,s):+.2f}%' for s,h in zip(values[left],values[right])]]]
        table = ax.table(cellText=cells, cellLoc='center',
                         colWidths=[.23] + [.77/len(rows)]*len(rows), bbox=[0,-.60,1,.34])
        table.auto_set_font_size(False); table.set_fontsize(9)
        for (i,j), cell in table.get_celld().items():
            cell.set_edgecolor('#dddddd')
            if i == 0 or j == 0: cell.set_facecolor('#f2f4f6')
    ax=axes[0,0];curves(ax,focus,'reuse_count','warm_tps');numbers(ax,focus,'reuse_count','warm_tps')
    ax.set_title(f"{spec['focus_assets']} active assets: complete-batch TPS");ax.set_xlabel('Risk evaluations per snapshot (R)');ax.set_ylabel('TPS (higher is better)');ax.legend(fontsize=9)
    ax=axes[0,1];x=[r['reuse_count'] for r in focus];y=[r['ratio'] for r in focus]
    ax.errorbar(x,y,yerr=[[r['ratio']-r['ratio_low'] for r in focus],[r['ratio_high']-r['ratio'] for r in focus]],marker='o',capsize=4,color='#16856A')
    ax.axhline(1,color='#555555',linestyle='--');ax.set_xscale('log',base=2);ax.set_xticks(x,[str(v) for v in x]);ax.grid(alpha=.2)
    ax.set_title(f"{spec['focus_assets']} active assets: Host / Soft throughput");ax.set_xlabel('Risk evaluations per snapshot (R)');ax.set_ylabel('Ratio (>1 favors Host)')
    ax.margins(y=.25)
    for r in focus:
        above = r['ratio'] >= 1
        ax.annotate(f"{r['ratio']:.3f}x\n{(r['ratio']-1)*100:+.2f}%",
                    (r['reuse_count'],r['ratio_high'] if above else r['ratio_low']),
                    xytext=(0,6 if above else -6),textcoords='offset points',
                    ha='center',va='bottom' if above else 'top',fontsize=9)
    controls=analysis['equal_read_controls'];ax=axes[1,0];curves(ax,controls,'assets','warm_tps');numbers(ax,controls,'assets','warm_tps')
    ax.set_title(f"Equal data reads: {spec['equal_reads']:,} per transaction");ax.set_xlabel('Active assets/pages (evaluation count varies)');ax.set_ylabel('TPS (higher is better)')
    ax.set_xticks([r['assets'] for r in controls],[f"{r['assets']}\nR={r['reuse_count']}" for r in controls]);ax.legend(fontsize=9)
    ax=axes[1,1];curves(ax,focus,'reuse_count','warm_ms',True);numbers(ax,focus,'reuse_count','warm_ms',True)
    ax.set_title('Average service cost per risk evaluation (includes setup)');ax.set_xlabel('Risk evaluations per snapshot (R)');ax.set_ylabel('ms / evaluation (lower is better)');ax.legend(fontsize=9)
    fig.text(.025,.055,'TPS counts a whole batch: more evaluations can lower TPS while improving the Host/Soft ratio. Lines connect measured points only.',fontsize=10)
    fig.text(.025,.033,'Equal-read controls fix snapshot writes and price reads; they do not fix the mix/count of other Guest instructions. All raw counts are retained.',fontsize=9)
    fig.text(.025,.011,'Error bars: observed min/max; ratio bars: [Hmin/Smax, Hmax/Smin]. These are sample envelopes, not confidence intervals.',fontsize=9)
    save(fig,'tps-comparison')
    assets=sorted({r['assets'] for r in analysis['rows']});reuses=sorted({r['reuse_count'] for r in analysis['rows']})
    values=np.full((len(assets),len(reuses)),np.nan)
    for r in analysis['rows']:values[assets.index(r['assets']),reuses.index(r['reuse_count'])]=r['ratio']
    span=max(.1,float(np.nanmax(abs(values-1))))
    cmap=LinearSegmentedColormap.from_list('mmu_ratio',['#4C78A8','#FAFAFA','#ED932E']);cmap.set_bad('#dddddd')
    fig,ax=plt.subplots(figsize=(18,10));fig.subplots_adjust(left=.08,right=.94,top=.80,bottom=.20)
    img=ax.imshow(np.ma.masked_invalid(values),origin='lower',aspect='auto',cmap=cmap,norm=TwoSlopeNorm(vmin=1-span,vcenter=1,vmax=1+span))
    for r in analysis['rows']:
        flag={'Host':'H','Soft':'S','Overlap':'~'}[r['range_result']]
        soft = data[left][r['case']]['metrics']['warm_tps']['median']
        host = data[right][r['case']]['metrics']['warm_tps']['median']
        label = f"Soft {soft:.2f} TPS\nHost {host:.2f} TPS\n{(r['ratio']-1)*100:+.2f}% | {r['ratio']:.3f}x\n{flag}"
        ax.text(reuses.index(r['reuse_count']),assets.index(r['assets']),label,ha='center',va='center',fontsize=10)
    for i in range(len(assets)):
        for j in range(len(reuses)):
            if np.isnan(values[i,j]):ax.text(j,i,'not tested',ha='center',va='center',fontsize=9,color='#666666')
    ax.set_xticks(range(len(reuses)),[str(v) for v in reuses]);ax.set_yticks(range(len(assets)),[str(v) for v in assets]);ax.set_xlabel('Risk evaluations served per snapshot (R)',fontsize=12);ax.set_ylabel('Active assets / interleaved 4 KiB pages',fontsize=12)
    fig.colorbar(img,ax=ax,fraction=.025,pad=.03,label='Host TPS / Soft TPS')
    fig.suptitle('Where Host exceeds segmented + decoded-cache Software MMU',fontsize=17,fontweight='bold',y=.97)
    fig.text(.5,.923,subtitle,ha='center',fontsize=11)
    fig.text(.5,.874,'TPS: higher is better. Change = (Host / Soft - 1) x 100%. Orange: Host faster. Blue: Soft faster. Gray: unmeasured.',ha='center',fontsize=10)
    fig.text(.10,.13,'H: every observed Host TPS exceeds every Soft TPS. S: the reverse. ~: sample ranges overlap.',fontsize=11)
    fig.text(.10,.09,'Snapshot construction fixed at 32 pages / 32,768 writes. Each valuation reads 1,024 prices per active asset.',fontsize=10)
    fig.text(.10,.05,'H/S applies only to these measured inputs and sample ranges; it is not a significance test or a claim about unmeasured sizes.',fontsize=10)
    save(fig,'host-advantage')
    write(output/'sweep-analysis.json',analysis)
    write(output/'plot-labels.json',[{'case':r['case'],'ratio':r['ratio'],'low':r['ratio_low'],'high':r['ratio_high'],'range_result':r['range_result']} for r in analysis['rows']])
    return charts


def render(result, output):
    if result["manifest"].get("sweep"):
        return render_sweep(result, output)
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    m, data = result['manifest'], result['data']
    variants, cases = m['variants'], m['cases']
    labels, charts = [], {}
    colors = ['#4C78A8', '#F28E2B', '#2E9D75', '#B279A2']
    for metric, name, title, unit in [('warm_tps', 'tps-comparison', 'Warm throughput (higher is better)', 'TPS'),
                                      ('warm_ms', 'warm-ms-comparison', 'Warm service time (lower is better)', 'ms')]:
        fig, axes = plt.subplots(len(cases), 1, figsize=(12.5, 3.0 * len(cases) + 2.0), squeeze=False)
        fig.subplots_adjust(left=.19, right=.97, top=.83, bottom=.16, hspace=.52)
        fig.suptitle(title, fontsize=17, fontweight='bold', y=.97)
        fig.text(.5, .918, f"{m['commit'][:12]} + dirty sources | CPU {m['cpu']} | PGO off | release | 3 rounds, median [min, max]", ha='center', fontsize=10)
        fig.text(.5, .884, 'Calls 1 cold; 2-3 warmup; 4-8 scored. TPS includes service-window gaps; initialization is included.', ha='center', fontsize=9)
        texts = []
        for row, case in enumerate(cases):
            ax = axes[row, 0]
            maximum = max(data[v['id']][case]['metrics'][metric]['max'] for v in variants)
            ax.set_xlim(0, maximum * 1.65)
            for index, v in enumerate(variants):
                values = data[v['id']][case]['metrics'][metric]
                median, low, high = values['median'], values['min'], values['max']
                ax.barh(index, median, height=.55, color=colors[index % len(colors)],
                        xerr=[[median-low], [high-median]], error_kw={'capsize': 4, 'linewidth': 1.3, 'ecolor': '#333333'})
                delta = data[v['id']][case]['relative_to'][m['baseline']][metric]
                suffix = 'baseline' if v['id'] == m['baseline'] else ('N/A' if delta is None else f"{delta:+.2f}% vs {m.get('baseline_short_label', m['baseline'])}")
                text = f'{median:.2f} {unit}  ({suffix})'
                artist = ax.text(high + maximum*.025, index, text, va='center', fontsize=10)
                texts.append(artist)
                labels.append({'metric':metric, 'case':case, 'variant':v['id'], 'median':median, 'min':low, 'max':high, 'percent_vs_baseline':delta, 'text':text})
            ax.set_yticks(range(len(variants)), [v['label'] for v in variants], fontsize=10)
            ax.invert_yaxis(); ax.set_title(m.get('case_labels', {}).get(case, case), loc='left', fontsize=12, pad=12)
            ax.set_xlabel(unit); ax.grid(axis='x', alpha=.18); ax.set_axisbelow(True)
            ax.spines[['top','right','left']].set_visible(False)
        identity = '\n'.join(v['label'] + ': dirty ' + v['source_identity'][:12] + ' | ' + v['interpreter_loop'] for v in variants)
        fig.text(.025, .095, identity, fontsize=8, va='top')
        fig.text(.025, .015, 'Sequential engineering comparison; error bars show observed min/max, not confidence intervals.', fontsize=8, color='#444444')
        fig.canvas.draw(); renderer=fig.canvas.get_renderer(); frame=fig.bbox
        for artist in texts:
            box=artist.get_window_extent(renderer)
            require(box.x0>=frame.x0 and box.x1<=frame.x1 and box.y0>=frame.y0 and box.y1<=frame.y1, 'Clipped numeric label')
        for extension in ('png','svg'):
            path=output/(name+'.'+extension);fig.savefig(path,dpi=160);charts[path.name]=sha(path)
        plt.close(fig)
    write(output/'plot-labels.json',labels)
    return charts


def run(manifest_path, output, cpu, repetitions):
    manifest_path, output = Path(manifest_path), Path(output)
    manifest = read(manifest_path)
    require(manifest['schema'] == 'txplane.selected-variant-plan.v1', 'Unknown variant plan')
    require(manifest['status'] == 'MEASUREMENTS_COMPLETED_PENDING_AUDIT', 'Measurements incomplete')
    require(manifest['cpu'] == cpu and manifest['repetitions'] == repetitions == 3, 'CLI conditions differ')
    require(not output.exists(), 'Refusing to overwrite report')
    result=inspect(manifest)
    if manifest.get('sweep'):
        result['sweep_analysis']=analyze_sweep(result)
    result['manifest_sha256']=sha(manifest_path)
    output.mkdir(parents=True)
    write(output/'comparison.json',result)
    charts=render(result,output)
    rows=[]
    for case in manifest['cases']:
        for variant in manifest['variants']:
            cell=result['data'][variant['id']][case]
            for metric in METRICS:
                stats=cell['metrics'][metric]
                rows.append({'case':case,'variant':variant['id'],'metric':metric,**{k:stats[k] for k in ('median','min','max')},
                             'percent_vs_baseline':cell['relative_to'][manifest['baseline']][metric],
                             **{f'round_{i+1}':value for i,value in enumerate(stats['samples'])}})
    with (output/'comparison.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    columns=['Case']+[v['label']+' TPS [min, max]' for v in manifest['variants']]
    table=['| '+' | '.join(columns)+' |','| '+' | '.join(['---']*len(columns))+' |']
    for case in manifest['cases']:
        values=[case]
        for v in manifest['variants']:
            s=result['data'][v['id']][case]['metrics']['warm_tps'];values.append(f"{s['median']:.4f} [{s['min']:.4f}, {s['max']:.4f}]")
        table.append('| '+' | '.join(values)+' |')
    summary='\n'.join(table)+'\n\n'+'\n'.join(result['limitations'])+'\n'
    (output/'summary.md').write_text(summary)
    document='<html><meta charset="utf-8"><title>MMU translation-cache comparison</title><style>body{font:16px system-ui;max-width:1200px;margin:30px auto;padding:20px}img{width:100%}pre{white-space:pre-wrap}</style><body><h1>Selected MMU configuration comparison</h1><p>Fresh measurements; three-round medians and full min/max. Each transaction includes initialization and the complete batch.</p><img src="tps-comparison.png"><img src="warm-ms-comparison.png"><pre>'+html.escape(summary)+'</pre><p><a href="comparison.csv">All samples and differences (CSV)</a> · <a href="comparison.json">Verified data and evidence (JSON)</a></p></body></html>'
    if manifest.get('sweep'):
        document=document.replace('warm-ms-comparison.png','host-advantage.png').replace('MMU translation-cache comparison','MMU workload crossover').replace('Selected MMU configuration comparison','Portfolio-risk crossover: segmented Soft vs Host')
        document = document.replace('</body>', '<h2>Confirmed regions at measured points</h2><pre>'+html.escape(json.dumps({k:v for k,v in result['sweep_analysis'].items() if k != 'rows'},indent=2))+'</pre></body>')
    (output/'analysis.html').write_text(document)
    completion={'status':'DATA_VALIDATED_PENDING_VISUAL_REVIEW','comparison_sha256':sha(output/'comparison.json'),'charts':charts,
                'files':{p.name:sha(p) for p in output.iterdir() if p.is_file()},'manifest_sha256':sha(manifest_path),'performance_admission':False}
    write(output/'completion.json',completion)
    return completion


def review(output, reviewer):
    output=Path(output);completion=read(output/'completion.json')
    require(reviewer.strip(), 'Missing reviewer')
    for name,digest in completion['files'].items():
        require(sha(output/name)==digest, 'Report changed before visual review: '+name)
    result={'status':'VISUALLY_REVIEWED','reviewer':reviewer,'reviewed_at':datetime.now(timezone.utc).isoformat(),
            'comparison_sha256':completion['comparison_sha256'],'charts':completion['charts'],
            'scope':'Opened both current PNGs; verified labels, bounds and error bars. Not full-panel admission.'}
    write(output/'visual-review.json',result)
    completion['status']='VISUALLY_REVIEWED'
    completion['visual_review_sha256']=sha(output/'visual-review.json')
    write(output/'completion.json',completion)
    return result
