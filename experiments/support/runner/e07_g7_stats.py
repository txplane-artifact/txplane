"""G7 uses the common bootstrap; raw steady observations supply tails and throughput."""
from collections import defaultdict
import statistics

from benchmark_stats import quantile
from e05_experiment import require
from e07_g7_contract import MODES, verify_schedule
from e07_stats import paired


def analyze(metadata, samples, *, process_failures=()):
    verify_schedule(metadata)
    paper = metadata['profile'] == 'paper'
    jobs = {j['id']: j for j in metadata['jobs']}
    failed_ids = {f['job_id'] for f in process_failures}
    sample_ids = {s['job']['id'] for s in samples}
    require(len(failed_ids) == len(process_failures) and not failed_ids & sample_ids and
            len(samples) == len(sample_ids) and sample_ids | failed_ids == set(jobs),
            'G7 missing, duplicate or extra sample; no formal block qualification')
    grouped = defaultdict(lambda: defaultdict(dict))
    failures, distributions, comparisons, costs, measurements = list(process_failures), [], [], [], []
    for job in jobs.values():
        grouped[job['scene']][job['mode']]  # Keep entirely failed cells visible.
    for sample in samples:
        job, raw = sample['job'], sample['raw']
        require(job == jobs[job['id']], 'G7 sample schedule changed')
        rows = raw['transactions']
        steady = [r for r in rows if r['role'] == 'measure']
        successful = [r for r in steady if r['receipt']['status'] == 'Committed']
        expected_roles = ['deploy', 'cold'] + ['warmup'] * job['warmup'] + ['measure'] * job['steady']
        complete = (raw['terminal_status'] == 'completed' and
                    [r['role'] for r in rows] == expected_roles and
                    all(r['receipt']['status'] == 'Committed' for r in rows))
        if not complete:
            failures.append(dict(job_id=job['id'], terminal_status=raw['terminal_status'],
                                 completed=len(successful), requested=job['steady']))
        require(all(type(r['service_ns']) is int and r['service_ns'] > 0 for r in rows),
                'G7 invalid service interval')
        require(all(type(raw[k]) is int and raw[k] >= 0 for k in
                ('preparation_ns', 'sequence_ns', 'deferred_cleanup_ns')) and
                raw['full_sequence_ns'] == raw['preparation_ns'] + raw['sequence_ns'] + raw['deferred_cleanup_ns'] > 0,
                'G7 inconsistent complete-sequence clock')
        measurement = raw.get('measurement')
        timer = dict(job_id=job['id'], available=measurement is not None, timer_qualified=False)
        if measurement is not None:
            require(measurement['schema'] == 'txplane.e07.measurement.v1', 'G7 unknown clock contract')
            calibration = measurement['calibration']
            require(calibration['samples'] == 128 and all(len(calibration[k]) == 128 and
                all(type(v) is int and v >= 0 for v in calibration[k])
                for k in ('wall_bracket_ns','thread_cpu_bracket_ns','empty_loop_ns')),
                'G7 incomplete clock calibration')
            require(all(type(r['thread_cpu_ns']) is int and r['thread_cpu_ns'] > 0 for r in rows),
                    'G7 invalid thread CPU interval')
            if steady:
                wall = statistics.median(calibration['wall_bracket_ns']) / min(r['service_ns'] for r in steady)
                cpu = statistics.median(calibration['thread_cpu_bracket_ns']) / min(r['thread_cpu_ns'] for r in steady)
                timer.update(wall_timer_fraction=wall,thread_cpu_timer_fraction=cpu,
                             timer_qualified=max(wall,cpu) <= .1)
        measurements.append(timer)
        grouped[job['scene']][job['mode']][job['block']] = (job, raw, steady, complete)
        successful_sequence = [r for r in rows if r['role'] != 'deploy' and r['receipt']['status'] == 'Committed']
        costs.append(dict(job_id=job['id'], preparation_ns=raw['preparation_ns'],
            sequence_ns=raw['sequence_ns'], deferred_cleanup_ns=raw['deferred_cleanup_ns'],
            full_sequence_ns=raw['full_sequence_ns'], process_memory=raw['process_memory'],
            successful_transactions=len(successful_sequence),
            amortized_ns=(raw['full_sequence_ns'] / len(successful_sequence) if successful_sequence else None),
            full_sequence_successful_tx_per_second=(len(successful_sequence)*1e9/raw['full_sequence_ns'])))
    for scene, variants in grouped.items():
        for mode, blocks in variants.items():
            rows = [r for _, _, steady, _ in blocks.values() for r in steady]
            successful = [r for r in rows if r['receipt']['status'] == 'Committed']
            times = [r['service_ns'] for r in successful]
            block_medians = [statistics.median(r['service_ns'] for r in steady)
                             for _,_,steady,complete in blocks.values() if complete]
            # Include failed attempts in the elapsed service denominator. Do not
            # use median latency inverses or count unfinished transactions.
            elapsed = sum(r['service_ns'] for r in rows)
            distributions.append(dict(scene=scene, mode=mode, successful=len(successful), attempted=len(rows),
                median_ns=statistics.median(times) if times else None,
                block_medians_ns=block_medians,
                block_median_ns=statistics.median(block_medians) if block_medians else None,
                block_estimate=paired(block_medians,paper,expected_blocks=12)
                    if len(block_medians)==metadata['sampling']['blocks'] else None,
                p95_ns=quantile(times, .95) if paper and times else None,
                successful_tx_per_second=len(successful)*1e9/elapsed if elapsed else None,
                throughput_scope='completed steady transactions / elapsed service of steady attempts',
                cold_ns=[r['service_ns'] for _, raw, _, _ in blocks.values() for r in raw['transactions'] if r['role'] == 'cold']))
        for reference in ('F', 'P', 'H'):
            pairs = []
            for block in range(metadata['sampling']['blocks']):
                if block not in variants['T'] or block not in variants[reference]:
                    continue
                _, _, t, t_ok = variants['T'][block]
                _, _, r, r_ok = variants[reference][block]
                if t_ok and r_ok:
                    tm, rm = statistics.median(x['service_ns'] for x in t), statistics.median(x['service_ns'] for x in r)
                    pairs.append(dict(block=block, T_ns=tm, reference_ns=rm,
                                      T_minus_reference_ns=tm-rm, reference_minus_T_ns=rm-tm))
            complete = len(pairs) == metadata['sampling']['blocks']
            comparisons.append(dict(scene=scene, comparison='T-'+reference, pairs=pairs,
                qualification='complete-paired-blocks' if complete else 'resource-or-semantic-failure',
                T_minus_reference_ns=paired([p['T_minus_reference_ns'] for p in pairs], paper,
                    expected_blocks=12) if complete else None,
                reference_minus_T_ns=paired([p['reference_minus_T_ns'] for p in pairs], paper,
                    expected_blocks=12) if complete else None))
    return dict(schema='txplane.e07.g7.statistics.v1', profile=metadata['profile'],
        comparisons=comparisons, distributions=distributions, costs=costs, failures=failures,
        measurements=measurements,timer_qualified=not failures and all(m['timer_qualified'] for m in measurements),
        timer_correction='none; raw clocks retained; maximum bracket fraction 10 percent',
        paper_sampling_complete=paper and not failures, science_pass=False,
        note='Statistics do not grant semantic, resource, clean-regression or paper acceptance; failed pairs remain visible')
