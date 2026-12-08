"""Bounded per-run E06 ledgers, reduced in the original sample order.

The serial acceptance path remains the reference implementation. Reducers must
preserve its sets, counters, failure predicates and floating-point sum order.
No partial-run PASS is used to decide a campaign's scientific admission.
"""
from collections import Counter, defaultdict
from pathlib import Path

from t6_scan import encoded, read, sha


def statistics(parts, identities):
    from e06_acceptance import _sample_statistics
    result = _sample_statistics([])
    for name in ('counts', 'by_status', 'by_lifecycle_phase', 'measured_samples_by_sequence'):
        counts = Counter()
        for part in parts:
            counts.update(part[name])
        result[name] = dict(sorted(counts.items()))
    result['independent_process_sequences'] = len({s['sequence']['process_instance_id'] for s in identities} - {None})
    result['max_measured_samples_per_sequence'] = max(result['measured_samples_by_sequence'].values(), default=0)
    return result


def lifecycle(parts):
    from lifecycle_cost import summarize
    return summarize([record for part in parts for record in part['records']])


def failures(parts):
    groups = defaultdict(list)
    for part in parts:
        for row in part['rows']:
            groups[row['comparison']].append(row)
    rows = []
    required = {'success', 'early-reject', 'late-reject', 'deep-oog'}
    for comparison, population in sorted(groups.items(), key=str):
        arms = defaultdict(set)
        for row in population:
            for arm, classes in row['outcomes_by_arm'].items():
                arms[arm].update(classes)
        observed = [failure for row in population for failure in row['failures']]
        passed = (len(arms) == 2 and all(required <= classes for classes in arms.values()) and bool(observed)
                  and all(row['rollback_observed'] and row['recovery_observed'] and
                          row['same_operation_retry_observed'] for row in observed))
        rows.append({'run_ids': sorted({run for row in population for run in row['run_ids']}),
                     'comparison': comparison, 'status': 'PASS' if passed else 'NOT_ADMITTED',
                     'outcomes_by_arm': {arm: sorted(classes) for arm, classes in sorted(arms.items())},
                     'failures': observed})
    missing = sorted({'direct-copy', 'ipc-copy', 'cold-rebuild'} - set(groups))
    return {'status': 'PASS' if rows and not missing and all(row['status'] == 'PASS' for row in rows)
            else 'NOT_ADMITTED', 'missing_comparisons': missing, 'rows': rows}


def unit(path, samples):
    from e06_acceptance import ReferencedSample, _sample_statistics, _outcome_classes
    from lifecycle_cost import analyze as lifecycle_analyze
    from e06_admission import failure_check
    from e06_diagnostics import host_path
    path = Path(path)
    cache_key, cache_value = None, None
    inspected, host_observed = set(), False

    def diagnostic(payload, digest):
        nonlocal cache_key, cache_value, host_observed
        key = (payload, digest)
        if cache_key != key:
            # Release the old expanded diagnostic before decoding the next one.
            cache_key, cache_value = None, None
            cache_value = ReferencedSample.payload(payload, digest)
            cache_key = key
        if payload not in inspected:
            if not host_observed and isinstance(cache_value.get('e06_host_path'), dict):
                host_observed = bool(host_path(cache_value)['cases'])
            inspected.add(payload)
        return cache_value

    class Sample(dict):
        def get(self, key, default=None):
            if key == '_diagnostic_sequence' and source.diagnostic:
                return diagnostic(*source.diagnostic)
            return super().get(key, default)

    identities, stats, ledgers, failure_parts = [], [], [], []
    for source in samples:
        sample = Sample(source.fields)
        sample['sequence'] = source['sequence']
        sequence = sample['sequence']
        identities.append({'_source_run_index': sample.get('_source_run_index', 0), 'probe': sample['probe'],
                           'sequence': {key: sequence.get(key) for key in ('cell_id', 'seed', 'repetition', 'process_instance_id')}})
        stats.append(_sample_statistics([sample]))
        ledgers.append(lifecycle_analyze([sample]))
        failure_parts.append(failure_check([sample], _outcome_classes))
        del sample, sequence
    # Include diagnostics not paired to timed sequences (e.g. W-T6-SCAN).
    checksums = read(path / 'checksums.json')['files']
    for attempt in sorted(path.joinpath('raw').glob('*/attempt.json')):
        if host_observed:
            break
        payload = attempt.parent / 'sequence.json'
        if payload not in inspected and read(attempt).get('probe') == 'diagnostic':
            diagnostic(payload, checksums[str(payload.relative_to(path))])
    return {'identities': identities, 'statistics': statistics(stats, identities),
            'lifecycle': lifecycle(ledgers), 'failure-matrix': failures(failure_parts), 'host-path': host_observed}


def analyze(run, samples, run_paths, comparisons, matrix_path, executor):
    from e06_acceptance import _coverage, _pack_sample
    from e06_processing import memory_estimate, fingerprint, require_unchanged
    matrix_inputs = [str(matrix_path)]
    matrix_before = fingerprint(matrix_inputs)
    grouped = defaultdict(list)
    for sample in samples:
        grouped[sample.get('_source_run_index', 0)].append(sample)
    jobs = [{'id': f'{index:03}:{Path(path).name}',
             'arguments': {'index': index, 'path': str(path),
                           'samples_sha256': sha(encoded([_pack_sample(item) for item in grouped[index]]))},
             'inputs': [str(path)], 'memory_bytes': memory_estimate(path)}
            for index, path in enumerate(run_paths)]
    parts = executor.map('evidence-analysis', jobs, lambda arg: unit(arg['path'], grouped[arg['index']]))
    identities = [sample for part in parts for sample in part['identities']]
    result = {'coverage': _coverage(run, identities, matrix_path, run_paths=run_paths, comparisons=comparisons),
            'statistics': statistics([part['statistics'] for part in parts], identities),
            'lifecycle': lifecycle([part['lifecycle'] for part in parts]),
            'host-path': any(part['host-path'] for part in parts),
            'failure-matrix': failures([part['failure-matrix'] for part in parts])}
    require_unchanged(matrix_inputs, matrix_before, 'evidence analysis formal matrix')
    return result
