"""Paired native timed/diagnostic sequences; never substitute service inverse for TPS."""
import json
from pathlib import Path
import statistics
from e01_oracle import check


def verify_native_pair(sample, manifest, provenance, raw):
    """Bind both native files, streams and process identities before admitting timing."""
    if not manifest['options'].get('e09_quiet_timing'):
        return  # Historical captures are verified under their registered recipe.
    from e01_build import sha
    from e09_adapter import combine
    check(provenance.get('schema') == 'txplane.e09.quiet-pair.v1', 'missing separate production process')
    check(manifest['options']['kernel_features'] == '', 'production timing used a diagnostic Kernel')
    sample = Path(sample)
    records, identities = [], set()
    for role, binary in (('timing', 'txplane-e09-quiet'), ('diagnostics', 'txplane-e09')):
        row = provenance[role]
        check(json.loads((sample/(role+'-process.json')).read_bytes()) == row, 'native process record changed')
        pid = row['process']
        identity = (pid['boot_id'], int(pid['pid']), int(pid['start_ticks']))
        check(identity not in identities and identity[0] and min(identity[1:]) > 0, 'invalid or reused process')
        identities.add(identity)
        command = row['command']
        check(len(command) == 6 and command[1] == '--'+role and [Path(p).name for p in (command[0], *command[2:])] ==
              [binary, 'kernel.elf', 'smoke.bpa', 'input-spec.json', role+'.json'], 'native role or arguments differ')
        check(row['returncode'] == 0 and row['binary_sha256'] == manifest['artifacts'][binary] and
              row['result_sha256'] == sha(sample/(role+'.json')), 'native executable or raw changed')
        for suffix in ('.stdout', '.stderr'):
            path = sample/(role+suffix)
            check(row['logs'][path.name] == dict(bytes=path.stat().st_size, sha256=sha(path)), 'native log changed')
            if role == 'timing':
                check(path.stat().st_size == 0, 'production timing emitted output')
        records.append(json.loads((sample/(role+'.json')).read_bytes()))
    check(provenance['process'] == provenance['timing']['process'] and
          provenance['command'] == provenance['timing']['command'], 'timing identity differs')
    check(combine(*records) == raw, 'combined evidence differs from the two native outputs')


def verify(raw, spec):
    from e09_oracle import canonical
    timed = raw['timed_sequence']
    reference = raw['variants'][0]
    sampling = spec.get('sampling', dict(cold=1, warmup=0, steady=8))
    check(sampling['cold'] == 1 and sampling['warmup'] in (0, 2) and sampling['steady'] in (8, 100),
          'unregistered application sampling')
    count = sum(sampling[k] for k in ('cold', 'warmup', 'steady'))
    first = sampling['cold'] + sampling['warmup']
    rows = timed['transactions']
    check(timed['timed'] is True and timed['probe'] == 'off' and
          timed['per_transaction_body_capture'] is False and timed['observer_attached'] is False and
          timed['controller_attached'] is False, 'timed window includes diagnostic capture')
    check(len(rows) == count and all(s['expect'] == 'commit' for s in spec['steps'][:count]),
          'timed population contains failures or lacks successful samples')
    check(timed['initial'] == reference['initial'] and timed['final'] == reference['transactions'][count-1]['after'],
          'timed continuous ledger endpoint differs from independent semantic run')
    check(timed['deployment'] == reference['deployment'], 'timed deployment differs')
    previous = timed['setup_ns']
    service = []
    for index, (row, other) in enumerate(zip(rows, reference['transactions'])):
        check(row['before'] is None and row['after'] is None and row['observation'] is None and
              row['probe_counts'] is None, 'per-transaction body captured in timed runner')
        actual, expected = canonical(row), canonical(other)
        for value in (actual, expected):
            del value['before']; del value['after']
        check(actual == expected, 'timed transaction/receipt differs from semantic run')
        check(row['receipt']['status'] == 'Committed', 'failed transaction included in success TPS')
        check(previous <= row['start_ns'] <= row['service_start_ns'] < row['end_ns'], 'invalid service boundary')
        previous = row['end_ns']
        if index >= first:
            service.append(row['end_ns']-row['service_start_ns'])
    check(timed['steady_start_ns'] == rows[first]['start_ns'] and timed['steady_end_ns'] == rows[-1]['end_ns'],
          'batch window differs from steady transaction population')
    check(timed['json_assembly_after_sequence_ns'] >= rows[-1]['end_ns'] and
          timed['total_ns'] == timed['json_assembly_after_sequence_ns'], 'serialization entered measured sequence')
    elapsed = timed['steady_end_ns'] - timed['steady_start_ns']
    check(elapsed > 0, 'empty success batch window')
    return dict(attempts=sampling['steady'], committed=sampling['steady'],
        steady_seconds=elapsed/1e9, success_tps=sampling['steady']*1e9/elapsed,
        service_median_ns=statistics.median(service), service_samples_ns=service,
        first_ns=rows[0]['end_ns']-rows[0]['service_start_ns'], setup_ns=timed['setup_ns'],
        total_ns=timed['total_ns'], probe='off',
        scope='continuous serial batch: transaction encoding, queue preparation, execution, commit and fees; excludes per-transaction JSON/body capture and all output serialization',
        service_scope='run_next only; excludes transaction encoding/submission; never used as batch TPS',
        semantic_pair='separate continuous ledger with identical inputs, per-transaction receipts and endpoint',
        cold=sampling['cold'], warmup=sampling['warmup'], rejected=0,
        negative_scope='separate diagnostic sequence; never included in success TPS',
        tails='insufficient-samples', cpu_time='unavailable', peak_rss='unavailable')
