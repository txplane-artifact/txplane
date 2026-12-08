"""Validate bounded named-site count evidence, independently of driver verdicts."""
def check(condition, message):
    if not condition:
        raise ValueError(message)


def verify_counts(value, transaction_id, *, executed):
    check(isinstance(value, dict) and value.get('schema') == 'txplane.named-counts.v1', 'count evidence missing')
    rows = value['transactions']
    check(len(rows) == 1, 'count transaction inventory')
    row = rows[0]
    check(type(row['transaction_id']) is int and row['transaction_id'] == transaction_id, 'count transaction identity')
    check(row['error'] is None and row['spans'] == [] and row['failure_boundary'] is None,
          'count-only contains timed spans or recording error')
    check(type(row['service_start_ns']) is int and type(row['service_end_ns']) is int and
          0 == row['service_start_ns'] <= row['service_end_ns'], 'count boundary clock')
    counts = row.get('counts', [])
    check(0 < len(counts) <= 256, 'count site inventory')
    names = [r['name'] for r in counts]
    check(all(type(n) is str and n for n in names) and len(set(names)) == len(names), 'duplicate count site')
    check(all(type(r['count']) is int and 0 < r['count'] < 2**64 for r in counts), 'invalid site count')
    mapped = {r['name']: r['count'] for r in counts}
    check(mapped.get('chain.transaction') == 1, 'transaction site missing')
    check(mapped.get('chain.vm_execute', 0) == int(executed), 'VM execution counter differs from terminal')
    return mapped
