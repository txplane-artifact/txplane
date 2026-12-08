"""Attestation of actual byte receivers; never infer transport from time/copies.

Permissions, Grant/Frame and commit/abort remain the production authorities.
These ecall-bounded experiments are not replacements for common ABI marshalling.
"""
from t6_scan import require
import re

FIELDS = ('installations', 'source_bytes', 'intermediate_bytes', 'receiver_reads',
          'receiver_writes', 'writeback_bytes', 'discarded_bytes', 'peak_live_bytes')


def comparable_receipt(receipt):
    """Preserve the complete RCPT encoding except two measured Host durations.

    RCPT strings are u32 big-endian length + UTF-8. Require an unambiguous exact
    occurrence; never erase a trace list or normalize Gas/effects/cache counts.
    """
    data = bytes.fromhex(receipt['canonical_receipt_hex'])
    traces = [s for s in receipt['trace'] if s.startswith('txplane-suite4-cache-v1;')]
    require(len(traces) <= 1, 'duplicate cache trace')
    for trace in traces:
        match = re.fullmatch(r'txplane-suite4-cache-v1;cache_hits=(\d+);cache_misses=(\d+);parse_ns=\d+;prelink_ns=\d+', trace)
        require(match is not None, 'unknown cache trace fields')
        normalized = f'txplane-suite4-cache-v1;cache_hits={match[1]};cache_misses={match[2]};parse_ns=0;prelink_ns=0'.encode()
        original = trace.encode()
        needle = len(original).to_bytes(4,'big') + original
        require(data.count(needle) == 1, 'ambiguous/missing encoded cache trace')
        data = data.replace(needle, len(normalized).to_bytes(4,'big') + normalized, 1)
    return data.hex()


def validate(sequence):
    mode = sequence['execution_request']['configuration'].get('e06_transport')
    require(mode in ('reference', 'direct-copy', 'ipc-copy'), 'missing transport request')
    value = sequence.get('e06_transport', {})
    fresh = 'fresh_session_ids' in sequence
    schema = 'txplane.e06-byte-transport.v2' if fresh else 'txplane.e06-byte-transport.v1'
    require(value.get('schema') == schema and value.get('mode') == mode,
            'wrong actual transport mode/schema')
    require(value.get('budget_bytes') == 16*1024*1024, 'transport budget changed')
    rows = value.get('transactions')
    transactions = [t for t in sequence['transactions'] if t['role'] != 'deploy']
    expected = [t['receipt']['transaction_id'] for t in transactions]
    require(isinstance(rows, list) and len(rows) == len(expected), 'missing transport invocation records')
    if fresh:
        sessions = [t.get('session_instance_id') for t in transactions]
        require(sessions and all(isinstance(s, str) and s for s in sessions)
                and len(set(sessions)) == len(sessions)
                and sessions == sequence['fresh_session_ids']
                and all(t.get('lifecycle_phase') == 'first-invoke' for t in transactions),
                'invalid fresh transport sessions')
        require([r.get('session_instance_id') for r in rows] == sessions,
                'transport invocation session mismatch')
    else:
        require(all(r.get('session_instance_id') is None for r in rows),
                'unexpected transport invocation session')
    require([r.get('transaction_id') for r in rows] == expected
            and (fresh or len(set(expected)) == len(expected)),
            'transport transaction identity mismatch')
    for row in rows:
        require(all(type(row.get(k)) is int and row[k] >= 0 for k in FIELDS), 'invalid transport counter')
        require(row['peak_live_bytes'] <= 2*value['budget_bytes'], 'transport memory budget exceeded')
        require(row['writeback_bytes'] + row['discarded_bytes'] <= row['source_bytes'], 'invalid receiver disposal')
        require(row['intermediate_bytes'] == (row['source_bytes'] if mode == 'ipc-copy' else 0),
                'wrong transport copy route')
        require((row['source_bytes'] == 0) == (row['installations'] == 0), 'unattested receiver allocation')
        if row['source_bytes'] == 0:
            require(all(row[k] == 0 for k in FIELDS), 'receiver access without installation')
        if mode == 'reference':
            require(all(row[k] == 0 for k in FIELDS), 'reference used copied receivers')
    if str(sequence.get('cell_id', '')).startswith('ipc-') and mode == 'ipc-copy':
        transactions = [t for t in sequence['transactions'] if t['role'] != 'deploy']
        for tx, observed in zip(transactions, rows):
            if tx.get('function') != 'ipc_forward':
                continue
            if sequence.get('cell_id') == 'ipc-entry-reject':
                from ipc_evidence import entry_boundary
                entry_boundary(tx)
                require(all(observed[k] == 0 for k in FIELDS),
                        'denied CALL_ENTER allocated/consumed a copied receiver')
                continue
            require(observed['installations'] > 0 and observed['receiver_reads'] > 0,
                    'IPC failure row has no real copied receiver consumption')
            if tx.get('payload_hex') != '01000000':
                require(observed['receiver_writes'] > 0, 'IPC write/failure row never wrote receiver bytes')
            if tx.get('payload_hex') == '03000000':
                require(observed['writeback_bytes'] == 0 and observed['discarded_bytes'] == 4096,
                        'IPC OOG did not discard the unflushed receiver page')
    return {'mode': mode, 'transactions': rows,
            'actual_receiver_consumed': any(r['receiver_reads'] or r['receiver_writes'] for r in rows),
            'coverage_kind': ('CALL_ENTER refusal before receiver publication; not copied-byte cost'
                              if sequence.get('cell_id') == 'ipc-entry-reject'
                              else 'receiver consumption'),
            'scope': 'ecall-bounded byte receiver; unchanged virtual permissions and transaction commit/abort',
            'common_abi_marshalling': 'retained', 'full_matrix_verified': False}
