"""G3-E diagnostic attribution; never a probe-off performance estimator.

Host clocks partition only the authenticated handler, not the full bridge.
PC counts partition charged attempts, not time or retired instructions. Symbol
ranges must come from the exact loaded image (including any relocation), and
inlined helpers remain charged to their enclosing symbol. No phase is inferred
from Gas or from subtracting two placements' total service times.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from e07_security_oracle import transcript

HOST_IDS = {0x85000701, 0x85000702, 0x85000703}
HOST_PHASES = ('admission_and_charge', 'vm_copy', 'native_decode_and_rule', 'result_write')
MODE_NAMES = ('USER', 'KERNEL', 'SECURITY')


def validate_ranges(ranges):
    for r in ranges:
        if r['mode'] not in range(3) or not 0 <= r['start'] < r['end'] <= 2**32:
            raise ValueError('invalid symbol range')
        if r.get('view') is not None and not 0 <= r['view'] < 2**32:
            raise ValueError('invalid view')
        if not r.get('stage') or not r.get('symbol') or not re.fullmatch('[0-9a-f]{64}', r.get('image_sha256', '')):
            raise ValueError('range requires stage, symbol and image identity')
    for i, a in enumerate(ranges):
        for b in ranges[i+1:]:
            same_view = a.get('view') is None or b.get('view') is None or a['view'] == b['view']
            if a['mode'] == b['mode'] and same_view and max(a['start'], b['start']) < min(a['end'], b['end']):
                raise ValueError('overlapping ranges would double-count instruction attempts')
    return ranges


def symbol_ranges(nm_text, image_sha256, mode=1, view=None, rules=()):
    """Import `llvm-nm -S -C` code symbols at their loaded addresses.

    `rules` is an ordered list of (regex, label). Labels classify symbol self
    instructions, not inclusive phases; inlined work cannot be separated.
    Relocated modules require an explicitly relocated symbol listing first.
    """
    compiled = [(re.compile(pattern), label) for pattern, label in rules]
    by_span = {}
    for line in nm_text.splitlines():
        match = re.fullmatch(r'([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+[tT]\s+(.+)', line.strip())
        if not match:
            continue
        start, size, symbol = int(match[1], 16), int(match[2], 16), match[3]
        if not size:
            continue
        stage = next((label for pattern, label in compiled if pattern.search(symbol)), 'other_symbol')
        key = (start, start + size)
        if key in by_span:
            if by_span[key]['stage'] != stage:
                raise ValueError('symbol aliases assigned conflicting stages')
            by_span[key]['symbol'] += ' | ' + symbol
        else:
            by_span[key] = dict(mode=mode, view=view, start=start, end=start+size,
                                stage=stage, symbol=symbol, image_sha256=image_sha256)
    return validate_ranges(list(by_span.values()))


def summarize_meter(meter, ranges):
    validate_ranges(ranges)
    host = meter.get('g3_host_phases', [])
    expected = Counter((row[0], row[1]) for row in meter.get('hcalls', []) if row[0] in HOST_IDS and row[3])
    actual = Counter((row[0], row[1]) for row in host)
    # Failed malformed/OOG handlers do not emit complete phase records. They are
    # explicitly unsupported here rather than silently treated as zero time.
    if expected != actual:
        raise ValueError('missing or duplicate completed Host phase records')
    totals = Counter()
    for call, size, slices in host:
        if call not in HOST_IDS or size <= 0 or len(slices) != 4 or any(type(n) is not int or n < 0 for n in slices):
            raise ValueError('invalid Host phase record')
        totals.update(dict(zip(HOST_PHASES, slices)))
    modes, stages, symbols = Counter(), Counter(), Counter()
    seen = set()
    for row in meter.get('g3_pc_counts', []):
        mode, view, pc, count = row
        if mode not in range(3) or not 0 <= view < 2**32 or not 0 <= pc < 2**32 or type(count) is not int or count <= 0:
            raise ValueError('invalid PC count')
        if (mode, view, pc) in seen:
            raise ValueError('duplicate PC histogram key')
        seen.add((mode, view, pc))
        matches = [r for r in ranges if r['mode'] == mode and r.get('view') in (None, view) and r['start'] <= pc < r['end']]
        stage = matches[0]['stage'] if matches else 'unattributed'
        symbol = matches[0]['symbol'] if matches else 'unattributed'
        modes[MODE_NAMES[mode]] += count
        stages[stage] += count
        symbols[symbol] += count
    return dict(transaction=meter['transaction'], host_calls=len(host),
                host_input_bytes=sum(r[1] for r in host),
                host_exclusive_ns={key: totals[key] for key in HOST_PHASES},
                host_handler_inclusive_ns=sum(totals.values()),
                charged_attempts_by_mode=dict(modes), charged_attempts_by_stage=dict(stages),
                charged_attempts_by_symbol=dict(symbols), charged_attempts=sum(modes.values()))


STAGE_NAMES = {
    1: 'mandatory_candidate', 2: 'optional_facts', 3: 'dispatch',
    4: 'sdk_access_decode', 5: 'rule', 6: 'result',
    7: 'host_request', 8: 'host_roundtrip_excluding_handler',
    9: 'static_snapshot', 10: 'static_query_copy',
    11: 'host_admission_charge', 12: 'host_input_copy',
    13: 'host_native_decode_rule', 14: 'host_result_write',
}


COUNTER_NAMES = {
    1:'descriptor_write_bytes',2:'derived_fact_rows',3:'derived_fact_bytes',
    4:'borrowed_argument_bytes',5:'static_snapshot_copied_bytes',
    6:'static_query_copied_bytes',7:'fact_clear_bytes',8:'legacy_projection_calls',
}

def summarize_counters(meters):
    totals, samples = Counter(), Counter()
    marker_count=0
    for meter in meters:
        c=meter.get('g3_stages')
        if c is None or 'counters' not in c:
            return dict(status='unavailable',reason='no actual counter markers')
        if c.get('errors'):
            return dict(status='invalid',errors=c['errors'])
        values={int(k):v for k,v in c['counters'].items()}
        hits={int(k):v for k,v in c['counter_samples'].items()}
        if set(values)!=set(hits) or any(k not in COUNTER_NAMES or type(v) is not int or not 0<=v<=2**64-1 for k,v in values.items()):
            raise ValueError('invalid actual counter values')
        if any(type(n) is not int or n<=0 for n in hits.values()) or sum(hits.values())!=c['counter_marker_count']:
            raise ValueError('counter marker sample mismatch')
        totals.update(values);samples.update(hits);marker_count+=c['counter_marker_count']
    return dict(status='observed',values={name:totals[k] if k in samples else None for k,name in COUNTER_NAMES.items()},
                samples={COUNTER_NAMES[k]:n for k,n in samples.items()},counter_marker_instruction_attempts=marker_count,
                source='trace-only producer HINT register values; no K/N inference')

def summarize_stages(meters, service_ns):
    """Partition one diagnostic service window; no probe-off subtraction.

    Marker clock excludes leading/trailing service work. It includes diagnostic
    bookkeeping between boundaries. LIFO violations, aborted scopes or missing
    marker data are explicit invalid measurements, never zero phase time.
    """
    if type(service_ns) is not int or service_ns < 0:
        raise ValueError('invalid diagnostic service duration')
    if len(meters) != 1:
        return dict(status='unavailable', reason='multiple meter windows lack a common non-overlap proof', service_ns=service_ns)
    clocks = [m.get('g3_stages') for m in meters]
    if not clocks or any(c is None for c in clocks):
        return dict(status='unavailable', reason='no stage-marker evidence', service_ns=service_ns)
    exclusive, entries = Counter(), Counter()
    windows = 0
    markers = 0
    for clock in clocks:
        if clock['errors'] or clock['stack']:
            return dict(status='invalid', reason='unclosed or mismatched diagnostic scopes',
                        errors=clock['errors'], open_stack=clock['stack'], service_ns=service_ns)
        first, last = clock['first_ns'], clock['last_ns']
        if first is None or last is None:
            return dict(status='unavailable', reason='no observed phase boundaries', service_ns=service_ns)
        if not 0 <= first <= last:
            raise ValueError('nonmonotonic stage window')
        times = {int(k): v for k,v in clock['exclusive_ns'].items()}
        counts = {int(k): v for k,v in clock['entries'].items()}
        if any(k not in (0, *STAGE_NAMES) or type(v) is not int or v < 0 for k,v in times.items()):
            raise ValueError('invalid stage duration')
        if any(k not in STAGE_NAMES or type(v) is not int or v <= 0 for k,v in counts.items()):
            raise ValueError('invalid stage entry count')
        if sum(times.values()) != last-first:
            raise ValueError('stage partition does not close its measured window')
        if any(k != 0 and k not in counts for k in times):
            raise ValueError('duration without observed stage entry')
        exclusive.update(times); entries.update(counts); windows += last-first
        markers += clock['marker_count']
    if windows > service_ns:
        raise ValueError('stage windows exceed same-run service time; clocks/windows differ')
    observed = sum(v for k,v in exclusive.items() if k != 0)
    residual = service_ns-observed
    return dict(status='complete-observed-partition', service_ns=service_ns,
                measured_marker_windows_ns=windows,
                exclusive_ns={name: exclusive[k] if k in entries else None for k,name in STAGE_NAMES.items()},
                entries={STAGE_NAMES[k]:v for k,v in entries.items()},
                marker_instruction_attempts=markers,
                unattributed_ns=residual,
                unattributed_within_markers_ns=exclusive[0],
                unattributed_outside_markers_ns=service_ns-windows,
                scope='same-run diagnostic wall time including probe overhead; absent stages remain null',
                old_host_four_slices_additive=False)


def analyze(raw, request, ranges):
    rows, req = transcript(raw, request)
    if any(v['probe'] != 'trace' for v in req['vectors']):
        raise ValueError('attribution requires a separately compiled trace artifact')
    results = []
    for row in rows[1:-1]:
        for execution in row['executions']:
            meters = execution['execution']['observations']['meters']
            summaries = [summarize_meter(m, ranges) for m in meters]
            if not summaries or not any(s['charged_attempts'] for s in summaries):
                raise ValueError('trace artifact has no G3 PC histogram; rebuild with attribution enabled')
            results.append(dict(vector=row['vector_id'], role=execution['role'], meters=summaries,
                                stage_partition=summarize_stages(meters, execution['e07_service_ns']),
                                actual_counters=summarize_counters(meters)))
    return dict(schema='txplane.e07.g3-attribution.v1', formal_timing_eligible=False,
                raw_sha256=hashlib.sha256(Path(raw).read_bytes()).hexdigest(),
                request_sha256=hashlib.sha256(Path(request).read_bytes()).hexdigest(),
                ranges_sha256=hashlib.sha256(json.dumps(ranges, sort_keys=True).encode()).hexdigest(),
                scope='Host handler wall clock and charged RV32 instruction attempts; independent units, not additive',
                limitations=['Host phases include diagnostic overhead and exclude Kernel request preparation and return handling',
                             'RV32 counters are charged attempts, not retired instructions or wall-clock estimates',
                             'PC symbol ownership cannot split inlined functions; unmatched PCs remain unattributed',
                             'Stage coverage depends on actual marker instrumentation; null phases and residual are not zero-cost claims; physical memory attribution unavailable'],
                results=results)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw', type=Path)
    p.add_argument('--request', type=Path)
    p.add_argument('--ranges', type=Path, help='JSON list of loaded-address symbol ranges; omit for mode counts only')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--symbols', type=Path, help='Generate ranges from llvm-nm -S -C instead of analyzing raw')
    p.add_argument('--image', type=Path, help='Exact ELF whose loaded addresses the symbols describe')
    p.add_argument('--mode', type=int, choices=range(3), default=1)
    p.add_argument('--view', type=int)
    p.add_argument('--stage-rules', type=Path, help='JSON ordered [[regex,label],...] for symbol self ownership')
    a = p.parse_args()
    if a.symbols:
        if not a.image:
            p.error('--symbols requires --image')
        rules = json.loads(a.stage_rules.read_text()) if a.stage_rules else []
        ranges = symbol_ranges(a.symbols.read_text(), hashlib.sha256(a.image.read_bytes()).hexdigest(), a.mode, a.view, rules)
        a.output.write_text(json.dumps(ranges, indent=2) + '\n')
        return
    if not a.raw or not a.request:
        p.error('analysis requires --raw and --request')
    ranges = json.loads(a.ranges.read_text()) if a.ranges else []
    result = analyze(a.raw, a.request, ranges)
    a.output.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
