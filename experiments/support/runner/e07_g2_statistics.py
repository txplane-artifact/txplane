"""Paired effects use independent blocks as their sampling unit."""
from collections import defaultdict
import math
import random
import statistics

ACCEPTANCE_POLICY = 'verified-measurement-independent-of-ordering-v1'


def measurement_status(ordering, acceptance_policy=ACCEPTANCE_POLICY):
    if acceptance_policy not in (None, ACCEPTANCE_POLICY):
        raise ValueError('unknown G2 measurement acceptance policy')
    if ordering.get('status') not in ('PASS', 'FAIL', 'NOT_MEASURED'):
        raise ValueError('unknown G2 ordering result')
    if ordering['status'] == 'NOT_MEASURED':
        return 'PREPARED'
    if acceptance_policy == ACCEPTANCE_POLICY:
        return 'PASS'
    return 'ORDERING_NOT_MET' if ordering['status'] == 'FAIL' else 'PASS'


def paired(rows,profile,primary_cells=None,primary_family_size=None):
    grouped=defaultdict(dict)
    for row in rows:
        if row['group']=='performance':
            grouped[tuple(row[k] for k in ('semantic','size','calls','write_bytes','block'))][row['mode']]=row['mean_ms']
    points=defaultdict(list)
    for key,modes in grouped.items():
        comparisons = [('copy','share'),('copy','handoff'),('cow','handoff')]
        if primary_cells is not None:
            comparisons.append(('copy','cow'))
        for baseline,target in comparisons:
            if baseline in modes and target in modes:
                points[key[:-1]+(baseline,target)].append(dict(block=key[-1],delta_ms=modes[baseline]-modes[target],
                    saving_pct=100*(1-modes[target]/modes[baseline])))
    output=[]
    for key,blocks in points.items():
        semantic,size,calls,writes,baseline,target=key
        row=dict(semantic=semantic,size=size,calls=calls,write_bytes=writes,baseline=baseline,target=target,
            blocks=len(blocks),saving_ms=statistics.median([b['delta_ms'] for b in blocks]),
            saving_pct=statistics.median([b['saving_pct'] for b in blocks]))
        if primary_cells is None:
            confidence=1-.05/3 if size==1048576 and calls==8 else .95
        else:
            primary = (size,calls,writes,baseline,target) in primary_cells
            row['claim_role'] = 'primary' if primary else 'descriptive'
            confidence = 1-.05/(primary_family_size or len(primary_cells)) if primary else .95
        if profile=='paper':
            rng=random.Random(0);samples=[statistics.median([blocks[rng.randrange(len(blocks))]['saving_pct'] for _ in blocks]) for _ in range(10000)]
            samples.sort();tail=(1-confidence)/2
            row.update(confidence=confidence,ci_low_pct=samples[math.floor(tail*len(samples))],ci_high_pct=samples[min(len(samples)-1,math.ceil((1-tail)*len(samples))-1)])
        output.append(row)
    return output


def scale_contrasts(batch, profile, *, for_plot=False):
    """Use the frozen pairs and add the independently paired CoW/Copy contrast for legacy full-read bundles."""
    import csv
    import json

    rw = json.loads((batch/'rw-off/paired.json').read_text())
    ro = json.loads((batch/'ro-off/paired.json').read_text())
    existing = {(r['size'], r['calls'], r['write_bytes']) for r in rw
                if (r['baseline'], r['target']) == ('copy', 'cow')}
    with (batch/'rw-off/blocks.csv').open() as stream:
        blocks = [dict(group='performance', semantic='rw', size=int(r['size']), calls=int(r['calls']),
                       write_bytes=int(r['write_bytes']), block=int(r['block']), mode=r['variant'],
                       mean_ms=float(r['service_ms']))
                  for r in csv.DictReader(stream) if r['variant'] in ('copy', 'cow')
                  and (int(r['size']), int(r['calls']), int(r['write_bytes'])) not in existing]
    # The gate needs only paired medians. The paper export also reproduces the descriptive intervals.
    extra = paired(blocks, profile if for_plot else 'quick', primary_cells=set())
    return rw + ro + [dict(r, claim_role='engineering') for r in extra]


def ordering_summary(pairs):
    """Every registered RW point has three contrasts and each RO point has one."""
    given = {}
    for r in pairs:
        point = (r['study'], r['semantic'], r['size'], r['calls'], r['write_bytes'], r.get('distinct_windows', 0))
        group = given.setdefault(point, {})
        pair = (r['baseline'], r['target'])
        if pair in group:
            raise ValueError(f'duplicate G2 ordering contrast {point} {pair}')
        if not math.isfinite(r['saving_pct']) or r['blocks'] <= 0:
            raise ValueError(f'invalid G2 paired measurement {point} {pair}')
        group[pair] = r
    nonpositive = []
    for point, contrasts in sorted(given.items()):
        expected = {('copy', 'handoff'), ('cow', 'handoff'), ('copy', 'cow')} if point[1] == 'rw' else {('copy', 'share')}
        if set(contrasts) != expected:
            raise ValueError(f'incomplete G2 ordering contrasts {point}')
        for (baseline, target), row in contrasts.items():
            if row['saving_pct'] <= 0:
                # R06 compares this decision with its persisted JSON before registration.
                nonpositive.append(dict(point=list(point), baseline=baseline, target=target, saved_pct=row['saving_pct']))
    return dict(status='FAIL' if nonpositive else ('PASS' if given else 'NOT_MEASURED'),
                metric='paired median warm service time', points=len(given), comparisons=len(pairs),
                nonpositive=nonpositive)
