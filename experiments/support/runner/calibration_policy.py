"""Frozen same-source control policies for measurement and host qualification."""
import math


def policy(*, report_only=False):
    frozen = dict(schema='txplane.calibration-equivalence.v2', margin_percent=1.0,
                confidence=.95, minimum_independent_pairs=10,
                statistic='paired-block median relative service-time change',
                source_scope='same-checkout',
                decision='entire confidence interval inside the equivalence margin')
    if report_only:
        frozen.update(schema='txplane.calibration-equivalence.v3', interval_use='report-only')
    return frozen


def validate(value):
    if value not in (policy(), policy(report_only=True)):
        raise ValueError('unknown or modified preregistered calibration policy')


def decide(estimate, frozen):
    validate(frozen)
    count, ci = estimate.get('independent_pairs'), estimate.get('ci95')
    if type(count) is not int or count < frozen['minimum_independent_pairs'] or ci is None:
        return dict(status='INSUFFICIENT_PRECISION', reason='independent paired intervals required')
    if (not isinstance(ci, (list, tuple)) or len(ci) != 2
            or any(type(v) not in (int, float) or not math.isfinite(v) for v in ci)
            or ci[0] > ci[1]):
        raise ValueError('invalid calibration confidence interval')
    margin = frozen['margin_percent']
    if -margin <= ci[0] <= ci[1] <= margin:
        return dict(status='PASS', reason='same-source control equivalent within registered margin')
    if ci[0] > margin or ci[1] < -margin:
        reason = ('same-source interval lies outside the registered equivalence margin'
                  if frozen.get('interval_use') == 'report-only' else 'same-source control requires attribution')
        return dict(status='MATERIAL_DIFFERENCE', reason=reason)
    return dict(status='INSUFFICIENT_PRECISION', reason='interval crosses equivalence boundary')


def assess(comparisons, frozen, *, timer_qualified=True):
    """Annotate all controls; keep raw effects and legacy decisions for diagnosis."""
    validate(frozen)
    rows = []
    report_only = frozen.get('interval_use') == 'report-only'
    for original in comparisons:
        row = dict(original)
        row['legacy_status'] = row.get('status')
        if row['group'] not in ('gate-calibration', 'clean-reuse'):
            raise ValueError('unexpected comparison in same-source calibration')
        row['blocks_admission'] = not report_only
        effect = row.get('change_percent', row.get('percent'))
        if effect is None:
            raise ValueError('calibration lacks paired relative effect')
        if report_only and (not isinstance(effect, dict) or type(effect.get('independent_pairs')) is not int
                or effect['independent_pairs'] < frozen['minimum_independent_pairs'] or effect.get('ci95') is None
                or type(effect.get('estimate')) not in (int, float) or not math.isfinite(effect['estimate'])):
            raise ValueError('incomplete or invalid paired calibration evidence')
        decision = decide(effect, frozen)
        row.update(status=decision['status'], interpretation=decision['reason'])
        rows.append(row)
    failed = [row for row in rows if row['status'] != 'PASS']
    if report_only:
        reasons = ([] if rows else ['no same-source control']) + ([] if timer_qualified else ['clock calibration failed'])
        return dict(status='FAIL' if reasons else 'PASS', policy=frozen, comparisons=rows,
                    interval_use=frozen['interval_use'], same_source_equivalent=bool(rows and timer_qualified and not failed),
                    timer_qualified=timer_qualified, reasons=reasons)
    return dict(status='PASS' if rows and not failed and timer_qualified else 'FAIL',
                policy=frozen, comparisons=rows, timer_qualified=timer_qualified,
                reasons=([r['interpretation'] for r in failed]
                         + ([] if rows else ['no same-source control'])
                         + ([] if timer_qualified else ['clock calibration failed'])))
