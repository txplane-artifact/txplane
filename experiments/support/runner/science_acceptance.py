"""Local experimental validity is distinct from a paper claim or release archive.

Call only after the native oracle has replayed the records. These functions do
not accept user-authored PASS receipts, run samples, or relax semantic checks.
"""

SCHEMA = 'txplane.local-science.v1'


def stage_record(record):
    """Read an older pre-publication record without its unused False placeholder."""
    if 'paper_ready' not in record:
        return record
    if record['paper_ready'] is not False:
        raise ValueError('unexpected publication decision in a stage record')
    return {key: value for key, value in record.items() if key != 'paper_ready'}


def result(scope, checks):
    if not isinstance(scope, str) or not scope or not checks:
        raise ValueError('scientific acceptance needs an explicit scope and obligations')
    if any(type(value) is not bool for value in checks.values()):
        raise ValueError('scientific obligations must be recomputed boolean decisions')
    missing = [name for name, value in checks.items() if not value]
    return dict(science_pass=not missing, science_scope=scope,
                science_acceptance=dict(schema=SCHEMA, checks=checks, missing=missing))


def semantic_profile(experiment, case, profile):
    """Do not turn a finite correctness catalog into a latency-tail campaign."""
    if experiment not in ('E01', 'E08') or profile['name'] != 'paper':
        return profile
    return dict(profile, repetitions=1, warmup=0, seeds=[0] if case=='E08-F' else [0,1,2],
                semantic_sampling='finite-matrix-v1', mode='trace',
                sampling_scope='complete registered semantic matrix; no latency distribution claim')
