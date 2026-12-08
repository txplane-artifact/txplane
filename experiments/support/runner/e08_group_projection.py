"""Explicit E08 comparison fields after each workload's independent oracle.

Backend comparison retains Gas, fee and architectural instruction fields.
Probe business comparison reports marker overhead separately. Native clocks,
physical memory and encoded observer traces never enter the business digest.
"""
from copy import deepcopy
from domain_oracle import canonical_receipt,deployment_receipt
from e05_experiment import require
from e07_g7_oracle import normalize_semantic_trace
from real_evidence import returned

OBSERVATIONS=('txplane-loaded-artifacts-v1;','txplane-workload-observation-v1;',
    'txplane-suite4-observation-v1;','txplane-suite4-entry-bindings-v1;')
METER_FIELDS=('native_instructions','gas_consumed','gas','fee','kcalls','hcalls','copied_bytes')


def receipt(raw,*,deploy=False):
    value=deployment_receipt(raw) if deploy else canonical_receipt(raw)
    value=deepcopy(value)
    value.pop('peak_memory_bytes',None)
    value['trace']=normalize_semantic_trace([x for x in value['trace'] if not x.startswith(OBSERVATIONS)])
    # Return bytes are checked by the independent workload oracle before this
    # projection; retain them as an explicit comparable result as well.
    value['returned_hex']=raw.get('returned_hex')
    return value


def without_metering(rows):
    result=deepcopy(rows)
    for row in result:
        for key in METER_FIELDS:row['receipt'].pop(key,None)
        # Probe-built Kernel/guest paths have diagnostic instruction counters;
        # their caller-visible return and failure bytes remain explicit above.
        row['receipt'].pop('trace',None)
        row.pop('fee_settlement',None)
        for field in ('before','after','state'):
            if isinstance(row.get(field),dict):row[field].pop('gas',None)
        row.pop('gas_before',None);row.pop('gas_after',None)
    return result


def metering(rows):
    return [dict(role=row['role'],**{k:row['receipt'][k] for k in METER_FIELDS if k in row['receipt']}) for row in rows]


def control(rows):
    result=[]
    for vector in rows[1:-1]:
        for raw in vector['executions']:
            e=raw['execution'];r=deepcopy(e['receipt'])
            if 'trace' in r:r['trace']=normalize_semantic_trace([x for x in r['trace'] if not x.startswith(OBSERVATIONS)])
            r.pop('peak_memory_bytes',None)
            r['returned_hex']=None if returned(e) is None else bytes(returned(e)).hex()
            result.append(dict(role=raw['role'],receipt=r,before=e['before'],after=e['after']))
    require(result,'empty control representative')
    return result


def sequence(raw,*,coin=False):
    result=[]
    if coin:
        result.append(dict(role='deploy',receipt=receipt(raw['deployment']['receipt'],deploy=True)))
    for index,row in enumerate(raw['transactions']):
        role=row['role']
        value=dict(role=role,receipt=receipt(row['receipt'],deploy=not coin and index==0))
        for field in ('before','after','state','before_objects','objects','objects_before','objects_after',
                      'fee_settlement','gas_before','gas_after','rollback_equal'):
            if field in row:value[field]=row[field]
        result.append(value)
    require(result,'empty native representative')
    return result


def g5_sequence(raw):
    """Project the independently verified empty business-object ledger.

    G5's no-observer arm deliberately omits per-step snapshots. Its fixed
    empty genesis, empty endpoints and every receipt's object effects still
    determine the business state. Keep ordinary sequence projection strict.
    """
    require(raw['objects_before']==raw['objects_after']==[],
            'G5 empty-object projection needs the fixed empty endpoints')
    result=sequence(raw)
    for row in result[1:]:
        receipt=row['receipt']
        require(all(receipt[key]==[] for key in ('changed_objects','created_objects','deleted_objects')),
                'G5 empty-object projection cannot conceal object effects')
        for field in ('objects_before','objects_after'):
            require(field in row and (row[field] is None or row[field]==[]),
                    'G5 empty-object projection cannot conceal observed objects')
            row[field]=[]
    return result
