"""OPT-012 finite diagnostics using actual monotonic stage records.

No performance admission, complete E06 decomposition, or H6 qualification.
Business semantics are verified by the owning workload oracle before reporting.
"""
from stage_stats import validate_stages
from t6_scan import require


def catalog():
    return [
        dict(id='minimal', family='sensitive', entry='minimal', invocations=3),
        dict(id='d1-eight', family='t6', variant='d1-separate', calls=8, object_bytes=4096, invocations=3),
        dict(id='g3-mixed-1m', family='G3', placement='kernel-module', S=1048576, R=64, N=8, invocations=3),
        dict(id='g4-split-use-merge-8', family='G4', placement='A', operation=20, N=8, invocations=2),
        dict(id='g5-n64', family='G5', policy='reclaim', N=64, D=2, invocations=2),
        *[dict(id='g6-'+mode, family='G6', cache=mode, entry='minimal', invocations=3)
          for mode in ('bypass','reuse')],
    ]


def coin_projection(raw):
    """Use the producer's envelope and real deploy receipt; invent no metadata."""
    require(raw.get('diagnostic') is True and isinstance(raw.get('host_stages'),dict),
            'Coin requires its actual clock/thread stage envelope')
    require(raw['host_stages'].get('transactions') == raw.get('diagnostic_stages'),
            'Coin stage envelope differs from captured records')
    deployment=raw.get('deployment')
    require(isinstance(deployment,dict) and deployment.get('role')=='deploy'
            and deployment['receipt']['transaction_id']==1
            and deployment['service_start_ns']==raw['deploy_start_ns']
            and deployment['service_end_ns']==raw['deploy_end_ns'],
            'Coin actual deployment receipt/window missing or changed')
    return dict(raw,transactions=[deployment,*raw['transactions']])


def analyze(raw,*,coin=False):
    sequence=coin_projection(raw) if coin else raw
    costs=validate_stages(sequence)
    rows=[];seen=set();previous_end=0
    for tx,record,exclusive in zip(sequence['transactions'],sequence['host_stages']['transactions'],costs):
        start,end=tx['service_start_ns'],tx['service_end_ns']
        require(type(start) is int and type(end) is int and 0<=start<end,
                'diagnostic service clock is not strictly monotonic')
        identity=tx['receipt']['transaction_id']
        require(identity not in seen and start>=previous_end,'duplicate transaction or overlapping serial service windows')
        seen.add(identity);previous_end=end
        def inclusive(name):
            spans=[s for s in record['spans'] if s['name']==name]
            return sum(s['end_ns']-s['start_ns'] for s in spans) if spans else None
        rows.append(dict(transaction_id=tx['receipt']['transaction_id'],role=tx['role'],
            service_start_ns=start,service_end_ns=end,service_ns=end-start,
            exclusive_ns=exclusive,service_residual_ns=exclusive['service.residual'],
            unpartitioned_run_to_exit_exclusive_ns=exclusive.get('vm.run_to_exit'),
            observed_windows=dict(vm_prepare_inclusive_ns=inclusive('chain.vm_prepare'),
                transport_install_inclusive_ns=inclusive('vm.transport_install'),
                restore_inclusive_ns=inclusive('vm.eviction_restore'),
                commit_inclusive_ns=inclusive('chain.fee_ledger_commit'),
                rule_exclusive_ns=exclusive.get('kernel.auth/security')),
            windows_additive=False,span_count=len(record['spans'])))
    return dict(schema='txplane.r07.representative-stages.v1',status='OBSERVED_DIAGNOSTICS',
        rows=rows,formal_timing_eligible=False,complete_e06=False,complete_h6=False,
        scope='same-transaction nested monotonic spans; exclusive rows reconcile with service; nullable window summaries overlap',
        unpartitioned_execution='vm.run_to_exit is mixed execution, never guest-only',
        unobserved='null means not observed, not zero; no subtraction of stage medians')
