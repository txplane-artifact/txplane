"""R08 representative population, fixed before building or executing it."""
from e05_experiment import require

BACKENDS=('software-mmu','host-mmu')
PROBES=('off','count','trace')
PLACEMENTS=('kernel-builtin','kernel-module','host-reference','contract-static')
ROUTES=('A','C','B')
MODES=('T','F','P','H')


def plan():
    scenarios=[]
    for placement in PLACEMENTS:
        scenarios.append(dict(group='G3',family='mixed',variant=placement,
            parameters=dict(S=1048576,R=1,N=1),
            schedule=[['success',None],['negative',0],['recovery',None]]))
    for route in ROUTES:
        scenarios.append(dict(group='G4',family='function',variant=route,
            parameters=dict(S=1024,R=1,N=8),
            schedule=[['success',0],['negative',6],['recovery',0]]))
        for n in (1,8):
            for operation in (28,35):
                scenarios.append(dict(group='G4',family='coin',variant=route,
                    parameters=dict(N=n,operation=operation),
                    schedule='native split/use/merge rollback followed by same-ledger recovery'))
    for policy in ('retain','reclaim'):
        scenarios.append(dict(group='G5',family='lifetime',variant=policy,
            parameters=dict(argument=3,terminal='UserPanic77'),
            schedule=['success','failure-after-full-child-sequence','recovery']))
    for mode in MODES:
        for scenario in (0,1):
            scenarios.append(dict(group='G7',family='lifecycle',variant=mode,
                parameters=dict(scenario=scenario),
                schedule=['deploy','cold','failure' if scenario else 'measure','recovery']))
    jobs=[]
    for ordinal,scenario in enumerate(scenarios):
        for backend in BACKENDS:
            for probe in PROBES:
                jobs.append(dict(id=f'{ordinal:02}-{scenario["group"]}-{scenario["family"]}-'
                    f'{scenario["variant"]}-{backend}-{probe}',scenario=ordinal,
                    backend=backend,probe=probe,**scenario))
    return dict(schema='txplane.e08.group-representatives.v1',jobs=jobs,
        upstream_groups=dict(G1='both cleanup strategies and resident/store paths',
            G2='both registered object studies (off/count, software common core); legacy matrices use their frozen verifier',
            G6='clear/rebuild caches and reject/recover histories'),
        backend_comparison='Identical probe, input and guest/Kernel artifacts; canonical receipts, Gas, fees and final state equal.',
        probe_comparison='Independent oracle for every mode; business state and failures equal. Guest diagnostic marker Gas deltas are retained separately.',
        full_event='NOT_VERIFIED',H6_S='NOT_VERIFIED',formal_sampling=False)


def matched(rows):
    """No result can satisfy more than its preregistered backend/probe cell."""
    jobs=plan()['jobs'];require(len(rows)==len(jobs),'E08 representative cells missing or duplicated')
    lookup={row['job']['id']:row for row in rows}
    require(len(lookup)==len(jobs) and set(lookup)=={j['id'] for j in jobs},'E08 cell identity differs')
    backend_pairs=[];probe_groups=[]
    for job in jobs:
        row=lookup[job['id']]
        require(row['job']==job and row['status']=='PASS','E08 failed or altered representative')
    for scenario in sorted({j['scenario'] for j in jobs}):
        subset=[r for r in rows if r['job']['scenario']==scenario]
        for probe in PROBES:
            pair=[next(r for r in subset if r['job']['backend']==b and r['job']['probe']==probe) for b in BACKENDS]
            require(pair[0]['inputs']==pair[1]['inputs'],'E08 backends received different business inputs/artifacts')
            require(pair[0]['canonical']==pair[1]['canonical'],'E08 backend receipt/Gas/fee/state mismatch')
            backend_pairs.append(dict(scenario=scenario,probe=probe,
                transactions=len(pair[0]['canonical']),status='PASS'))
        for backend in BACKENDS:
            group=[next(r for r in subset if r['job']['backend']==backend and r['job']['probe']==p) for p in PROBES]
            require(group[0]['business']==group[1]['business']==group[2]['business'],
                    'E08 probes changed business, rollback or recovery')
            if group[1].get('counters') is not None or group[2].get('counters') is not None:
                require(group[0].get('counters') is None and group[1].get('counters')==group[2].get('counters'),
                        'E08 count/trace deterministic operations differ')
            probe_groups.append(dict(scenario=scenario,backend=backend,status='PASS',
                metering={r['job']['probe']:r['metering'] for r in group}))
    return dict(status='PASS',sequences=len(rows),backend_pairs=backend_pairs,probe_groups=probe_groups,
        formal_sampling=False,full_event='NOT_VERIFIED',H6_S='NOT_VERIFIED')
