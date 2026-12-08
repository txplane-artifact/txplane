"""Reconstruct G6 deterministic counters from its bounded native event trace."""
from e05_experiment import require

FIELDS=('lookups','hits','cold_constructions','publication_candidates','materialized_pending_templates')


def snapshot(value):
    trace=value['trace']
    require(value['probe']=='trace' and trace['schema']=='txplane.g6-cache-events.v1' and
        trace['capacity']==65536 and trace['overflow'] is False and
        trace['clock']=='Factory-relative std::time::Instant nanoseconds', 'G6 trace missing, overflowed or wrong clock')
    events=trace['events'];require(len(events)<=65536,'G6 trace exceeds its fixed buffer')
    counts=dict.fromkeys(FIELDS,0);last=0
    for event in events:
        require(isinstance(event,list) and len(event)==4,'malformed G6 event')
        name,stamp,first,second=event
        require(all(type(n) is int and n>=0 for n in (stamp,first,second)) and stamp>=last,
                'G6 event clock went backwards');last=stamp
        if name in ('lookup','hit','construct'):
            require((first,second)==(1,0),'G6 operation event has unexpected operands')
            counts[{'lookup':'lookups','hit':'hits','construct':'cold_constructions'}[name]]+=1
        elif name=='publish':
            require(second<=first,'G6 materialized more templates than candidates')
            counts['publication_candidates']+=first;counts['materialized_pending_templates']+=second
        elif name=='clear':require((first,second)==(0,0),'G6 clear event has operands')
        else:raise ValueError('unknown G6 native event: '+str(name))
    require(counts==value['counts'],'G6 native trace does not reconstruct every counter')
    return events


def sequence(raw,mode):
    rows=raw['artifact_cache_experiment']['rows'];previous=[]
    require(mode in ('bypass','reuse') and len(rows)==8,'G6 representative scope differs')
    for index,row in enumerate(rows):
        before,after=row['before'],row['after'];left=snapshot(before);right=snapshot(after)
        require(left[:len(previous)]==previous and right[:len(left)]==left,'G6 trace history was replaced')
        require([e[0] for e in left[len(previous):]]==(['clear'] if index==4 else []),'G6 clear event differs')
        cold=mode=='bypass' or index in (0,4)
        expected=['lookup','construct'] if cold else ['lookup','hit']
        if mode=='reuse':expected.append('publish')
        require([e[0] for e in right[len(left):]]==expected,'G6 actual operation order differs from the cache schedule')
        previous=right
    return dict(status='PASS',events=len(previous),ordered_operations=[e[0] for e in previous],
        timing_scope='Factory-relative diagnostic events only; no throughput claim')
