#!/usr/bin/env python3
"""Replay R13 raw evidence and emit a compact, independently checked summary."""
import argparse
import json
import statistics
from pathlib import Path
import e07_coin as coin
import e07_coin_reuse as reuse
from e07_coin_r13 import CELLS, ROUTES
from e07_g3_sampling import paired_ci
from performance_host import check_snapshot


def replay(folder, output):
    protocol = coin.read_json(folder/'protocol.json')
    index = coin.read_json(folder/'index.json')
    recorded = coin.read_json(folder/'statistics.json')
    assert recorded['protocol_sha256'] == coin.sha(folder/'protocol.json')
    assert recorded['index_sha256'] == coin.sha(folder/'index.json')
    for when in ('host_before', 'host_after'):
        check_snapshot(protocol['topology'], protocol[when])
    assert len(index) == 192 and recorded['timed_transactions'] == 14832
    groups = {}; identities = set(); comparisons = {}
    for item in index:
        key = tuple(item[k] for k in ('variant','route','operation','count','block','diagnostic'))
        assert key not in identities
        identities.add(key)
        path = folder/item['raw']; assert coin.sha(path) == item['sha256']
        raw = coin.read_json(path)
        request = coin.read_json(path.parent/'request.json')
        if item['route'] == 'C':
            assert request['coin_module_sha256'] == protocol['builds'][item['variant']]['module_sha256']
            assert coin.sha(request['coin_module']) == request['coin_module_sha256']
        else:
            assert request['coin_module'] is None
        diagnostic = item['diagnostic']
        assert raw['diagnostic'] == diagnostic
        assert raw['backend'] == 'software-mmu' and raw['formal_loop'] == 'reference-with-step-quiet'
        assert raw['driver_sha256'] == protocol['diagnostic_host' if diagnostic else 'common_host']['sha256']
        assert raw['bpa_sha256'] == protocol['common_user']['sha256']
        assert raw['kernel_sha256'] == protocol['builds'][item['variant']]['kernel_sha256'][item['route']]
        op = item['operation']; count = item['count']
        effects = reuse.verify(raw) if op in reuse.SCENARIOS or op == 28 else coin.verify(raw)
        if diagnostic and (op in reuse.SCENARIOS or op == 28):
            reuse.verify_publication(raw); reuse.verify_progress(raw,item['route'])
        cmpkey = (op,count,item['block'],diagnostic)
        if cmpkey in comparisons: assert comparisons[cmpkey] == effects
        comparisons[cmpkey] = effects
        if diagnostic:
            assert len(effects) == 2
            continue
        assert len(effects) == 103
        rows = raw['transactions']; steady = [r for r in rows if r['role']=='measure']
        assert [r['role'] for r in rows[:3]] == ['cold','warmup','warmup'] and len(steady)==100
        for r in rows:
            assert r['request_start_ns'] <= r['service_start_ns'] < r['service_end_ns']
        ms = statistics.median((r['service_end_ns']-r['service_start_ns'])/1e6 for r in steady)
        assert ms == item['ms']
        groups.setdefault((op,count,item['route'],item['variant']),[]).append(dict(block=item['block'],ms=ms,
            cold_ms=(rows[0]['service_end_ns']-rows[0]['service_start_ns'])/1e6,
            submit_us=statistics.median((r['service_start_ns']-r['request_start_ns'])/1e3 for r in steady),
            instructions=statistics.median(r['receipt']['native_instructions'] for r in steady),
            gas=statistics.median(r['receipt']['gas_consumed'] for r in steady)))
    result=[]
    for op,count in CELLS:
        for route in ROUTES:
            values={v:sorted(groups[op,count,route,v],key=lambda r:r['block']) for v in ('before','after')}
            assert all([r['block'] for r in rows]==list(range(12)) for rows in values.values())
            item=dict(operation=op,count=count,route=route,metrics={})
            for field in ('ms','cold_ms','submit_us','instructions','gas'):
                vs={v:[r[field] for r in rr] for v,rr in values.items()}
                item['metrics'][field]=dict(median={v:statistics.median(xs) for v,xs in vs.items()},
                    delta=paired_ci(vs['after'],vs['before']),
                    relative_percent=paired_ci([100*(a/b-1) for a,b in zip(vs['after'],vs['before'])],[0]*12))
            old=next(r for r in recorded['results'] if (r['operation'],r['count'],r['route'])==(op,count,route))
            assert old['relative_percent']==item['metrics']['ms']['relative_percent']
            result.append(item)
    coin.write(output,dict(status='PASS',scope='OPT-011 P2-F R13 component comparison, not G3',
        raw_root=str(folder.resolve()),protocol=protocol,protocol_sha256=coin.sha(folder/'protocol.json'),
        index_sha256=coin.sha(folder/'index.json'),diagnostic_sequences=48,timed_transactions=14832,
        sampling_script_sha256=protocol['script_sha256'],replay_script_sha256=coin.sha(__file__),results=result,
        limitations=['submit_us measures submit/enqueue only, not all request preparation',
            'cold_ms excludes build and deployment', 'no internal stage timing or physical residency attribution']))


def plot(summary, destination):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    rows=summary['results']
    labels=[f"{coin.ROUTES[r['route']]} / {['','transfer','split','merge'][r['operation']]} x{r['count']}" for r in rows]
    fig, ax=plt.subplots(figsize=(9,4.5))
    for i,r in enumerate(rows):
        stat=r['metrics']['ms']['relative_percent']; lo,hi=stat['ci95']; mid=stat['estimate']
        color='#168d91' if r['route']=='A' else '#8062b5'
        ax.plot([lo,hi],[i,i],color=color,lw=2)
        ax.plot(mid,i,'o',color=color)
    ax.axvline(0,color='#444444',ls='--',lw=1)
    ax.set(yticks=range(len(rows)),yticklabels=labels,xlabel='After minus before: steady latency (%)',
        title='OPT-011 R13: 12 paired blocks / probe-off software MMU')
    ax.invert_yaxis(); ax.grid(axis='x',alpha=.2)
    fig.text(.02,.01,'Dots: median paired changes; lines: block bootstrap 95% CI. Negative is faster.',fontsize=9)
    fig.tight_layout(rect=(0,.04,1,1));destination.parent.mkdir(parents=True,exist_ok=True)
    fig.savefig(destination);plt.close(fig)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--figure',type=Path)
    a=p.parse_args();replay(a.input,a.output)
    if a.figure: plot(coin.read_json(a.output),a.figure)
