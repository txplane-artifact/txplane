#!/usr/bin/env python3
"""OPT-011 R13: same-position before/after using the existing G4 runner/oracle.

Three predeclared cells, builtin/module, 12 paired blocks, 1+2+100 calls.
All timings are probe-off; diagnostic and composition acceptance run separately.
The candidate's USER and host driver are shared by both versions. Only Kernel
and FUNCTION TXAR vary: the public wire protocol remains unchanged.
"""
import argparse
import json
import os
import statistics
from pathlib import Path

import e07_coin as coin
import e07_coin_reuse as reuse
from e07_g3_sampling import paired_ci
from performance_host import exclusive, snapshot, topology

CELLS = ((1, 1), (2, 8), (3, 8))
ROUTES = ('A', 'C')


def compare(before, after, output, cpu):
    builds = {'before': before, 'after': after}
    for build in builds.values():
        manifest = coin.read_json(build / 'manifest.json')
        for name, record in manifest['files'].items():
            assert coin.sha(build / name) == record['sha256'], (build, name)
    output.mkdir(parents=True, exist_ok=False)
    host = after / 'driver-off'
    diagnostic_host = after / 'driver-diagnostic'
    user = after / 'user.bpa'
    protocol = dict(schema='txplane.opt011.r13-paired.v1', cells=CELLS,
        routes={r: coin.ROUTES[r] for r in ROUTES}, blocks=12, cold=1, warmup=2, steady=100,
        probes='off', backend='software-mmu', loop='reference-with-step-quiet', cpu=cpu,
        topology=topology(cpu), window='run_next through receipt; excludes request preparation',
        sampling='paired AB/BA by block; route order and cell order rotate',
        comparison='after minus before within each position; not builtin minus module',
        common_user=dict(path=str(user), sha256=coin.sha(user)),
        common_host=dict(path=str(host), sha256=coin.sha(host)),
        diagnostic_host=dict(path=str(diagnostic_host), sha256=coin.sha(diagnostic_host)),
        builds={v:dict(path=str(b), manifest_sha256=coin.sha(b/'manifest.json'),
                       kernel_sha256={r:coin.sha(b/r/'kernel.elf') for r in ROUTES},
                       module_sha256=coin.sha(b/'coin-function.txar')) for v,b in builds.items()},
        script_sha256=coin.sha(__file__), stage_attribution='not measured')
    coin.write(output/'protocol.json', protocol)
    env = {k:v for k,v in os.environ.items() if k != 'TXPLANE_PERF_CPU'}
    env['TXPLANE_MEMORY_BACKEND'] = 'software-mmu'
    index = []

    def run(variant, route, op, count, block, diagnostic=False, short=False):
        name = f'{variant}-{route}-{op}-{count}-{block}-' + ('diag' if diagnostic else 'off')
        folder = output/name
        folder.mkdir()
        request = coin.request(builds[variant], route, op, count, diagnostic=diagnostic, quick=short)
        request.update(bpa=str(user), bpa_sha256=coin.sha(user))
        if not short: request.update(measured_transactions=100, warmup_transactions=2)
        coin.write(folder/'request.json', request)
        driver = diagnostic_host if diagnostic else host
        coin.run(['taskset','-c',str(cpu),driver,'--coin-sequence',folder/'request.json',folder/'raw.json'], folder/'run.log', env)
        raw = coin.read_json(folder/'raw.json')
        assert raw['driver_sha256'] == coin.sha(driver)
        assert raw['kernel_sha256'] == request['kernel_sha256']
        assert raw['bpa_sha256'] == request['bpa_sha256']
        assert raw['backend'] == 'software-mmu' and raw['formal_loop'] == 'reference-with-step-quiet'
        effects = reuse.verify(raw) if (op in reuse.SCENARIOS or op == 28) else coin.verify(raw)
        if diagnostic and (op in reuse.SCENARIOS or op == 28):
            reuse.verify_publication(raw)
            reuse.verify_progress(raw, route)
        assert len(effects) == (2 if short else 103)
        previous = 0
        for row in raw['transactions']:
            assert previous <= row['service_start_ns'] < row['service_end_ns']
            previous = row['service_end_ns']
        item = dict(variant=variant, route=route, operation=op, count=count, block=block,
                    diagnostic=diagnostic, short=short, raw=str((folder/'raw.json').relative_to(output)),
                    sha256=coin.sha(folder/'raw.json'))
        if not diagnostic and not short:
            steady = [t for t in raw['transactions'] if t['role']=='measure']
            assert len(steady)==100
            item.update(ms=statistics.median((t['service_end_ns']-t['service_start_ns'])/1e6 for t in steady),
                instructions=statistics.median(t['receipt']['native_instructions'] for t in steady),
                gas=statistics.median(t['receipt']['gas_consumed'] for t in steady))
        index.append(item)
        coin.write(output/'index.json', index)
        print('PASS', name, flush=True)
        return effects

    with exclusive():
        protocol['host_before'] = snapshot(cpu)
        # Correctness first: actual lifecycle, nonempty rollback and permission
        # failures use the existing independent G4 composition oracle.
        for op,count in (*CELLS, *((op,8) for op in reuse.SCENARIOS), (28,8)):
            expected = None
            for route in ROUTES:
                for variant in builds:
                    effects=run(variant,route,op,count,'admission',True,True)
                    if expected is None: expected=effects
                    assert effects==expected, ('semantic mismatch',variant,route,op,count)
        for block in range(12):
            cells = CELLS[block%3:] + CELLS[:block%3]
            for op,count in cells:
                expected = None
                for route in ROUTES[::1 if block%2==0 else -1]:
                    for variant in (('before','after') if block%2==0 else ('after','before')):
                        effects=run(variant,route,op,count,block)
                        if expected is None: expected=effects
                        assert effects==expected, ('timed business mismatch',variant,route,op,count,block)
        protocol['host_after'] = snapshot(cpu)
        coin.write(output/'protocol.json',protocol)
    results=[]
    for op,count in CELLS:
        for route in ROUTES:
            rows={v:sorted((x for x in index if x['variant']==v and x['route']==route and x['operation']==op and x['count']==count and not x['short']),key=lambda x:x['block']) for v in builds}
            values={v:[x['ms'] for x in rr] for v,rr in rows.items()}
            assert all(len(v)==12 for v in values.values())
            result=dict(operation=op,count=count,route=route,blocks=values,
                median_ms={v:statistics.median(xs) for v,xs in values.items()},
                delta_ms=paired_ci(values['after'],values['before']),
                relative_percent=paired_ci([100*(a/b-1) for a,b in zip(values['after'],values['before'])],[0]*12),
                instructions={v:statistics.median(x['instructions'] for x in rr) for v,rr in rows.items()},
                gas={v:statistics.median(x['gas'] for x in rr) for v,rr in rows.items()})
            results.append(result)
    coin.write(output/'statistics.json',dict(status='PASS',protocol_sha256=coin.sha(output/'protocol.json'),
        index_sha256=coin.sha(output/'index.json'),results=results,
        timed_transactions=12*len(CELLS)*len(ROUTES)*2*103, diagnostic_sequences=sum(x['diagnostic'] for x in index)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('before','after','output'): parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--cpu',type=int,required=True)
    args=parser.parse_args()
    compare(args.before.resolve(),args.after.resolve(),args.output.resolve(),args.cpu)


if __name__=='__main__': main()
