#!/usr/bin/env python3
"""R13 cross-domain continuation: reuse G7's real split/return/merge oracle.

Correctness only. Same USER and driver across old/new Kernel and Coin TXAR;
ordinary VM execution, either MMU, no G7 execution-organization variant.
"""
import argparse
import os
from pathlib import Path
import e07_coin as coin
from e07_g7_lifecycle import verify, COIN_TYPE
from performance_host import exclusive


def business(raw, receipts):
    # Gas and immutable provider catalogs legitimately differ across builds.
    # The existing oracle checks their own continuity and exact fee settlement.
    return [dict(role=row['role'], coins=[o for o in row['state']['objects'] if o['type']==COIN_TYPE],
        allocation=row['state']['next_object_id'], status=receipt['status'],
        created=receipt['created_objects'], deleted=receipt['deleted_objects'],
        changed=receipt['changed_objects'], events=receipt['events'], failure=receipt['failure'])
        for row,receipt in zip(raw['transactions'],receipts)]


def run(before, after, fixture, driver, output, backend):
    output.mkdir(parents=True,exist_ok=False)
    index=[];shared={};env=os.environ|{'TXPLANE_MEMORY_BACKEND':backend}
    with exclusive():
        for scenario in range(13):
            for route in ('A','C'):
                for revision,build in (('before',before),('after',after)):
                    label=f'{revision}-{route}-{scenario}'
                    request=dict(schema='txplane.execution-lifecycle.request.v2',sequence_id=label,
                        bpa=str(fixture/'guest.bpa'),bpa_sha256=coin.sha(fixture/'guest.bpa'),
                        kernel=str(build/route/'kernel.elf'),kernel_sha256=coin.sha(build/route/'kernel.elf'),
                        memory_backend=backend,scenario=scenario,diagnostics=False)
                    if route=='C': request['coin_module']=dict(path=str(build/'coin-function.txar'),sha256=coin.sha(build/'coin-function.txar'))
                    if scenario in (10,12):
                        name='effect_guard' if scenario==10 else 'call_guard'
                        request[name]=dict(path=str(fixture/(name+'.txar')),sha256=coin.sha(fixture/(name+'.txar')))
                    req=output/(label+'.request.json');rawpath=output/(label+'.json')
                    coin.write(req,request)
                    coin.run([driver,'--execution-lifecycle-sequence',req,rawpath],output/(label+'.log'),env)
                    raw=coin.read_json(rawpath)
                    assert raw['request_sha256']==coin.sha(req)
                    assert raw['driver_sha256']==coin.sha(driver)
                    assert raw['compiled']==dict(reference_paths=False,execution_mode='production',probe_mode='off')
                    receipts=verify(raw,request);projection=business(raw,receipts)
                    if scenario in shared: assert shared[scenario]==projection,('business differs',label)
                    shared[scenario]=projection
                    index.append(dict(revision=revision,route=route,scenario=scenario,raw=rawpath.name,
                        sha256=coin.sha(rawpath),request_sha256=coin.sha(req),status='PASS'))
                    coin.write(output/'index.json',index)
                    print('PASS',label,flush=True)
    coin.write(output/'verification.json',dict(status='PASS',backend=backend,sequences=len(index),
        transactions=len(index)*4,scope='semantic acceptance only, no performance claims',
        script_sha256=coin.sha(__file__),oracle_sha256=coin.sha(Path(__file__).with_name('e07_g7_lifecycle.py')),
        driver_sha256=coin.sha(driver),bpa_sha256=coin.sha(fixture/'guest.bpa'),
        index_sha256=coin.sha(output/'index.json'),cases=index))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('before','after','fixture','driver','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--backend',choices=('software-mmu','host-mmu'),required=True)
    a=p.parse_args();run(*(getattr(a,n).resolve() for n in ('before','after','fixture','driver','output')),a.backend)
