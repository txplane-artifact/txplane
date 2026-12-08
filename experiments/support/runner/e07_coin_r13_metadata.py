#!/usr/bin/env python3
"""R13 metadata boundary regression, separate from G4 performance USER code."""
import argparse
import os
import re
from pathlib import Path
import e07_coin as coin
from performance_host import exclusive

VALID_LENGTHS = (0, 1, 127, 128, 249, 250, 251, 1018)
CASES = tuple((n, 0) for n in VALID_LENGTHS) + ((4,6),(128,6),(1018,6),(1019,0),(4,1),(4,2),(4,3),(64,4),(256,5),(4,7))


def expected_checksum(length):
    body=[9];rest=length
    while True:
        low=rest & 127;rest >>= 7;body.append(low | (128 if rest else 0))
        if not rest: break
    body.extend(65+i%26 for i in range(length));body.extend((0,0,0))
    checksum=0
    for byte in body: checksum=(checksum*31+byte)&0xffffffff
    return checksum.to_bytes(4,'little').hex()


def run(before, after, bpa, driver, output, backend):
    output.mkdir(parents=True,exist_ok=False)
    env=os.environ|{'TXPLANE_MEMORY_BACKEND':backend}
    records=[];seen={}
    with exclusive():
        for route in ('A','C'):
            for length,mode in CASES:
                for revision,build in (('before',before),('after',after)):
                    label=f'{revision}-{route}-{length}-{mode}'
                    argv=[driver,'--bpa',bpa,'--module','borrow_probe','--function','register_probe',
                        '--param',str(length),'--param',str(mode),'--caller','0','--limit','50000000',
                        '--basic-coin','--kernel',build/route/'kernel.elf']
                    if route=='C': argv+=['--coin-function-module',build/'coin-function.txar']
                    valid=(mode==0 and length in VALID_LENGTHS) or mode==6
                    if not valid: argv+=['--expect-rejected']
                    coin.write(output/(label+'.command.json'),list(map(str,argv)))
                    log=output/(label+'.log');coin.run(argv,log,env)
                    text=log.read_text()
                    line=next(x for x in text.splitlines() if x.startswith('invoke: status='))
                    kind=re.search(r'failure_kind=(\S+)',line).group(1)
                    code=re.search(r'failure_code=(\S+)',line).group(1)
                    if valid:
                        assert 'status=Committed' in line
                        assert 'R13 metadata source and created object PASS' in text
                        returned=re.search(r'txplane-suite4-result-v1;returned=([0-9a-f]+)',line).group(1)
                        assert returned==expected_checksum(length), (label,returned)
                        created=re.findall(r'^invoke: created_object=\d+ owner=(\S+) object_type_id=(\d+) version=(\d+)$',text,re.M)
                        assert sorted(int(x[1]) for x in created)==[0x434f0002,0x434f0003,0x434f0008]
                        assert all(x[0]=='contract:100' and x[2]=='0' for x in created)
                    else:
                        assert 'status=Rejected' in line and 'invoke: rollback=PASS' in text
                        assert not re.search(r'^invoke: created_object=',text,re.M)
                        if mode==5:
                            assert kind=='UserPanic' and int(code)==0x52313301
                            assert 'R13 after metadata write' in text
                    semantic=(valid,kind,code)
                    key=(route,length,mode)
                    if key in seen: assert seen[key]==semantic, ('error classification changed',label,seen[key],semantic)
                    seen[key]=semantic
                    records.append(dict(revision=revision,route=route,length=length,mode=mode,committed=valid,
                        failure_kind=kind,failure_code=code,log=log.name,sha256=coin.sha(log)))
                    print('PASS',label,flush=True)
    coin.write(output/'verification.json',dict(status='PASS',backend=backend,cases=records,
        driver_sha256=coin.sha(driver),bpa_sha256=coin.sha(bpa),
        kernels={v:{r:coin.sha(b/r/'kernel.elf') for r in ('A','C')} for v,b in (('before',before),('after',after))},
        scope='same-position semantic equality, metadata/source/readback, boundary rejection and durable rollback; no timings'))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('before','after','bpa','driver','output'): p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--backend',choices=('software-mmu','host-mmu'),required=True)
    a=p.parse_args();run(*(getattr(a,n).resolve() for n in ('before','after','bpa','driver','output')),a.backend)
