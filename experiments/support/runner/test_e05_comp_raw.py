"""Small adversarial audit over real E05 COMP raw; never rewrites evidence."""
import copy
import json
from pathlib import Path
import struct
from unittest.mock import patch

import e05_comp_oracle as oracle
from real_evidence import require


def audit(output):
    output=Path(output)
    request=json.loads((output/'request.json').read_text())
    limits=oracle.build_limits(output)
    prefix='txplane-workload-observation-v1;'
    original={name:json.loads((output/'raw'/f'0-{case}-0.json').read_text()) for name,case in
        (('deny','callback-wrong-caller-contract'),('allow','all-bound-callback'),
         ('effect','effect-repeated-callback'),('native','base-callback'))}
    for raw in original.values(): oracle.inspect(raw, limits)

    def module(raw,field):
        traces=raw['receipt']['trace']
        index=next(i for i,t in enumerate(traces) if t.startswith(prefix))
        observation=json.loads(traces[index][len(prefix):])
        call=observation['security_invocations']['calls'][0]
        value=bytearray.fromhex(call[field])
        if field=='input_hex': struct.pack_into('<I',value,8,999)
        elif field=='config_hex': value[-1]^=1
        else: struct.pack_into('<I',value,0,0)
        call[field]=value.hex()
        traces[index]=prefix+json.dumps(observation,separators=(',',':'))

    def forged_failure(raw,field='frame',value=999):
        raw['receipt']['failure'][field]=value
        material=bytearray(raw['observations']['failure_materials'][0])
        struct.pack_into('<I',material,4*('kind','code','frame','contract').index(field),value)
        raw['observations']['failure_materials'][0]=list(material)

    def forged_return(raw):
        traces=raw['receipt']['trace']
        index=next(i for i,t in enumerate(traces) if t.startswith('txplane-suite4-result-v1;returned='))
        traces[index]='txplane-suite4-result-v1;returned=ffffffff'

    cases={
        'failure-frame':('deny',lambda r:r['receipt']['failure'].__setitem__('frame',999)),
        'failure-contract':('deny',lambda r:r['receipt']['failure'].__setitem__('contract',999)),
        'consistent-wrong-failure-source':('deny',forged_failure),
        'effect-failure-code':('effect',lambda r:forged_failure(r,'code',81)),
        'effect-failure-frame':('effect',lambda r:forged_failure(r,'frame',999)),
        'effect-failure-contract':('effect',lambda r:forged_failure(r,'contract',999)),
        'effect-failure-kind':('effect',lambda r:forged_failure(r,'kind',1)),
        'typed-business-return':('allow',forged_return),
        'transaction-wire':('deny',lambda r:r.__setitem__('input',[0])),
        'unwritten-state-change':('allow',lambda r:r['after'][5]['value'].__setitem__('bytes',[0,0,0,0])),
        'read-only-callback-write':('allow',lambda r:next(o for o in r['after'] if o['id']==59015)['value'].__setitem__('bytes',[0,0,0,0])),
        'cross-domain-type-alias':('allow',lambda r:next(o for o in r['before'] if o['id']==59004)['value'].__setitem__('type',0x80000001)),
        'missing-read-only-callback':('allow',lambda r:r.__setitem__('before',[o for o in r['before'] if o['id']!=59015])),
        'receipt-changed-ids':('allow',lambda r:r['receipt'].__setitem__('changed',[59008])),
        'event-frame':('allow',lambda r:r['receipt']['events'][0].__setitem__('frame',999)),
        'gas-debit':('allow',lambda r:r['gas_after'].__setitem__('balance',r['gas_after']['balance']-1)),
        'receipt-gas':('allow',lambda r:r['receipt'].__setitem__('gas',0)),
        'module-input':('allow',lambda r:module(r,'input_hex')),
        'module-config':('allow',lambda r:module(r,'config_hex')),
        'module-return':('allow',lambda r:module(r,'output_hex')),
        'missing-publication':('allow',lambda r:r['observations'].__setitem__('vm',[
            e for e in r['observations']['vm'] if not(e['kind']=='MemoryPublished' and e['owner']==2)])),
        'missing-native-root-validation':('native',lambda r:r['observations'].__setitem__('vm',[
            e for e in r['observations']['vm'] if not(e['kind']=='KernelCheckpoint' and e['call']==14)])),
        'missing-native-child-validation':('allow',lambda r:r['observations'].__setitem__('vm',[
            e for e in r['observations']['vm'] if not(e['kind']=='KernelCheckpoint' and e['call']==9)])),
        'missing-staged-grants':('allow',lambda r:r['observations'].__setitem__('vm',[
            e for e in r['observations']['vm'] if not(e.get('write') and e['write']['tag']==12)])),
        'missing-pinned-caller':('allow',lambda r:r['observations'].__setitem__('vm',[
            e for e in r['observations']['vm'] if not(e.get('write') and e['write']['tag']==13)])),
        'missing-module-transfer':('allow',lambda r:r['observations'].__setitem__('vm',[
            e for e in r['observations']['vm'] if not(e['kind']=='KernelCheckpoint' and e['call']==51)])),
        'missing-terminal-workload':('allow',lambda r:r.__setitem__('vm_terminal_workloads',[])),
    }
    results=[]
    for name,(source,mutate) in cases.items():
        raw=copy.deepcopy(original[source]);mutate(raw)
        try: oracle.inspect(raw, limits)
        except ValueError as error: results.append(dict(name=name,status='PASS',rejection=str(error)))
        else: raise ValueError('COMP oracle accepted altered evidence: '+name)

    # Isolate the manifest guard: execution semantics above use unmodified real
    # raw, while these synthetic envelopes test only sample ID/field coupling.
    def sample_alias():
        changed=copy.deepcopy(request);changed['samples'][0]['seed']=999
        samples={s['id']:s for s in request['samples']}
        def read(path,*args,**kwargs):
            if path==output/'request.json': return json.dumps(changed)
            sample=samples[path.stem]
            return json.dumps(dict(sample=sample,kernel_sha256=request['artifacts']['kernel.elf'],
                producer_sha256=request['artifacts']['producer'],bpa_sha256=request['artifacts'][sample['binding']+'.bpa'],
                security_sha256={name:request['artifacts']['security-modules/'+name+'.txar'] for name in
                    ('no_reentry','callback_topology_guard','grant_shape_guard','effect_commitment_guard','fault_probe')}))
        with patch.object(Path,'read_text',read),patch.object(oracle,'inspect',lambda raw,limits:{}), \
                patch.object(oracle,'build_limits',lambda output:limits), \
                patch.object(oracle,'coverage',lambda sample,row:None):
            report=oracle.verify(output)
        require(report['status']=='FAIL' and report['failures']==[
            dict(sample=changed['samples'][0]['id'],reason='sample fields differ from frozen obligation')],
            'sample alias did not fail at the fixed manifest boundary')
    sample_alias()
    results.append(dict(name='sample-alias',status='PASS',rejection='sample fields differ from frozen obligation'))
    return dict(schema='txplane.e05-comp-tamper.v1',status='PASS',checks=len(results),results=results)


if __name__=='__main__':
    import sys
    print(json.dumps(audit(Path(sys.argv[1])),indent=2))
