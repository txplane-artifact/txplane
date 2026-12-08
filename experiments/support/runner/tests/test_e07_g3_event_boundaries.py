import copy,json,struct,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g3_event_boundaries import CASES,COUNTERFACTUALS,verify_executions,verify_trace


def fixture(case,probe):
    counter=case in COUNTERFACTUALS;previous=dict(objects=[],bindings=[],gas=dict(balance=1000,version=1));out=[]
    for i in range(1 if counter else 3):
        deny=not counter and case!='unbound' and i==1
        before=copy.deepcopy(previous);after=copy.deepcopy(before);after['gas']['balance']-=10;after['gas']['version']+=1;previous=after
        events=[] if counter or deny else [dict(contract=0,frame=0,type=1,payload=list(b'first'),topics=[]),dict(contract=0,frame=0,type=3 if i==1 else 2,payload=list(b'second'),topics=[])]
        r=dict(transaction=1000+i,status='Rejected(InvalidEffect)' if deny else 'Committed',failure=dict(code=0xffffffff if case=='request' else 77) if deny else None,gas=10,fee=dict(amount=10),events=events,changed=[],created=[],deleted=[],trace=['txplane-suite4-result-v1;returned='+('-' if deny else '07000000')])
        e=dict(before=before,after=after,receipt=r,observations=dict(vm=[],effects=[],meters=[],input=[]))
        if probe=='trace':
            count=0 if case in ('unbound','builtin-unactivated') else 3 if counter else 2 if case=='request' else 1
            calls=[]
            for j in range(count):
                event=2 if case=='request' else 3
                calls.append(dict(module_id=91 if counter else 96 if event==2 else 97,abi_status=0,input_hex='' if counter else None,borrowed=None if counter else dict(invocation_abi=4,descriptor_hex=struct.pack('<12I',4,48,event,0,0,0,0,0,0,0,0,0).hex()),output_hex=struct.pack('<2I',2,77).hex() if deny and j==count-1 else struct.pack('<2I',1,0).hex()))
            words=[0]*20;words[:3]=[int.from_bytes(b'SEV1','little'),1,80]
            if case=='request':words[12]=2;words[15]=4;words[14]=int(deny);words[3]=8 if deny else 0;words[7]=2;words[8]=1
            elif case in ('system-effect','entry-effect'):words[13]=1;words[3]=32 if deny else 0
            evidence=dict(security_invocations=dict(schema='txplane.security-invocations.v2',error=None,calls=calls),security_evidence_hex=struct.pack('<20I',*words).hex())
            r['trace'].append('txplane-workload-observation-v1;'+json.dumps(evidence))
        out.append(dict(role='activation-counterfactual' if counter else ('allow','deny','recovery')[i],execution=e))
    return out


class EventBoundaryOracleTests(unittest.TestCase):
    def test_four_cases_two_probes_and_activation_controls(self):
        for case in CASES+COUNTERFACTUALS:
            for probe in ('off','trace'):
                with self.subTest(case=case,probe=probe):self.assertEqual(verify_executions(fixture(case,probe),case,probe)['status'],'PASS')

    def test_off_rejects_diagnostics_and_event_rollback_mutations(self):
        original=fixture('system-effect','off')
        for mutation in ('partial-event','wrong-code','broken-history','missing-event','return','diagnostic'):
            bad=copy.deepcopy(original)
            if mutation=='partial-event':bad[1]['execution']['receipt']['events']=[dict(type=1)]
            elif mutation=='wrong-code':bad[1]['execution']['receipt']['failure']['code']=2
            elif mutation=='broken-history':bad[2]['execution']['before']['gas']['balance']+=1
            elif mutation=='missing-event':bad[0]['execution']['receipt']['events'].pop()
            elif mutation=='return':bad[0]['execution']['receipt']['trace']=['txplane-suite4-result-v1;returned=08000000']
            else:bad[0]['execution']['observations']['vm']=[dict(kind='ObjectStore')]
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):verify_executions(bad,'system-effect','off')

    def test_trace_rejects_fake_v4_identity_decision_and_handler_order(self):
        e=fixture('request','trace')[1]['execution']
        for mutation in ('module','event','decision','capture-error','schema','handler'):
            bad=copy.deepcopy(e);record=json.loads(bad['receipt']['trace'][-1].split(';',1)[1]);inv=record['security_invocations']
            if mutation=='module':inv['calls'][0]['module_id']=91
            elif mutation=='event':inv['calls'][0]['borrowed']['descriptor_hex']=struct.pack('<12I',4,48,1,0,0,0,0,0,0,0,0,0).hex()
            elif mutation=='decision':inv['calls'][-1]['output_hex']=struct.pack('<2I',1,0).hex()
            elif mutation=='capture-error':inv['error']='capture failed'
            elif mutation=='schema':inv['schema']='txplane.security-invocations.v1'
            else:
                words=list(struct.unpack('<20I',bytes.fromhex(record['security_evidence_hex'])));words[8]=words[7];record['security_evidence_hex']=struct.pack('<20I',*words).hex()
            bad['receipt']['trace'][-1]='txplane-workload-observation-v1;'+json.dumps(record)
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):verify_trace(bad,'request',True)

if __name__=='__main__':unittest.main()
