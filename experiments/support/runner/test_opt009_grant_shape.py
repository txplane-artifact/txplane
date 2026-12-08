import json,tempfile,unittest
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
from pathlib import Path
from opt009_grant_shape import DEFAULT_POINTS,SCALES,entry_for,validate_points,generate_workspace,make_request
from opt009_grant_shape_oracle import expected_transition,verify_trace_evidence

class GrantShapeConfigurationTests(unittest.TestCase):
    def test_shared_quota_and_static_positions(self):
        self.assertEqual(validate_points(DEFAULT_POINTS),DEFAULT_POINTS)
        self.assertEqual(validate_points([(64,3),(16,12),(4,12),(2,12)]),[(64,3),(16,12),(4,12),(2,12)])
        for points in ([(3,1)],[(6,1)],[(66,1)],[(64,8)],[(64,4)],[(64,7)],[(4,13)],[(4,1),(4,1)]):
            with self.assertRaises(ValueError):validate_points(points)
        self.assertEqual(entry_for(4),2)
        self.assertEqual([entry_for(k) for k in SCALES],[0,1,2,3])
    def test_workspace_and_request_are_parameterized(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);work=generate_workspace(root,DEFAULT_POINTS)
            for member in ('e07_a','e07_b1'):
                data=tomllib.loads((work/'modules'/member/'Cargo.toml').read_text())
                manifest=data['package']['metadata']['txplane']['contract_manifest']
                entries=manifest['entries']
                self.assertEqual(manifest['creatable_object_types'], [] if member=='e07_a' else [61447,61448])
                if member=='e07_a':
                    self.assertEqual(manifest['object_type_imports'], [
                        dict(local_type_id=local, defining_contract='self::e07_b1', defining_type_id=local)
                        for local in (61447,61448)])
                    imports=manifest['call_imports']
                    self.assertEqual([c['import_id'] for c in imports],[0,1,2,3])
                    self.assertEqual([c['target_entry_id'] for c in imports],[0,1,2,3])
                self.assertEqual([len(e['object_slots']) for e in entries],[64,16,4,2])
                for e in entries:
                    slots=e['object_slots'];k=len(slots)
                    self.assertEqual([s['object_type_id'] for s in slots],[61447]*(k//2)+[61448]*(k//2))
            (root/'points.json').write_text(json.dumps({'schema':'e07-g03-gs-points-v2','points':DEFAULT_POINTS,'compiled_scales':SCALES}))
            request=make_request(root,[(16,12)],True)
            self.assertEqual(len(request['vectors']),4)
            self.assertEqual([len(v['recipe']['steps']) for v in request['vectors']],[1,2,2,2])
            self.assertEqual(len(make_request(root,[(2,1)],False)['vectors']),1)
            with self.assertRaises(ValueError):make_request(root,[(6,1)])
            (root/'points.json').write_text(json.dumps({'schema':'e07-g03-gs-points-v3','points':DEFAULT_POINTS,'compiled_scales':SCALES}))
            self.assertEqual(make_request(root,[(4,1)],False)['vectors'][0]['family'],'e07-g03-grant-shape-registered')
            (root/'points.json').write_text(json.dumps({'schema':'e07-g03-gs-points-v4','points':DEFAULT_POINTS,'compiled_scales':SCALES}))
            current=make_request(root,[(4,1)],True)
            self.assertEqual({v['family'] for v in current['vectors']},{'e07-g03-grant-shape-defined-writer'})
            self.assertEqual([len(v['recipe']['steps']) for v in current['vectors']],[1,2,2,2])
            (root/'points.json').write_text(json.dumps({'schema':'e07-g03-gs-points-v1','points':DEFAULT_POINTS}))
            with self.assertRaises(ValueError):make_request(root,[(4,1)])
    def test_oracle_uses_every_config_and_actual_call_count(self):
        objects=[]
        for i in range(2):
            for ident,kind,value in ((101+i,0x80000000,10+i),(201+i,0x80000001,i+1)):
                objects.append({'id':ident,'value':{'type':kind,'version':1,'owner':'account:42','bytes':list(value.to_bytes(4,'little'))}})
        after,checksum,changed=expected_transition(objects,4,8)
        self.assertEqual(int.from_bytes(bytes(after[101]['bytes']),'little'),18)
        self.assertEqual(int.from_bytes(bytes(after[102]['bytes']),'little'),27)
        self.assertEqual(checksum,48);self.assertEqual(changed,[101,102])
        short,token,_=expected_transition(objects,4,7)
        self.assertNotEqual(after,short);self.assertNotEqual(checksum,token)
        objects[-1]['value']['bytes']=[3,0,0,0]
        self.assertNotEqual(expected_transition(objects,4,8)[0],after)
        for obj in objects:
            obj['value']['type']=0x80000000+(obj['id']>=201)
        changed_state,_,_=expected_transition(objects,4,8,state_type=0x80000000,config_type=0x80000001)
        self.assertEqual(changed_state[101]['type'],0x80000000)
        with self.assertRaises(AssertionError):expected_transition(objects,4,8)

class GrantShapeTraceEvidenceTests(unittest.TestCase):
    def test_relocated_abi_uses_retrieved_module_bytes(self):
        from e07_g3_call_trace import request_abi
        from e07_security import sha

        with tempfile.TemporaryDirectory() as temp:
            build = Path(temp) / 'retrieved'
            build.mkdir()
            original = Path(temp) / 'original'
            module = build / 'grant_shape.txar'
            module.write_bytes(b'registered module')
            sealed = build / 'resolved.json'
            sealed.write_text(json.dumps(dict(security_abi=4, provider_dispatch='formal-v2',
                                              files={module.name: sha(module)})))
            marker = dict(path=str(original / sealed.name), sha256=sha(sealed), security_abi=4)
            vector = dict(recipe=dict(parameters=dict(security_build=marker)))
            request = dict(artifacts=dict(security_modules=[dict(input=dict(
                path=str(original / module.name), sha256=sha(module)))]))

            def retrieved(path):
                return build / Path(path).relative_to(original)

            self.assertEqual(request_abi(request, vector, artifact_resolver=retrieved), 4)
            module.write_bytes(b'changed after retrieval')
            with self.assertRaises(ValueError):
                request_abi(request, vector, artifact_resolver=retrieved)

    def test_actual_store_and_transport_mutations_fail_closed(self):
        import copy
        page=dict(object=9,view=3,slot=0,generation=2,va=1,perm=3,immutable=False)
        published=dict(kind='MemoryPublished',sequence=1,transaction=1000,pages=[page])
        store=dict(kind='ObjectStore',sequence=2,transaction=1000,mode='User',output=[120,86,52,18],access_address=4096,ids=[9],view=3,owner=0,generation=2)
        boundary=dict(kind='EcallEnter',sequence=3,transaction=1000,call=0x85000702)
        e=dict(observations=dict(vm=[published,store,boundary],meters=[dict(hcalls=[[0x85000702,160,0,True]])]))
        self.assertEqual(verify_trace_evidence(e,'host-reference',4,1,True)['host_packet_bytes'],160)
        for mutate in (lambda x:x['observations']['vm'].pop(1),lambda x:x['observations']['vm'][0]['pages'][0].update(va=2),lambda x:x['observations']['vm'][1].update(generation=1),lambda x:x['observations']['vm'][2].update(sequence=1),lambda x:x['observations']['meters'][0]['hcalls'][0].__setitem__(1,159),lambda x:x['observations']['meters'][0]['hcalls'].clear()):
            altered=copy.deepcopy(e);mutate(altered)
            with self.assertRaises(AssertionError):verify_trace_evidence(altered,'host-reference',4,1,True)

if __name__=='__main__':unittest.main()
