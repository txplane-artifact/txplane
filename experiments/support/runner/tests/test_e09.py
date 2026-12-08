"""Admission and routing regressions. No synthetic scientific pass."""
import copy
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SUPPORT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SUPPORT))
spec=importlib.util.spec_from_file_location('e09_test_runner',SUPPORT/'main.py')
r=importlib.util.module_from_spec(spec);sys.modules[spec.name]=r;spec.loader.exec_module(r)
import e09_batch
from e09_oracle import transaction_bytes


class ApplicationTests(unittest.TestCase):
    def test_meter_includes_declared_object_body_bytes(self):
        from e01_oracle import meter
        prices=r.read(r.EXP/'e01-functional/expected/w-smoke-v1.json')
        execution=dict(meter=dict(instructions=[1,0,0],hcalls=[],instruction_failed=False,failed_instruction=None),
            terminal=dict(class_='Completed',gas_left=82),gas_limit=100,vm_events=[],host_events=[],
            effect_stages=[{'objects':[{'length':16}]}],
            receipt=dict(events=[],gas_consumed=18,fee=dict(gas_object=90,gas_used=18,amount=18)),
            before={'gas':{'id':90,'balance':100,'version':0}},after={'gas':{'id':90,'balance':82,'version':1}})
        execution['terminal']['class']=execution['terminal'].pop('class_')
        self.assertEqual(meter(execution,prices),18)
        execution['effect_stages'][0]['objects'][0]['length']=0
        with self.assertRaisesRegex(ValueError,'independent meter'):
            meter(execution,prices)
        execution['effect_stages'][0]['objects']=[]
        self.assertEqual(meter(execution,prices,declared_object_bytes=16),18)
        execution['effect_stages'][0]['objects']=[{'length':32}]
        with self.assertRaisesRegex(ValueError,'quote smaller'):
            meter(execution,prices,declared_object_bytes=16)

    def test_summary_inventory_matches_current_source(self):
        import ast, json
        source=ast.parse((r.ROOT/'vm/scripts/test_e2e_summary_policy.py').read_text())
        inventory=[f'{cls.name}.{method.name}' for cls in sorted((n for n in source.body if isinstance(n,ast.ClassDef)),key=lambda n:n.name)
                   for method in sorted((n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name.startswith('test_')),key=lambda n:n.name)]
        expected=r.read(r.EXP/'e08-consistency/expected/summary-policy.json')['tests']
        self.assertEqual(expected,inventory)

    def test_registry_and_native_admission(self):
        e=next(e for e in r.registries() if e['id']=='E09')
        c=next(c for c in e['case_configs'] if c['id']=='E09-TRANSFER')
        config=r.resolved(e,c,r.profile_config('quick'))
        r.executable(config)
        self.assertGreaterEqual(config['profile']['timeout_seconds'],300)
        for field,value in [('command',['true']),('claim_role','claim'),('fixture_kind','synthetic')]:
            altered=copy.deepcopy(config);altered['case'][field]=value
            with self.assertRaises(ValueError):r.executable(altered)
        config['profile']['paper_candidate']=True
        with self.assertRaises(ValueError):r.executable(config)

    def test_cli_routes_native_batches_without_losing_fixture_runs(self):
        for target,module in [('E08','e08_batch'),('E09','e09_batch')]:
            with patch(module+'.lifecycle',return_value=17) as lifecycle:
                self.assertEqual(r.cli(['all',target,'--batch-id','routing']),17)
                self.assertEqual(lifecycle.call_args.args[0].batch_id,'routing')
        with patch('e09_batch.lifecycle', return_value=0) as lifecycle:
            self.assertEqual(r.cli(['all','--case','E09-TRANSFER']),0)
            lifecycle.assert_called_once()
        with self.assertRaises(ValueError):
            r.cli(['all','E08','--case','E08-HARNESS','--batch-id','invalid'])

    def test_counter_core_admitted_without_full_gate_credit(self):
        e=next(e for e in r.registries() if e['id']=='E09')
        c=next(c for c in e['case_configs'] if c['id']=='E09-COUNTER')
        config=r.resolved(e,c,r.profile_config('quick'));r.executable(config)
        self.assertIn('no trusted transaction-sender API',c['known_failure'])
        self.assertIn('experiments/workloads/w-app-counter-v1/guest.rs',config['input_sha256'])
        altered=copy.deepcopy(config);altered['case']['contract']='E09-TRANSFER-v1'
        with self.assertRaises(ValueError): r.executable(altered)

    def test_new_application_cases_freeze_their_own_module_and_business_vectors(self):
        import e09_cases
        experiment = next(e for e in r.registries() if e['id'] == 'E09')
        cases = {c['id']: c for c in experiment['case_configs']}
        self.assertEqual(set(cases), set(e09_cases.NAMES))
        for case, count in [('E09-COIN', 5), ('E09-PTB', 5), ('E09-KIOSK', 8), ('E09-CLMM', 6),
                            ('E09-VAULT', 18), ('E09-LENDING', 23), ('E09-NAME-SERVICE', 25), ('E09-ORDERBOOK', 23),
                            ('E09-LIQUID-STAKING', 24), ('E09-FLASH-COMPOSE', 13), ('E09-GOVERNANCE', 35), ('E09-BRIDGE', 22),
                            ('E09-BRIDGE-CALL', 25), ('E09-ELECTION', 27), ('E09-PREDICTION-MARKET', 26),
                            ('E09-SWAP-AGGREGATOR', 16), ('E09-POLICY-TRANSFER', 14),
                            ('E09-MERKLE-CLAIM', 13), ('E09-VERSIONED-CONFIG', 17),
                            ('E09-LIQUIDATION-CALLBACK', 15), ('E09-SMART-WALLET', 15),
                            ('E09-PRICE-ORACLE', 23), ('E09-CDP-STABLECOIN', 19), ('E09-PERPS', 20),
                            ('E09-CHAIN-GAME', 13)]:
            with self.subTest(case=case):
                config = r.resolved(experiment, cases[case], r.profile_config('quick'))
                r.executable(config)
                spec_path = e09_cases.specification(case)
                self.assertIn(spec_path, config['input_sha256'])
                spec = r.read(r.ROOT / spec_path)
                self.assertEqual((spec['case_id'], len(spec['steps'])), (case, count))
                sources = [p for p in config['input_sha256'] if '/contracts/modules/' in p and p.endswith('.rs')]
                self.assertEqual(set(sources), {f"experiments/e09-application/contracts/modules/{member}/src/lib.rs" for member in e09_cases.members(case)})

    def test_application_vectors_conserve_assets_and_claims_at_every_step(self):
        from e09_scenarios import address, conservation, initial, words
        for name in ('vault', 'lending', 'name_service', 'orderbook', 'liquid_staking', 'flash_compose', 'governance',
                     'bridge', 'bridge_call', 'election', 'prediction_market', 'swap_aggregator',
                     'policy_transfer', 'merkle_claim', 'versioned_config', 'liquidation_callback',
                     'smart_wallet', 'price_oracle', 'cdp_stablecoin', 'perps', 'chain_game'):
            with self.subTest(case=name):
                spec = r.read(r.EXP / f'e09-application/expected/{name}-v1.json')
                state = initial(spec)
                objects = {o['id']: o for o in state['objects']}
                clock = [22, 33]
                conservation(state['objects'], spec)
                for step in spec['steps']:
                    next_clock = step.get('clock', clock)
                    self.assertTrue(all(a <= b for a, b in zip(clock, next_clock)))
                    clock = next_clock
                    if 'failure' in step['expect']:
                        self.assertFalse(step['expect'].get('updates'))
                        self.assertFalse(step['expect'].get('events'))
                    for update in step['expect'].get('updates', []):
                        obj = objects[update['id']]
                        obj['version'] += 1
                        if 'words' in update:
                            obj['bytes'] = list(words(update['words']))
                        if 'recipient' in update:
                            obj['owner'] = address(update['recipient'])
                    conservation(list(objects.values()), spec)

    def test_application_invariants_detect_unbacked_assets_and_claims(self):
        from e09_scenarios import conservation, initial, words
        # Change a non-cash liability/identity while keeping total cash unchanged.
        changes = {'vault': (101, [1]), 'lending': (101, [0, 1, 0, 2]),
                   'liquid_staking': (101, [0, 1, 1000, 22, 0, 0, 0]),
                   'flash_compose': (101, [1000, 1, 0]),
                   'governance': (102, [1, 0, 24, 60, 0, 0, 0, 1, 25, 60, 40]),
                   'bridge': (102, [1, 0, 1, 1, 0]),
                   'bridge_call': (103, [100, 50, 1]),
                   'election': (101, [1, 7, 10]),
                   'prediction_market': (102, [1000, 1, 0, 500, 0, 0]),
                   'swap_aggregator': (101, [1000, 0, 1000, 0, 2, 100]),
                   'policy_transfer': (101, [2, 80, 22, 0, 1]),
                   'merkle_claim': (102, [35, 0]),
                   'versioned_config': (101, [1, 2, 3, 5, 24]),
                   'liquidation_callback': (101, [50, 110, 0, 4, 10]),
                   'smart_wallet': (101, [9001, 3, 0, 100, 0, 0]),
                   'price_oracle': (102, [9002, 7, 0, 0, 200, 0]),
                   'cdp_stablecoin': (101, [1000, 0, 3, 0, 0, 0, 3]),
                   'perps': (103, [240, 240, 0, 0, 1, 0, 0]),
                   'chain_game': (101, [1]),
                   'orderbook': (102, [2, 1, 0, 1, 5, 10] + [0]*15),
                   'name_service': (101, [371, 42, 42, 24, 371, 43, 43, 24])}
        for name, (object_id, values) in changes.items():
            with self.subTest(case=name):
                spec = r.read(r.EXP / f'e09-application/expected/{name}-v1.json')
                objects = initial(spec)['objects']
                next(o for o in objects if o['id'] == object_id)['bytes'] = list(words(values))
                with self.assertRaises(ValueError):
                    conservation(objects, spec)

    def test_new_financial_scenarios_require_staged_event_rollback_and_recovery(self):
        for name in ('vault', 'lending', 'orderbook', 'liquid_staking'):
            spec = r.read(r.EXP / f'e09-application/expected/{name}-v1.json')
            staged = [(i, s) for i, s in enumerate(spec['steps']) if s['expect'].get('tentative_events')]
            self.assertEqual(len(staged), 1)
            i, step = staged[0]
            self.assertIn('failure', step['expect'])
            self.assertNotIn('failure', spec['steps'][i + 1]['expect'])
            self.assertGreater(len(spec['steps'][i + 1]['expect']['updates']), 1)

    def test_retired_marketplace_is_not_admitted(self):
        import e09_cases
        self.assertNotIn('E09-MARKETPLACE', e09_cases.NAMES)
        self.assertFalse((r.EXP/'e09-application/contracts/modules/app_marketplace/src/lib.rs').exists())
        self.assertIn('E09-KIOSK', e09_cases.NAMES)

    def test_flash_composition_has_separate_domains_and_bound_pools(self):
        import e09_cases
        spec = r.read(r.EXP/'e09-application/expected/flash_compose-v1.json')
        self.assertEqual(tuple(spec['members']),e09_cases.members('E09-FLASH-COMPOSE'))
        bound = [o['bound'][0] for o in spec['objects'] if 'bound' in o]
        self.assertEqual(len(set(bound)),3)
        for member in spec['members']:
            manifest=r.tomllib.loads((r.EXP/f'e09-application/contracts/modules/{member}/Cargo.toml').read_text())
            self.assertEqual(manifest['package']['metadata']['txplane']['contract_manifest']['member_index'],0)
        steps={s['name']:s for s in spec['steps']}
        for name in ('fee-underpayment','reentrant-borrow','second-protocol-slippage-rollback','profit-check-after-repayment-rollback'):
            self.assertGreater(steps[name]['expect']['calls'],1)
            self.assertIn('failure',steps[name]['expect'])
        self.assertEqual(steps['recover-full-cross-protocol-loan']['expect']['calls'],6)

    def test_bridge_domains_and_signature_bytes_are_frozen(self):
        import struct
        spec = r.read(r.EXP/'e09-application/expected/bridge-v1.json')
        steps={s['name']:s for s in spec['steps']}
        lock=steps['source-lock-before-relay'];mint=steps['destination-mints-after-authentication']
        message=struct.pack('<8Q',*lock['expect']['events'][0])
        packet=struct.pack('<32I',*mint['program'])
        self.assertEqual(packet[:64],message)
        self.assertEqual(len(packet[64:]),64)
        self.assertNotEqual(lock['module'],mint['module'])
        for name,code in [('wrong-signer',1092),('altered-signed-amount',1092),('replay-to-same-destination',1094),('relay-before-confirmation',1093)]:
            self.assertEqual(steps[name]['expect']['failure'],code)
        self.assertEqual(lock['expect']['updates'][0]['id'],101)
        self.assertEqual(mint['expect']['updates'][0]['id'],102)

    def test_governance_delivery_matches_source_and_retries_identical_bytes(self):
        import struct
        spec = r.read(r.EXP / 'e09-application/expected/bridge_call-v1.json')
        steps = {s['name']: s for s in spec['steps']}
        for approval, delivery in [('approve-and-emit-first', 'relay-applies-independent-vault'),
                                   ('approve-and-emit-second', 'retry-identical-message-after-repayment')]:
            packet = struct.pack('<32I', *steps[delivery]['program'])
            self.assertEqual(packet[:64], struct.pack('<8Q', *steps[approval]['expect']['events'][0]))
            self.assertEqual(steps[delivery]['expect']['events'][0]['module'], 'app_bridge_vault')
        self.assertEqual(steps['target-refusal-rolls-back-delivery']['program'],
                         steps['retry-identical-message-after-repayment']['program'])

    def test_name_expiration_is_node_time_and_reclaim_resets_address(self):
        spec = r.read(r.EXP / 'e09-application/expected/name_service-v1.json')
        steps = {s['name']: s for s in spec['steps']}
        self.assertTrue(spec['trusted_clock'])
        self.assertEqual(steps['new-owner-renew']['expect']['updates'][0]['words'][3], 26)
        self.assertEqual(steps['resolve-at-expiry']['clock'][0], 26)
        self.assertEqual(steps['resolve-at-expiry']['expect']['failure'], 1032)
        self.assertEqual(steps['reclaim-clears-old-resolution']['expect']['updates'][0]['words'][:4], [371, 42, 42, 27])

    def test_counter_wire_contains_no_sender_provided_object(self):
        from e09_counter_oracle import transaction_bytes as encode
        state={'gas':[{'version':3},{'version':4}]}
        step=dict(caller=42,mode=0,delta=1,limit=5000000)
        tx=encode(step,state,2)
        self.assertEqual(tx[:6],b'TXPL\x00\x08')
        self.assertEqual(tx[-4:],bytes(4))
        for key,value in [('caller',43),('delta',2**64-1),('mode',1),('limit',100)]:
            self.assertNotEqual(tx,encode(step|{key:value},state,2))

    def test_counter_authorization_inputs_are_encoded_and_followed_by_recovery(self):
        import struct
        from e09_counter_oracle import transaction_bytes as encode
        spec=r.read(r.EXP/'e09-application/expected/counter-v1.json')
        self.assertTrue(spec['authorization_inputs'])
        state={'gas':[{'version':3},{'version':4}], 'objects':[
            {'id':id,'value':{'version':version}} for id,version in ((101,10),(102,0),(103,1))]}
        attacks=[]
        for i,step in enumerate(spec['steps']):
            if 'input_object' not in step:continue
            attacks.append(step['name'])
            tx=encode(step,state,i+2)
            version=step.get('input_version',next(o['value']['version'] for o in state['objects'] if o['id']==step['input_object']))
            self.assertEqual(tx[-21:],struct.pack('>IQQB',1,step['input_object'],version,3))
            self.assertEqual(spec['steps'][i+1]['name'],'recovery-'+step['name'])
            self.assertEqual(spec['steps'][i+1]['expect'],'commit')
        self.assertEqual(attacks,['direct-bound-state','stale-input','foreign-object'])

    def test_transaction_wire_binds_sender_version_and_budget(self):
        state={'objects':[{'value':{'version':7}}],'gas':[{'version':3},{'version':4}]}
        step=dict(caller=42,version='current',recipient=43,mode=0,limit=5000000)
        original=transaction_bytes(step,state,2)
        self.assertEqual(original[:6],b'TXPL\x00\x08')
        for key,value in [('caller',43),('version',0),('recipient',42),('mode',1),('limit',100)]:
            self.assertNotEqual(original,transaction_bytes(step|{key:value},state,2))


if __name__=='__main__':unittest.main()
