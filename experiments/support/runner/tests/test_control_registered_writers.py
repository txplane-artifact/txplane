"""Pure checks of defining-domain boundaries; no compiler or transaction."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))
import control_oracle as oracle
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

spec = importlib.util.spec_from_file_location('e04_prepared_guests', ROOT / 'contract-examples/txplane_control_security/generate.py')
guests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guests)


class RegisteredWriters(unittest.TestCase):
    def test_root_shape_matches_bound_then_argument_grant_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary) / 'fixture'
            for member in guests.materialize(ROOT, workspace, 'core'):
                manifest = tomllib.loads((member / 'Cargo.toml').read_text())['package']['metadata']['txplane']['contract_manifest']
                out = member / 'out'
                out.mkdir()
                for name in (member.name + '.so', member.name + '.so.provenance.json',
                             member.name + '_struct_layouts.yaml'):
                    (out / name).write_text('fixture only')
                (out / 'package.abi').write_text(json.dumps([dict(metadata=[dict(
                    key=list(b'txplane.contract-manifest.v1'),
                    value=list(json.dumps(dict(manifest=manifest)).encode()))])]))
            bound = guests.bind_guards(workspace, Path(temporary) / 'selected', 'core')
            abi = json.loads((bound[0] / 'out/package.abi').read_text())
            manifest = json.loads(bytes(abi[0]['metadata'][0]['value']))['manifest']
            guard = next(g for g in manifest['entries'][0]['security_bindings'] if g['module_id'] == 93)
            # Kernel seeds the worker's bound object before the caller's input.
            self.assertEqual(struct.unpack('<6I', bytes(guard['config'])),
                             (2, 2, 0x80000004, 3, 0x80000000, 3))

    def test_every_normal_writer_defines_its_type_and_foreign_views_are_readonly(self):
        expected = {'core': [0, 1, 0, 0, 0], 'swap': [0, 2, 3, 4, 1],
                    'liquidation': [1, 3, 5, 1, 2]}
        for workload, owners in expected.items():
            with tempfile.TemporaryDirectory() as temporary:
                members = guests.materialize(ROOT, Path(temporary) / 'fixture', workload)
                declarations = {}
                for role, member in enumerate(members):
                    meta = tomllib.loads((member / 'Cargo.toml').read_text())['package']['metadata']['txplane']['contract_manifest']
                    for local in meta['creatable_object_types']:
                        self.assertNotIn(local, declarations)
                        declarations[local] = role
                    imports = {v['local_type_id']: v for v in meta.get('object_type_imports', [])}
                    for entry in meta['entries']:
                        for slot in entry.get('object_slots', []):
                            local = slot['object_type_id']
                            owner = owners[local - 61447]
                            if owner != role:
                                self.assertEqual(imports[local]['defining_contract'], 'self::' + guests.GRAPHS[workload][owner])
                                self.assertEqual(slot['policy_id'], 1)
                                self.assertEqual(slot['source'], 'sender_provided')
                self.assertEqual(declarations, {61447+i: role for i, role in enumerate(owners)})

    def test_callback_writes_only_market_bound_settlement(self):
        self.assertEqual(guests.entry_slots('liquidation', 1, 1), [(0, True), (3, True)])
        self.assertEqual(guests.entry_slots('liquidation', 4), [(3, False)])
        self.assertEqual(guests.rights('liquidation', 4, 0, 3), 1)
        self.assertEqual(guests.rights('liquidation', 5, 0, 3), 1)
        self.assertEqual(guests.rights('liquidation', 1, 1, 3), 3)
        # The isolated Grant upper-bound probe retains defining-code authority.
        self.assertEqual(guests.call_targets('core', 0)[1], (1, 1))
        self.assertEqual(guests.call_targets('core', 1)[0], (0, 1))
        self.assertEqual(guests.rights('core', 1, 1, 0), 1)

    def test_wrong_caller_has_explicit_readonly_input_before_policy_boundary(self):
        self.assertEqual(guests.entries('liquidation', 0), ['run', 'direct_adapter'])
        self.assertEqual(guests.entry_slots('liquidation', 0, 0), [])
        self.assertEqual(guests.entry_slots('liquidation', 0, 1), [(3, False)])
        self.assertEqual(guests.rights('liquidation', 0, 1, 3), 1)
        found = 0
        for name in ('normal-draft.json', 'applications.json', 'vectors.json'):
            def check(value):
                nonlocal found
                if isinstance(value, dict):
                    if value.get('module') == 'e04_keeper' and value.get('payload_hex') == '14000000':
                        self.assertEqual(value['function'], 'direct_adapter')
                        # The transaction reserves the same Write access as
                        # Market's bound input. Keeper's entry policy narrows
                        # its own view to READ before any child invocation.
                        self.assertEqual(value['objects'], [dict(id=104, access='write')])
                        found += 1
                    for child in value.values(): check(child)
                elif isinstance(value, list):
                    for child in value: check(child)
            check(json.loads((ROOT / 'experiments/workloads/control-security/v1' / name).read_text()))
        self.assertGreater(found, 0)

    def test_independent_oracle_rejects_wrong_definer_and_allocation(self):
        expected_types = {'core': [0, 4, 1, 2, 3], 'swap': [0, 2, 3, 4, 1],
                          'liquidation': [0, 3, 4, 1, 2]}
        digest = 'a6' * 32
        for workload, indices in expected_types.items():
            self.assertEqual(oracle.input_types(workload), {101+i: 0x80000000+n for i, n in enumerate(indices)})
            ids = oracle.member_ids(workload, digest)
            owners = {'core': [0, 1, 0, 0, 0], 'swap': [0, 2, 3, 4, 1],
                      'liquidation': [1, 3, 5, 1, 2]}[workload]
            modules = []
            for role, artifact in enumerate(ids):
                bindings = [[61447+i, 0x80000000+indices[i]] for i, owner in enumerate(owners) if owner == role]
                modules.append(dict(artifact_id=artifact, declared_domain_id=200+role,
                    type_bindings=bindings, create_set=[v[1] for v in bindings]))
            record = dict(receipt=dict(status='Committed'), bpa_sha256=digest, modules=modules)
            oracle.verify_definitions(record, workload)
            bad = copy.deepcopy(record)
            writer = next(row for row in bad['modules'] if row['type_bindings'])
            writer['type_bindings'][0][1] += 1
            with self.assertRaises(ValueError):
                oracle.verify_definitions(bad, workload)
            bad = copy.deepcopy(record)
            bad['modules'][1]['declared_domain_id'] = 200
            with self.assertRaises(ValueError):
                oracle.verify_definitions(bad, workload)


if __name__ == '__main__':
    unittest.main()
