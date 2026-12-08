import copy
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

DIRECTORY = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('claim_manifest_validator', DIRECTORY/'validate.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.claims, self.evidence, self.techniques = [v.read(DIRECTORY/(name+'.yaml')) for name in ['claims','evidence','techniques']]
        self.c = {x['id']:x for x in self.claims['claims']}
        self.e = {x['id']:x for x in self.evidence['evidence']}
        self.gate = self.e['GATE-H6-S-COST']
        self.scope = copy.deepcopy(self.e[v.G5]['gate_scope'])
    def validate(self):
        return v.validate_documents(self.claims, self.evidence, self.techniques)

    def test_clean_checkout_only_requires_current_registries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifests = root / 'experiments/manifests'
            manifests.mkdir(parents=True)
            for name in v.REGISTRY_DIGESTS:
                shutil.copyfile(DIRECTORY / name, manifests / name)
            result = v.validate_repository(root)
            self.assertEqual(result['registry_digests'], 'PASS')
            self.assertEqual(result['g5_bindings'], 'NOT_CHECKED')
            self.assertFalse(result['promotion_performed'])
            with self.assertRaisesRegex(ValueError, 'registry-only'):
                v.validate_repository(root, registry_only=False)
            batch = root / 'separate-batch'
            with self.assertRaisesRegex(ValueError, 'retired from the current-source registry'):
                v.validate_repository(root, historical_root=batch)
            self.assertIsNone(self.e[v.G5].get('formal_binding'))
            self.assertFalse(self.e[v.G5].get('acceptance_records'))
            (manifests / 'scores.yaml').unlink()
            with self.assertRaisesRegex(FileNotFoundError, 'scores.yaml'):
                v.validate_repository(root)

    def test_published_registry_digests(self):
        self.assertEqual(v.validate_repository(registry_only=True)['registry_digests'], 'PASS')
        original_sha = v.sha
        for name in ('claims.yaml', 'evidence.yaml', 'techniques.yaml', 'scores.yaml'):
            with self.subTest(name=name), patch.object(v, 'sha', side_effect=lambda p: '0'*64 if p == DIRECTORY/name else original_sha(p)):
                with self.assertRaisesRegex(ValueError, 'registry digest differs'):
                    v.validate_repository(registry_only=True)

    def test_current_graph_resolves_g5_ABD_without_promotion(self):
        result = self.validate()
        self.assertTrue(result['applicability_resolved'])
        self.assertEqual(result['g5_h6_s_resolution']['required_case_ids'],['E08-A','E08-B','E08-D'])
        self.assertFalse(result['g5_science_pass']);self.assertFalse(result['promotion_performed'])
        self.assertEqual(len(result['cost_required_evidence']),8)
    def test_history_true_adds_gate_only_C_without_C3_credit(self):
        self.scope['declares_profile_history']=True
        result=v.resolve_gate(self.gate,self.scope,self.e)
        self.assertIn('GATE-H6-S-HISTORY',result['required_evidence'])
        self.assertNotIn('EA-E08-C',result['required_evidence'])
        self.assertIn('E08-C',result['required_case_ids'])
    def test_history_unknown_remains_pending_in_denominator(self):
        del self.scope['declares_profile_history']
        result=v.resolve_gate(self.gate,self.scope,self.e)
        self.assertIn('GATE-H6-S-HISTORY',result['required_or_pending_evidence'])
        self.assertTrue(result['unresolved']);self.assertFalse(result['gate_pass_inferred'])
    def test_false_history_without_reason_is_not_exempt(self):
        self.scope['exclusions'].clear()
        self.assertTrue(v.resolve_gate(self.gate,self.scope)['unresolved'])
    def test_unknown_D_not_silently_removed(self):
        self.scope['primary_count_trace']=None;self.scope.pop('probe_comparison')
        result=v.resolve_gate(self.gate,self.scope)
        self.assertIn('EA-E08-D',result['required_or_pending_evidence'])
        self.assertTrue(result['unresolved'])
    def test_true_probe_condition_dominates_unknown_other_condition(self):
        self.scope['primary_count_trace']=None
        self.assertIn('EA-E08-D',v.resolve_gate(self.gate,self.scope)['required_evidence'])
    def test_off_only_D_exclusion_needs_reason_and_boolean_proof(self):
        self.scope.update(primary_count_trace=False,probe_comparison=False)
        self.assertTrue(v.resolve_gate(self.gate,self.scope)['unresolved'])
        self.scope['off_only_no_probe_question']=True
        self.assertTrue(v.resolve_gate(self.gate,self.scope)['unresolved'])
        self.scope['exclusions']['E08-D']='No primary diagnostic or probe comparison in this explicitly narrowed fixture.'
        result=v.resolve_gate(self.gate,self.scope)
        self.assertFalse(result['unresolved']);self.assertNotIn('EA-E08-D',result['required_evidence'])
        self.assertTrue(all(x['counted_as_pass'] is False for x in result['excluded']))
    def test_string_boolean_cannot_create_or_remove_scope(self):
        self.scope['declares_profile_history']='false'
        with self.assertRaisesRegex(ValueError,'boolean'):v.resolve_gate(self.gate,self.scope)
    def test_required_atom_history_cannot_be_erased_by_lane_default(self):
        self.e['EA-E03-DOMAIN']['gate_scope']['declares_profile_history']=True
        result=self.validate()['gate_resolutions']['P1-Cost']['GATE-H6-S-COST']
        self.assertIn('GATE-H6-S-HISTORY',result['required_evidence'])
    def test_required_atom_unknown_history_remains_scope_blocker(self):
        self.e['EA-E03-DOMAIN']['gate_scope']['declares_profile_history']=None
        result=self.validate()
        self.assertFalse(result['applicability_resolved'])
        self.assertTrue(result['gate_resolutions']['P1-Cost']['GATE-H6-S-COST']['unresolved'])
    def test_primary_atom_probe_cannot_be_erased_by_lane_default(self):
        self.c['P1-Cost']['gate_scope'].update(primary_count_trace=False,probe_comparison=False)
        result=self.validate()['gate_resolutions']['P1-Cost']['GATE-H6-S-COST']
        self.assertIn('EA-E08-D',result['required_evidence'])
    def test_modified_qualification_and_g3_runs_fail_the_published_digest(self):
        from hashlib import sha256
        for field, value in [('run_ids', ['unregistered']), ('science_credit_eligible', True)]:
            changed = copy.deepcopy(self.evidence)
            v.index(changed['evidence'], 'evidence')['EA-E07-SEC'][field] = value
            self.assertNotEqual(changed, self.evidence)
            original_sha = v.sha
            changed_sha = sha256(json.dumps(changed).encode()).hexdigest()
            with self.subTest(field=field), patch.object(v, 'sha', side_effect=lambda p: changed_sha if p == DIRECTORY/'evidence.yaml' else original_sha(p)):
                with self.assertRaisesRegex(ValueError, 'registry digest differs'):
                    v.validate_repository(registry_only=True)

    def test_gate_cannot_count_C3_history_as_P1_credit(self):
        self.gate['conditional_required_evidence'][0]['evidence_id']='EA-E08-C'
        with self.assertRaisesRegex(ValueError,'C3 history'):self.validate()
    def test_cost_share_baselines_cannot_mix(self):
        self.e['GATE-H5-COST']['base_required_evidence'].append('EA-E07-SHARE-IPC')
        with self.assertRaises(ValueError):self.validate()
    def test_share_keeps_C1_dependency(self):
        self.c['P1-Share']['depends_on']=['C2']
        with self.assertRaisesRegex(ValueError,'Share C1/C2'):self.validate()
    def test_cost_does_not_inherit_C1_dependency(self):
        self.c['P1-Cost']['depends_on']=['C1','C2']
        with self.assertRaisesRegex(ValueError,'Cost must depend'):self.validate()
    def test_missing_G5_D_binding_rejected(self):
        self.e[v.G5]['required_gate_atoms'].remove('EA-E08-D')
        with self.assertRaisesRegex(ValueError,'G5 primary diagnostics'):self.validate()
    def test_no_local_completion_to_science_promotion(self):
        self.e[v.G5]['science_credit_eligible']=True
        with self.assertRaisesRegex(ValueError,'must not promote'):self.validate()
    def test_planned_G6_G7_cannot_claim_execution(self):
        for id in ['EA-E07-COST-ARTIFACT-CACHE','EA-E07-EXECUTION-ORGANIZATION']:
            self.e[id]['run_ids']=['fake']
            with self.assertRaisesRegex(ValueError,'planned atom'):self.validate()
            self.e[id]['run_ids']=[]
    def test_duplicate_dangling_dependency_and_cycle_rejected(self):
        self.evidence['evidence'].append(copy.deepcopy(self.e[v.G5]))
        with self.assertRaisesRegex(ValueError,'duplicate evidence'):self.validate()
        self.evidence['evidence'].pop()
        self.c['P1-Cost']['required_evidence'].append('EA-ABSENT')
        with self.assertRaisesRegex(ValueError,'dangling'):self.validate()
        self.c['P1-Cost']['required_evidence'].pop()
        self.c['C2']['depends_on']=['P1-Cost']
        with self.assertRaisesRegex(ValueError,'cycle'):self.validate()
    def test_threshold_not_relaxed(self):
        self.c['P1-Cost']['threshold']='M2'
        with self.assertRaisesRegex(ValueError,'threshold'):self.validate()
    def test_H0_required_cases_are_not_vacuous_when_no_nested_ids(self):
        result=v.resolve_gate(self.e['GATE-H0'],{})
        self.assertEqual(len(result['required_case_ids']),9)
        self.assertFalse(result['gate_pass_inferred'])

if __name__=='__main__':unittest.main()
