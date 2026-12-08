"""G5 empty-ledger projection must never hide unknown or changed objects."""
from copy import deepcopy
import unittest
from unittest.mock import patch
import e08_group_projection as projection

class EmptyLedgerProjection(unittest.TestCase):
    def setUp(self):
        self.raw=dict(objects_before=[],objects_after=[])
        self.rows=[dict(role='deploy',receipt={}),dict(role='measure',
            receipt=dict(changed_objects=[],created_objects=[],deleted_objects=[],returned_hex='01000000'),
            objects_before=None,objects_after=None)]

    def project(self,raw,rows):
        with patch.object(projection,'sequence',return_value=deepcopy(rows)):
            return projection.g5_sequence(raw)

    def test_empty_genesis_and_zero_effects_establish_state_without_snapshots(self):
        observed=deepcopy(self.rows);observed[1].update(objects_before=[],objects_after=[])
        self.assertEqual(self.project(self.raw,self.rows),self.project(self.raw,observed))
        self.assertIsNone(self.rows[1]['objects_before'])
        self.assertEqual(self.project(self.raw,self.rows)[1]['receipt']['returned_hex'],'01000000')

    def test_nonempty_endpoint_or_missing_snapshot_is_rejected(self):
        for field in ('objects_before','objects_after'):
            changed=deepcopy(self.raw);changed[field]=[dict(id=7)]
            with self.assertRaises(ValueError):self.project(changed,self.rows)
            rows=deepcopy(self.rows);rows[1].pop(field)
            with self.assertRaises(ValueError):self.project(self.raw,rows)

    def test_observed_object_or_object_effect_cannot_be_normalized_away(self):
        for field in ('objects_before','objects_after'):
            rows=deepcopy(self.rows);rows[1][field]=[dict(id=7)]
            with self.assertRaises(ValueError):self.project(self.raw,rows)
        for field in ('changed_objects','created_objects','deleted_objects'):
            rows=deepcopy(self.rows);rows[1]['receipt'][field]=[7]
            with self.assertRaises(ValueError):self.project(self.raw,rows)

    def test_return_differences_remain_visible(self):
        changed=deepcopy(self.rows);changed[1]['receipt']['returned_hex']='02000000'
        self.assertNotEqual(self.project(self.raw,self.rows),self.project(self.raw,changed))

if __name__=='__main__':unittest.main()
