"""Independent rejection-stage obligations for the bound-state counter entry."""
import unittest
from e09_counter_oracle import authorization_rejection, expected_terminal


class CounterAuthorityTests(unittest.TestCase):
    def test_bound_state_is_not_a_sender_argument(self):
        before=dict(objects=[dict(id=101,value=dict(owner='contract:100'))],bindings=[[100,1,101]])
        self.assertEqual(authorization_rejection(dict(input_object=101,caller=43),before),
                         ('Rejected(InvalidAbi)',19))

    def test_registered_abi_label_requires_the_bound_input(self):
        before = dict(objects=[dict(id=101, value=dict(owner='contract:100')),
                               dict(id=102, value=dict(owner='contract:200'))], bindings=[[100, 1, 101]])
        step = dict(input_object=101, caller=43, expect='invalid-abi')
        self.assertEqual(expected_terminal(step, before), ('Rejected(InvalidAbi)', 19))
        with self.assertRaisesRegex(ValueError, 'invalid-abi requires'):
            expected_terminal(dict(step, input_object=102), before)

    def test_foreign_contract_input_fails_root_authority(self):
        before=dict(objects=[dict(id=102,value=dict(owner='contract:200'))],bindings=[[100,1,101]])
        self.assertEqual(authorization_rejection(dict(input_object=102,caller=43),before),
                         ('Rejected(InvalidTransaction)',1))

    def test_authorized_or_unbound_objects_cannot_fake_these_negative_cases(self):
        for owner in ('account:43','contract:100'):
            before=dict(objects=[dict(id=103,value=dict(owner=owner))],bindings=[[100,1,101]])
            with self.assertRaises(ValueError):
                authorization_rejection(dict(input_object=103,caller=43),before)


if __name__=='__main__':unittest.main()
