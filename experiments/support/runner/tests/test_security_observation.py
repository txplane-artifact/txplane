import copy
import unittest
from security_observation import legacy_security_calls


class LegacySecurityObservationTests(unittest.TestCase):
    def test_envelope_migration_does_not_change_invocation_abi(self):
        old = dict(schema='txplane.security-invocations.v1', error=None,
                   calls=[dict(input_hex='01000000', output_hex='0100000000000000')])
        self.assertIs(legacy_security_calls(old), old['calls'])
        new = copy.deepcopy(old)
        new['schema'] = 'txplane.security-invocations.v2'
        new['calls'][0]['borrowed'] = None
        self.assertIs(legacy_security_calls(new), new['calls'])
        for name in ('borrowed', 'missing-discriminator', 'capture-error', 'unknown-version'):
            bad = copy.deepcopy(new)
            if name == 'borrowed':
                bad['calls'][0].update(input_hex=None, borrowed=dict(invocation_abi=4))
            elif name == 'missing-discriminator':
                del bad['calls'][0]['borrowed']
            elif name == 'capture-error':
                bad['error'] = 'truncated range'
            else:
                bad['schema'] = 'txplane.security-invocations.v99'
            with self.subTest(name=name):
                with self.assertRaises(ValueError): legacy_security_calls(bad)
        for schema in (old['schema'], new['schema']):
            self.assertEqual(legacy_security_calls(dict(schema=schema, error=None, calls=[])), [])


if __name__ == '__main__':
    unittest.main()
