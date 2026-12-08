import unittest
from e07_g7_isolation import component_tests, TRANSACTION_TESTS, REQUIRED_TESTS


def log(names, passed):
    return '\n'.join('test fixture::'+name+' ... ok' for name in names)+f'\ntest result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; 50 filtered out; finished in 0.01s\n'


class IsolationCoverage(unittest.TestCase):
    def test_required_names_cannot_be_substrings_duplicates_or_failed_rows(self):
        for mode, names, count in (('T', TRANSACTION_TESTS, 2), ('F', REQUIRED_TESTS, 18)):
            complete = log(names, count)
            for name in names:
                row = 'test fixture::' + name + ' ... ok\n'
                for bad in (complete.replace(name, 'retired_' + name), complete.replace(name, name + '_extra'),
                            complete.replace(row, row + row),
                            complete.replace(row, row.replace(' ... ok', ' ... FAILED')),
                            complete.replace(row, row.replace(' ... ok', ' ... ignored'))):
                    with self.subTest(mode=mode, name=name, bad=bad), self.assertRaises(ValueError):
                        component_tests(bad, mode, 'txplane.e07.g7.build.v7')

    def test_t_production_transaction_contract_survives_typed_and_registered_builds(self):
        for version in (4,5,6,7):
            self.assertEqual(component_tests(log(TRANSACTION_TESTS,2),'T',f'txplane.e07.g7.build.v{version}'),2)
        for version in (1,2,3):
            with self.assertRaises(ValueError):
                component_tests(log(TRANSACTION_TESTS,2),'T',f'txplane.e07.g7.build.v{version}')

    def test_missing_failure_ignored_or_other_organization_is_not_accepted(self):
        schema='txplane.e07.g7.build.v6';complete=log(TRANSACTION_TESTS,2)
        for value in (log(TRANSACTION_TESTS[:1],2), complete.replace('0 failed','1 failed'),
                      complete.replace('0 ignored','1 ignored'),complete.replace('2 passed','1 passed')):
            with self.assertRaises(ValueError):component_tests(value,'T',schema)
        for mode in ('F','P','H'):
            with self.assertRaises(ValueError):component_tests(complete,mode,schema)
            self.assertEqual(component_tests(log(REQUIRED_TESTS,18),mode,schema),18)
            with self.assertRaises(ValueError):component_tests(log(REQUIRED_TESTS[:-1],18),mode,schema)


if __name__=='__main__':unittest.main()
