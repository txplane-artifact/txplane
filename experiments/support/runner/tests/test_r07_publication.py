import unittest

from r07 import publication_gates


class PublicationGates(unittest.TestCase):
    def completed(self, decision):
        return dict(status='COMPLETED', group='E03', action='all', functional_verified=True,
                    formal_sampling=True, result=dict(measurement=dict(stopping=dict(action=decision),e03_complete=True)))

    def test_complete_diagnostic_sampling_retains_failed_statistics_gate(self):
        self.assertEqual(publication_gates(self.completed('stop-valid')), [])
        missing = self.completed('stop-valid')
        missing['result']['measurement']['e03_complete'] = False
        self.assertEqual(publication_gates(missing)[0]['id'], 'E03-local-acceptance')
        gates = publication_gates(self.completed('stop-diagnostic'))
        self.assertEqual([(g['id'], g['status']) for g in gates], [('E03-formal-statistics', 'fail')])
        for decision in ('continue', 'extend-fixed-batch', None):
            with self.subTest(decision=decision), self.assertRaisesRegex(ValueError, 'terminal frozen'):
                publication_gates(self.completed(decision))

    def test_development_and_failed_execution_do_not_acquire_formal_qualification(self):
        self.assertEqual(publication_gates(dict(formal_sampling=False))[0]['id'], 'common-PAPER_BASE')
        for update in (dict(status='FAIL'), dict(group='E06'), dict(action='prepare'), dict(functional_verified=False)):
            with self.subTest(update=update), self.assertRaisesRegex(ValueError, 'completed functional'):
                publication_gates(self.completed('stop-valid') | update)


if __name__ == '__main__':
    unittest.main()
