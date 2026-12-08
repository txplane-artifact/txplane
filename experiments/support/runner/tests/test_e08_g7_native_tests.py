"""Reject old Host receipts that omit the new publication-loan boundaries."""
import unittest

from e07_g7_isolation import REQUIRED_TESTS, TRANSACTION_TESTS
from e08_g7_native_tests import HOST_TESTS, log_verdict


def receipt(names, count):
    return '\n'.join('test core::tests::' + name + ' ... ok' for name in names) + (
        '\ntest result: ok. %d passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n' % count)


class NativeReceiptTests(unittest.TestCase):
    def test_host_publication_requires_exact_unique_successful_methods(self):
        complete = receipt((*REQUIRED_TESTS, *HOST_TESTS), 21)
        for name in HOST_TESTS:
            row = 'test core::tests::' + name + ' ... ok\n'
            for bad in (complete.replace(name, 'retired_' + name), complete.replace(name, name + '_extra'),
                        complete.replace(row, row + row),
                        complete.replace(row, row.replace(' ... ok', ' ... FAILED')),
                        complete.replace(row, row.replace(' ... ok', ' ... ignored'))):
                with self.subTest(name=name, bad=bad), self.assertRaises(ValueError):
                    log_verdict(bad, 'host-mmu', 'F')

    def test_historical_host_run_cannot_cover_new_publication_checks(self):
        previous = receipt(REQUIRED_TESTS, 18)
        with self.assertRaises(ValueError):
            log_verdict(previous, 'host-mmu', 'F')
        self.assertEqual(log_verdict(previous, 'software-mmu', 'F')['passed'], 18)
        self.assertEqual(log_verdict(receipt((*REQUIRED_TESTS, *HOST_TESTS), 21),
                                     'host-mmu', 'F')['host_publication_tests'], 3)
        for missing in HOST_TESTS:
            with self.assertRaises(ValueError):
                log_verdict(receipt((*REQUIRED_TESTS, *(n for n in HOST_TESTS if n != missing)), 21),
                            'host-mmu', 'F')

    def test_direct_transaction_and_empty_filter_are_distinct(self):
        self.assertEqual(log_verdict(receipt(TRANSACTION_TESTS, 2), 'host-mmu', 'T')['passed'], 2)
        with self.assertRaises(ValueError):
            log_verdict(receipt((), 0), 'host-mmu', 'T')
        with self.assertRaises(ValueError):
            log_verdict(receipt(TRANSACTION_TESTS, 2).replace('0 ignored;', '1 ignored;'), 'host-mmu', 'T')
