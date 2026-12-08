"""A correct receipt from an old or mismatched build is not optimization evidence."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_admission_report as report
import e07_coin as api


class ArtifactIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.build = Path(self.temp.name)
        (self.build / 'C').mkdir()
        for name, payload in (('C/kernel.elf', b'optimized kernel'), ('user.bpa', b'user'),
                              ('coin-function.txar', b'coin'), ('driver', b'host')):
            (self.build / name).write_bytes(payload)
        self.driver = self.build / 'driver'
        self.request = dict(kernel_sha256=api.sha(self.build / 'C/kernel.elf'),
            bpa_sha256=api.sha(self.build / 'user.bpa'), coin_module_sha256=api.sha(self.build / 'coin-function.txar'),
            operation=2, count=8)
        self.raw = dict(kernel_sha256=self.request['kernel_sha256'], bpa_sha256=self.request['bpa_sha256'],
            driver_sha256=api.sha(self.driver), operation=2, count=8, backend='software-mmu',
            formal_loop='reference-with-step-quiet')
        report.verify_artifacts(self.raw, self.request, self.build, 'C', self.driver)

    def rejects(self):
        with self.assertRaises(AssertionError):
            report.verify_artifacts(self.raw, self.request, self.build, 'C', self.driver)

    def test_old_kernel_in_both_request_and_receipt_cannot_pass(self):
        self.raw['kernel_sha256'] = self.request['kernel_sha256'] = 'old-kernel'
        self.rejects()

    def test_different_host_cannot_supply_comparison_evidence(self):
        self.raw['driver_sha256'] = 'different-host'
        self.rejects()

    def test_wrong_module_hash_is_rejected_even_with_expected_kernel(self):
        self.request['coin_module_sha256'] = 'different-module'
        self.rejects()

    def test_different_workload_cannot_be_mislabeled(self):
        self.raw['operation'] = 1
        self.rejects()


if __name__ == '__main__':
    unittest.main()
