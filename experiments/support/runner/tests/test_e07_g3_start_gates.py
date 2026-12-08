"""A completed semantic matrix cannot authorize an unqualified timing batch."""
import unittest

from e07_g3_r04_admission import SEMANTIC_GATES
from e07_g3_sampling import require_start_gates


class StartGates(unittest.TestCase):
    def test_semantics_alone_cannot_start_main_or_calibration(self):
        frozen = dict(r04_admission=dict(gates={name: 'PASS' for name in SEMANTIC_GATES}))
        for mode in ('four-positions', 'unbound-calibration'):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'clean-regression'):
                require_start_gates(dict(protocol_version=4, mode=mode), frozen)

    def test_calibration_does_not_depend_on_its_own_future_result(self):
        gates = {name: 'PASS' for name in (*SEMANTIC_GATES, 'clean-regression')}
        frozen = dict(r04_admission=dict(gates=gates))
        require_start_gates(dict(protocol_version=4, mode='unbound-calibration'), frozen)
        with self.assertRaisesRegex(ValueError, 'same-mechanism-calibration'):
            require_start_gates(dict(protocol_version=4, mode='four-positions'), frozen)
        gates['same-mechanism-calibration'] = 'PASS'
        require_start_gates(dict(protocol_version=4, mode='four-positions'), frozen)

    def test_failure_is_not_replaced_by_an_umbrella_pass(self):
        gates = {name: 'PASS' for name in (*SEMANTIC_GATES, 'clean-regression', 'same-mechanism-calibration')}
        gates['mixed-capacity'] = 'FAIL'
        frozen = dict(r04_admission=dict(status='PASS', sampling_eligible=True, gates=gates))
        with self.assertRaisesRegex(ValueError, 'mixed-capacity'):
            require_start_gates(dict(protocol_version=4), frozen)


if __name__ == '__main__':
    unittest.main()
