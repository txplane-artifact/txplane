"""Test Guest Kernel attribution, instruction conservation and Fib-10 comparisons. Reject missing, duplicated, mismatched or modified evidence. Timing and diagnostic runs are separate.
Run: python3 -B scripts/tests/test_guest_kernel_work.py.
"""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

import script_test_paths

from performance import guest_kernel_work as tool
from e06_diagnostics import guest_cost, guest_lifecycle, LIFECYCLE_STAGES


def transaction():
    stages = list(LIFECYCLE_STAGES)
    counts = dict.fromkeys(stages, 10)
    counts['user'] = 0
    lifecycle = {'schema': 'txplane.guest-lifecycle-counts.v1', 'error': None,
                 'boundary': 'root intervals; final return starts at stage_root_success',
                 'scope': 'diagnostic instruction-body counts, not wall time',
                 'missing_anchors': [], 'kernel_steps': 60, 'user_steps': 20,
                 'anchors': [{'symbol': 'anchor' + str(i), 'start': i*4, 'end': i*4+4} for i in range(4)],
                 'phases': [{'stage': stage, 'steps': 20 if stage == 'user' else 10, 'entries': 1,
                             'loads': 2, 'stores': 1, 'unclassified_steps': 0} for stage in stages]}
    guest = {'schema': 'txplane.guest-cost-counts.v1', 'classification': 'kernel-rx-symbol-exclusive-pc-v1',
             'error': None, 'kernel_steps': 60, 'unclassified_steps': 0, 'lifecycle': lifecycle,
             'regions': [{'start': 0, 'end': 4, 'symbol': 'minikernel::boot::helper',
                          'family': 'startup', 'steps': 60, 'entries': 6, 'steps_by_stage': counts}]}
    return {'role': 'measure', 'receipt': {'transaction_id': 2, 'workload_observation': {
                'guest_cost': guest, 'instruction_mix': {'kernel_steps': 60, 'user_steps_by_view': {'1': 20}}}}}


class LifecycleEvidenceTests(unittest.TestCase):
    def test_complete_interval_counts_and_function_counts_reconcile(self):
        row = transaction()
        value = guest_lifecycle(row)
        self.assertEqual(sum(p['steps'] for p in value['phases']), 80)
        sequence = {'transactions': [{'role': 'deploy'}] + [deepcopy(row) for _ in range(8)]}
        report = tool.diagnostic_summary(sequence)
        self.assertEqual(report['kernel_steps'], 480)
        self.assertEqual(report['user_steps'], 160)
        self.assertEqual(report['regions'][0]['steps'], 480)
        self.assertEqual(report['regions'][0]['entries'], 48)
        self.assertEqual(report['stages']['profile']['steps'], 80)
        self.assertEqual(report['stages']['profile']['loads'], 16)

    def test_missing_or_failed_anchor_is_not_reported_as_zero(self):
        for update in ({'error': 'inlined anchor'}, {'missing_anchors': ['profile']}, {'anchors': []}):
            with self.subTest(update=update):
                row = transaction()
                row['receipt']['workload_observation']['guest_cost']['lifecycle'].update(update)
                with self.assertRaises(ValueError):
                    guest_lifecycle(row)

    def test_duplicate_and_reordered_phases_rejected(self):
        for mutation in ('duplicate', 'reverse', 'missing'):
            with self.subTest(mutation=mutation):
                row = transaction()
                phases = row['receipt']['workload_observation']['guest_cost']['lifecycle']['phases']
                if mutation == 'duplicate':
                    phases[-1] = phases[0]
                elif mutation == 'reverse':
                    phases.reverse()
                else:
                    phases.pop()
                with self.assertRaises(ValueError):
                    guest_lifecycle(row)

    def test_unknown_kernel_and_shared_helper_counts_cannot_be_lost(self):
        for mutation in ('phase', 'function', 'user', 'unknown', 'negative', 'bool'):
            with self.subTest(mutation=mutation):
                row = transaction()
                guest = row['receipt']['workload_observation']['guest_cost']
                if mutation == 'phase':
                    guest['lifecycle']['phases'][1]['steps'] += 1
                elif mutation == 'function':
                    guest['regions'][0]['steps_by_stage']['profile'] -= 1
                elif mutation == 'user':
                    guest['regions'][0]['steps_by_stage']['user'] += 1
                    guest['regions'][0]['steps_by_stage']['profile'] -= 1
                elif mutation == 'unknown':
                    guest['lifecycle']['phases'][1]['unclassified_steps'] = 1
                elif mutation == 'negative':
                    guest['lifecycle']['phases'][1]['entries'] = -1
                else:
                    guest['lifecycle']['phases'][1]['steps'] = True
                with self.assertRaises(ValueError):
                    guest_lifecycle(row)

    def test_historical_guest_counts_remain_readable_without_lifecycle(self):
        row = transaction()
        del row['receipt']['workload_observation']['guest_cost']['lifecycle']
        self.assertEqual(guest_cost(row)['kernel_steps'], 60)
        with self.assertRaises(ValueError):
            guest_lifecycle(row)

    def test_empty_service_interval_is_valid_but_missing_mandatory_phase_is_not(self):
        row = transaction()
        guest = row['receipt']['workload_observation']['guest_cost']
        guest['kernel_steps'] = 50
        row['receipt']['workload_observation']['instruction_mix']['kernel_steps'] = 50
        guest['regions'][0]['steps'] = 50
        guest['regions'][0]['steps_by_stage']['service'] = 0
        life = guest['lifecycle']
        life['kernel_steps'] = 50
        for key in ('steps', 'entries', 'loads', 'stores'):
            life['phases'][5][key] = 0
        guest_lifecycle(row)
        life['phases'][1]['entries'] = 0
        with self.assertRaises(ValueError):
            guest_lifecycle(row)

    def test_incomplete_lifecycle_preserves_function_report_without_partial_stage_totals(self):
        row = transaction()
        row['receipt']['workload_observation']['guest_cost']['lifecycle']['error'] = 'anchor missing'
        result = tool.diagnostic_summary({'transactions': [{'role': 'deploy'}] + [row]*8})
        self.assertEqual(result['lifecycle_status'], 'UNAVAILABLE')
        self.assertIsNone(result['stages'])
        self.assertEqual(result['kernel_steps'], 480)
        self.assertEqual(len(result['lifecycle_errors']), 8)


class ComparisonEvidenceTests(unittest.TestCase):
    def rows(self, pairs=3):
        return [{'group': group, 'pair': pair, 'arm': arm,
                 'warm_tps': 100 if arm == 'before' else 110,
                 'warm_instructions': 1000 if arm == 'before' else 900,
                 'warm_gas': 2000 if arm == 'before' else 1800}
                for group, pair, arm in tool.schedule(pairs)]

    def test_three_and_seven_pairs_alternate_before_after_and_run_s_first(self):
        for n in (3, 7):
            schedule = tool.schedule(n)
            self.assertEqual(len(schedule), n*4)
            self.assertEqual([r[0] for r in schedule], ['S']*(n*2) + ['H']*(n*2))
            self.assertEqual(schedule[:4], [('S', 1, 'before'), ('S', 1, 'after'),
                                           ('S', 2, 'after'), ('S', 2, 'before')])
            result = tool.compare_rows(self.rows(n), 'S', n)
            self.assertAlmostEqual(result['tps_change_percent'], 10)
            self.assertEqual(result['positive_pairs'], n)
            self.assertEqual(result['after_instructions'], 900)

    def test_missing_duplicate_and_nonfinite_tps_rejected(self):
        for mutation in ('missing', 'duplicate', 'nan', 'zero'):
            rows = self.rows()
            if mutation == 'missing':
                rows.pop(0)
            elif mutation == 'duplicate':
                rows.append(rows[0])
            else:
                rows[0]['warm_tps'] = float('nan') if mutation == 'nan' else 0
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                tool.compare_rows(rows, 'S', 3)

    def test_frozen_source_content_is_verified_not_just_labelled(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'Cargo.lock').write_text('frozen input')
            inventory = {'Cargo.lock': tool.digest(root / 'Cargo.lock')}
            source = {'path': str(root), 'source_files': inventory,
                      'source_sha256': tool.p.sha(tool.p.encoded(inventory))}
            tool.p.write_json(root / 'source-record.json', source)
            tool.validate_source_manifest(root / 'source-record.json')
            (root / 'Cargo.lock').write_text('changed input')
            with self.assertRaisesRegex(ValueError, 'Frozen source changed'):
                tool.validate_source_manifest(root / 'source-record.json')

    def test_kernel_artifact_binding_rejects_wrong_source_bytes_symbols_and_failed_build(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            arm = root / 'before'
            arm.mkdir()
            kernel, symbols = arm / 'kernel.elf', arm / 'symbols.elf'
            kernel.write_bytes(b'actual load image')
            symbols.write_bytes(b'actual same-build symbols')
            source = {'source_sha256': 'a'*64}
            record = {'command': 'make -C frozen/kernel all', 'exit_code': 0,
                      'source_sha256': source['source_sha256'],
                      'kernel_sha256': tool.digest(kernel), 'symbols_sha256': tool.digest(symbols)}
            manifest = arm / 'kernel-build.json'
            tool.p.write_json(manifest, record)
            self.assertEqual(tool.kernel_build_record(root, 'before', source, kernel)['record'], record)
            for key, value in (('source_sha256', 'b'*64), ('kernel_sha256', 'b'*64),
                               ('symbols_sha256', 'b'*64), ('exit_code', 1), ('exit_code', False),
                               ('command', '')):
                with self.subTest(key=key, value=value):
                    tool.p.write_json(manifest, {**record, key: value})
                    with self.assertRaises(ValueError):
                        tool.kernel_build_record(root, 'before', source, kernel)
            tool.p.write_json(manifest, record)
            kernel.write_bytes(b'changed load image')
            with self.assertRaisesRegex(ValueError, 'ELF differs from build evidence'):
                tool.kernel_build_record(root, 'before', source, kernel)


if __name__ == '__main__':
    unittest.main()
