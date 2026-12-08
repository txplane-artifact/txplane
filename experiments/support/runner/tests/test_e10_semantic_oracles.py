"""Input-derived E10 boundary predicates; no native build or transaction."""
import copy
import unittest

from e10_equivalence import foundation_outcomes, runtime_identity, verify_empty_host_cache


class SemanticOracle(unittest.TestCase):
    def resource_fixture(self, execution_bytes=813015040):
        def usage(size, windows):
            return dict(reserved_bytes=size, windows=windows, stores=0, pages=0, aliases=0)
        canonical = 2**32 + 8192
        return dict(host_resources=usage(canonical+execution_bytes, 5),
                    host_empty_cache=usage(canonical+execution_bytes, 5),
                    host_empty_cache_detail=dict(execution=usage(execution_bytes, 4),
                                                 canonical=usage(canonical, 1)))

    def test_empty_cache_geometry_may_change_without_retained_active_resources(self):
        for total in (5107990528, 5618958336, 5107990528):
            verify_empty_host_cache(self.resource_fixture(total-(2**32+8192)), 'host-mmu')

    def test_resource_oracle_rejects_leaks_excess_counts_bad_geometry_and_missing_observations(self):
        sample = self.resource_fixture()
        for scope in ('host_resources', 'host_empty_cache'):
            for key in ('stores', 'pages', 'aliases', 'windows', 'reserved_bytes'):
                changed = copy.deepcopy(sample); changed[scope][key] += 1
                with self.subTest(scope=scope, key=key), self.assertRaises(ValueError):
                    verify_empty_host_cache(changed, 'host-mmu')
        for kind in ('execution', 'canonical'):
            for key, value in (('windows', 99), ('reserved_bytes', 2**64-1),
                               ('reserved_bytes', -1), ('reserved_bytes', True), ('pages', 1)):
                changed = copy.deepcopy(sample)
                changed['host_empty_cache_detail'][kind][key] = value
                # Keep totals consistent: bounds must be checked independently.
                total = sum(part[key] for part in changed['host_empty_cache_detail'].values())
                changed['host_resources'][key] = changed['host_empty_cache'][key] = total
                with self.subTest(kind=kind, key=key, value=value), self.assertRaises(ValueError):
                    verify_empty_host_cache(changed, 'host-mmu')
        for key in sample:
            changed = copy.deepcopy(sample); del changed[key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                verify_empty_host_cache(changed, 'host-mmu')

    def test_software_only_resources_are_explicitly_absent(self):
        sample = dict(host_resources=None, host_empty_cache=None, host_empty_cache_detail=None)
        verify_empty_host_cache(sample, 'software-mmu')
        with self.assertRaises(ValueError):
            verify_empty_host_cache(sample, 'host-mmu')
        with self.assertRaises(ValueError):
            verify_empty_host_cache(self.resource_fixture(), 'software-mmu')

    def test_only_absent_optional_control_cpu_is_normalized(self):
        runtime = dict(effective=dict(chain=dict(cache=dict(object_backing_mib=64),
            scheduler=dict(workers=1, cpu_set=[]))), execution_identity='frozen')
        original = copy.deepcopy(runtime)
        result = runtime_identity(runtime)
        self.assertIsNone(result['chain']['scheduler']['control_cpu'])
        self.assertEqual(runtime, original)
        runtime['effective']['chain']['scheduler']['control_cpu'] = 0
        self.assertEqual(runtime_identity(runtime)['chain']['scheduler']['control_cpu'], 0)
        self.assertNotEqual(runtime_identity(runtime), result)
        runtime = copy.deepcopy(original)
        runtime['effective']['chain']['cache']['object_backing_mib'] = 65
        self.assertNotEqual(runtime_identity(runtime), result)

    def foundation_fixture(self):
        def number(value, width):
            return value.to_bytes(width, 'big')
        def transaction(seq, obj, version):
            args = b'root_a\0call_worker_rw\0' + (4).to_bytes(4, 'little')
            return (b'TXPL\0\x08' + number(100+seq, 8) + number(0xA11CE, 8) +
                    number(50_000_000, 8) + b'\x01' + number(1000+seq, 8) +
                    number(1, 4) + number(0, 8) + b'\x01' + number(100, 8) +
                    number(0, 4) + number(len(args), 4) + args + number(1, 4) +
                    number(obj, 8) + number(version, 8) + b'\x02').hex()
        frozen = dict(manifest=dict(config=dict(workload='foundation', version_mode='ordered-version')),
                      initial_state=dict(objects=[10, 11]),
                      ordered_transactions=[transaction(0, 10, 0), transaction(1, 11, 0), transaction(2, 10, 1)])
        events = [s.encode().hex() for s in ('A-before', 'B-enter', 'B-after-chain', 'A-after')]
        rows = [dict(seq=i, gas_object_id=1000+i, fee_amount=5, status='committed',
                     reject_reason=None, failure=None, changed_objects=[obj], created_objects=[],
                     deleted_objects=[], events=events) for i, obj in enumerate([10, 11])]
        rows.append(dict(seq=2, gas_object_id=1002, fee_amount=3, status='rejected',
                         reject_reason='InvalidEffect', failure='kind: UserPanic, error_code: 45058',
                         changed_objects=[], created_objects=[], deleted_objects=[], events=[]))
        return frozen, dict(outcomes=rows, summary=dict(committed=2, rejected=1))

    def test_foundation_repeat_is_derived_from_input_not_serial_expected_status(self):
        frozen, raw = self.foundation_fixture()
        for row in raw['outcomes']:
            row['expected_status'] = 'deliberately-untrusted'
        self.assertEqual(foundation_outcomes(frozen, raw), dict(committed=2, rejected=1))
        for mutate in (lambda v: v['outcomes'][2].update(status='committed'),
                       lambda v: v['outcomes'][0].update(changed_objects=[]),
                       lambda v: v['outcomes'][2].update(changed_objects=[10]),
                       lambda v: v['outcomes'][2].update(reject_reason='InvalidAbi'),
                       lambda v: v['outcomes'][0].update(events=[]),
                       lambda v: v['summary'].update(rejected=0)):
            changed = copy.deepcopy(raw)
            mutate(changed)
            with self.assertRaises(ValueError):
                foundation_outcomes(frozen, changed)
        for encoded in (frozen['ordered_transactions'][0][:-2],
                        frozen['ordered_transactions'][0] + '00'):
            changed = copy.deepcopy(frozen)
            changed['ordered_transactions'][0] = encoded
            with self.assertRaises(ValueError):
                foundation_outcomes(changed, raw)


if __name__ == '__main__':
    unittest.main()
