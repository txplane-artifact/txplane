"""G3-D parameter and independent-oracle mutation acceptance (no VM timing)."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g3_matrix import (encode_synthetic_root, encode_synthetic_child, PLACEMENTS, Scenario, input_digest, paper_matrix,
                           placement_order, manifest, synthetic_inputs, synthetic_mix,
                           verify_synthetic_observation)


def model_observation(calls, initial=0):
    tokens, decisions = [], []
    size = rounds = 0
    for call in calls:
        data = bytes.fromhex(call['payload_hex'])
        token = synthetic_mix(data, call['seed'], call['rounds'])
        tokens.append(token)
        decisions.append(token == call['expected_token'])
        size += len(data)
        rounds += call['rounds']
        if not decisions[-1]:
            break
    committed = all(decisions)
    return dict(tokens=tokens, decisions=decisions, committed=committed,
                final_state=initial + len(decisions) if committed else initial,
                consumed_bytes=size, rounds=rounds, rule_calls=len(decisions),
                input_digest=input_digest(calls))


class G3MatrixTests(unittest.TestCase):
    def test_fixed_matrix_and_shared_baseline(self):
        matrix = paper_matrix()
        self.assertEqual(len(matrix), 27)
        self.assertEqual(len({s.id for s in matrix}), 27)
        synthetic = [s for s in matrix if s.rule == 'SyntheticGuard']
        self.assertEqual(len(synthetic), 20)
        for axis, count in [('S', 8), ('R', 7), ('N', 7)]:
            self.assertEqual(sum(axis in s.axes for s in synthetic), count)
        base = [s for s in synthetic if (s.s, s.r, s.n) == (1024, 64, 1)]
        self.assertEqual(len(base), 1)
        self.assertEqual(base[0].axes, ('S', 'R', 'N'))
        self.assertEqual(len(matrix) * len(PLACEMENTS), 108)

    def test_x5_balanced_orders(self):
        orders = [placement_order(i) for i in range(12)]
        self.assertEqual(orders[0], tuple(PLACEMENTS[i] for i in (0, 1, 3, 2)))
        for place in PLACEMENTS:
            self.assertEqual([sum(row[j] == place for row in orders) for j in range(4)], [3] * 4)
        for bad in (-1, 12, True):
            with self.assertRaises(ValueError): placement_order(bad)

    def test_manifest_matches_static_catalog(self):
        bounds = manifest()['custom_bounds']
        self.assertIn('2,4,16,64', bounds['K'])
        self.assertIn('1..12', bounds['N'])
        self.assertIn('WriteEpoch', bounds['N'])

    def test_custom_bounds(self):
        Scenario('custom', 'SyntheticGuard', s=300, r=17, n=5, k=1)
        Scenario('custom', 'GrantShapeGuard', k=16, n=12)
        Scenario('custom', 'GrantShapeGuard', k=64, n=3)
        for changes in [dict(s=63), dict(s=8193), dict(r=0), dict(r=4097),
                        dict(n=0), dict(n=13), dict(k=2), dict(s=True)]:
            args = dict(s=1024, r=64, n=1, k=1); args.update(changes)
            with self.assertRaises(ValueError): Scenario('bad', 'SyntheticGuard', **args)
        for k in (0, 3, 5, 32, 66, True):
            with self.assertRaises(ValueError): Scenario('bad', 'GrantShapeGuard', k=k)

        for n in (4,7,8):
            with self.assertRaises(ValueError): Scenario('bad', 'GrantShapeGuard', k=64, n=n)

    def test_input_sequence_varies_with_call_and_transaction(self):
        a = synthetic_inputs(1024, 64, 8, 11, 23)
        self.assertEqual(a, synthetic_inputs(1024, 64, 8, 11, 23))
        self.assertEqual(len({c['seed'] for c in a}), 8)
        self.assertEqual(len({c['payload_hex'] for c in a}), 8)
        self.assertNotEqual(a, synthetic_inputs(1024, 64, 8, 12, 23))
        for s in paper_matrix():
            if s.rule == 'SyntheticGuard':
                calls = synthetic_inputs(s.s, s.r, s.n)
                verify_synthetic_observation(calls, model_observation(calls), diagnostic=True)

    def test_single_variable_input_material(self):
        points = [synthetic_inputs(s, 64, 1, transaction_index=7, seed=23)[0]
                  for s in (64, 128, 256, 512, 1024, 2048, 4096, 8192)]
        self.assertEqual(len({c['seed'] for c in points}), 1)
        for short, long in zip(points, points[1:]):
            self.assertTrue(bytes.fromhex(long['payload_hex']).startswith(bytes.fromhex(short['payload_hex'])))
        baseline = synthetic_inputs(1024, 64, 1, transaction_index=7, seed=23)[0]
        for r in (1, 4, 16, 64, 256, 1024, 4096):
            candidate = synthetic_inputs(1024, r, 1, transaction_index=7, seed=23)[0]
            self.assertEqual((candidate['seed'], candidate['payload_hex']),
                             (baseline['seed'], baseline['payload_hex']))
        for n in (1, 2, 3, 4, 6, 8, 12):
            self.assertEqual(synthetic_inputs(1024, 64, n, transaction_index=7, seed=23)[0], baseline)

    def test_shared_guest_wire_contract(self):
        calls = synthetic_inputs(256, 16, 8, 3, 10)
        slot = bytes(range(24))
        root = encode_synthetic_root(calls, slot)
        self.assertEqual(len(root), 24 + 16 + 48 + 256)
        self.assertEqual(root[:24], slot)
        self.assertEqual(int.from_bytes(root[24:28], 'little'), 256)
        self.assertEqual(int.from_bytes(root[36:40], 'little'), 8)
        self.assertEqual(root[88:], bytes.fromhex(calls[0]['payload_hex']))
        for i, call in enumerate(calls):
            child = encode_synthetic_child(call, i, slot)
            self.assertEqual(len(child), 24 + 24 + 256)
            self.assertEqual(child[44:48], i.to_bytes(4, 'little'))
            self.assertEqual(child[48:], bytes(b ^ i for b in root[88:]))
            self.assertEqual(call['seed'], (calls[0]['seed'] + i) & 0xffffffff)
        bad = copy.deepcopy(calls); bad[1]['seed'] ^= 8
        with self.assertRaises(ValueError): encode_synthetic_root(bad, slot)
        with self.assertRaises(ValueError): encode_synthetic_root(calls, b'')

    def test_wrapping_seed_and_invalid_types(self):
        # Closed-form first scalar round for seed=0 and no input bytes.
        z = 0x7f4a7c15
        self.assertEqual(synthetic_mix(b'', 0, 1), (((z << 7) | (z >> 25)) & 0xffffffff) ^ 0x85ebca6b)
        self.assertLessEqual(synthetic_mix(bytes(range(256)), 0xffffffff, 4096), 0xffffffff)
        for seed in (-1, 1 << 32, True):
            with self.assertRaises(ValueError): synthetic_mix(b'a', seed, 64)

    def test_mutations_fail(self):
        calls = synthetic_inputs(1024, 64, 8, 7, 11)
        good = model_observation(calls)
        verify_synthetic_observation(calls, good, diagnostic=True)
        for mutation in ('last-byte', 'last-round', 'skip-call', 'stale-token', 'no-write'):
            bad = copy.deepcopy(good)
            if mutation in ('last-byte', 'last-round'):
                c = calls[-1]; payload = bytes.fromhex(c['payload_hex'])
                bad['tokens'][-1] = synthetic_mix(payload[:-1] if mutation == 'last-byte' else payload,
                                                  c['seed'], c['rounds'] - (mutation == 'last-round'))
                bad['decisions'][-1] = bad['tokens'][-1] == c['expected_token']
            elif mutation == 'skip-call':
                bad['tokens'].pop(); bad['decisions'].pop(); bad['rule_calls'] -= 1; bad['final_state'] -= 1
            elif mutation == 'stale-token': bad['tokens'][-1] = bad['tokens'][0]
            else: bad['final_state'] = 0
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError): verify_synthetic_observation(calls, bad, diagnostic=True)

    def test_wrong_token_rollback_and_constant_allow(self):
        for n in (1, 8):
            calls = synthetic_inputs(1024, 64, n)
            calls[-1]['expected_token'] ^= 1
            good = model_observation(calls, 20)
            self.assertEqual(good['decisions'], [True] * (n - 1) + [False])
            self.assertEqual(good['final_state'], 20)
            verify_synthetic_observation(calls, good, 20, diagnostic=True)
            bad = dict(good, committed=True, final_state=20 + n, decisions=[True] * n)
            with self.assertRaises(ValueError): verify_synthetic_observation(calls, bad, 20)
            # A failure that leaves the prior successful writes is not atomic.
            if n > 1:
                with self.assertRaises(ValueError):
                    verify_synthetic_observation(calls, dict(good, final_state=20 + n - 1), 20)

    def test_missing_fields_and_forged_digest(self):
        calls = synthetic_inputs(64, 1, 1)
        good = model_observation(calls)
        for key in ('decisions', 'committed', 'final_state', 'input_digest'):
            bad = dict(good); del bad[key]
            with self.assertRaises(ValueError): verify_synthetic_observation(calls, bad)
        bad = dict(good, decisions=[1])
        with self.assertRaises(ValueError): verify_synthetic_observation(calls, bad)
        with self.assertRaises(ValueError): verify_synthetic_observation(calls, dict(good, input_digest='0' * 64))


if __name__ == '__main__': unittest.main()
