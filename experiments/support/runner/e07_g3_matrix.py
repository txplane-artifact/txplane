"""G3-D: parameter contract and independent oracle; not an execution report.

The fixed paper matrix implements OPT-009 X2/X2a/X5. Custom workload
parameters do not select execution location: placements remain build-fixed.
This module deliberately imports no Rust/native rule implementation.
"""
import argparse
from dataclasses import asdict, dataclass
import hashlib
import json

PLACEMENTS = ('kernel-builtin', 'kernel-module', 'host-reference', 'contract-static')
S_POINTS = (64, 128, 256, 512, 1024, 2048, 4096, 8192)
R_POINTS = (1, 4, 16, 64, 256, 1024, 4096)
N_POINTS = (1, 2, 3, 4, 6, 8, 12)
U32_MAX = (1 << 32) - 1


def bounded(name, value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'{name} must be an integer in [{low}, {high}]')
    return value


@dataclass(frozen=True)
class Scenario:
    id: str
    rule: str
    n: int = 1
    k: int = 0
    s: int = 0
    r: int = 0
    contracts: int = 2
    axes: tuple = ()

    def __post_init__(self):
        bounded('N', self.n, 1, 64 if self.rule == 'MixedStateScanV2' else 12)
        if self.rule == 'MixedStateScanV2':
            bounded('S', self.s, 64, 1048576)
            bounded('R', self.r, 1, 4096)
            if self.s % 16 or self.k != 5 or self.contracts != 2:
                raise ValueError('MixedStateScanV2 requires four aligned data objects, one counter and A→B')
        elif self.rule == 'SyntheticGuard':
            bounded('S', self.s, 64, 8192)
            if self.s % 4:
                raise ValueError('S must be a multiple of four for the exact generated ABI')
            bounded('R', self.r, 1, 4096)
            if self.k != 1 or self.contracts != 2:
                raise ValueError('SyntheticGuard requires one state object and two contracts')
        elif self.rule == 'GrantShapeGuard':
            if type(self.k) is not int or self.k not in (2,4,16,64):
                raise ValueError('GrantShape K must use the static catalog: 2,4,16,64')
            if self.k * (self.n + 1) > 512:
                raise ValueError('GrantShape exceeds the common Grant history budget')
            if (self.k // 2) * (1 + 2 * self.n) > 256:
                raise ValueError('GrantShape exceeds the common WriteEpoch history budget')
            if self.s or self.r or self.contracts != 2:
                raise ValueError('GrantShape only varies K/N with two contracts')
        elif self.rule == 'NoReentry':
            if (self.contracts, self.n) not in ((2, 1), (2, 8), (5, 8)):
                raise ValueError('NoReentry topology must be one of the three frozen points')
            if self.k or self.s or self.r:
                raise ValueError('NoReentry has no K/S/R scan')
        else:
            raise ValueError('unknown rule')


def paper_matrix():
    real = [Scenario(f'NR-{c}-{n}', 'NoReentry', n=n, contracts=c)
            for c, n in ((2, 1), (2, 8), (5, 8))]
    real += [Scenario(f'GS-{k}x{n}', 'GrantShapeGuard', k=k, n=n)
             for k, n in ((4, 1), (16, 1), (64, 1), (16, 8))]
    points = {}
    for axis, values in (('S', S_POINTS), ('R', R_POINTS), ('N', N_POINTS)):
        for value in values:
            key = (value if axis == 'S' else 1024,
                   value if axis == 'R' else 64,
                   value if axis == 'N' else 1)
            points.setdefault(key, []).append(axis)
    return tuple(real + [Scenario(f'SYN-{s}-{r}-{n}', 'SyntheticGuard',
                                 s=s, r=r, n=n, k=1, axes=tuple(axes))
                         for (s, r, n), axes in points.items()])


def r04_matrix(version=4):
    """OPT-012 R04 catalog; historical SyntheticGuard points are not appended.

    Scenario bounds describe planned inputs; actual resource admission is a
    separate pre-sampling gate and cannot silently remove an endpoint here.
    """
    if version == 3:
        from e07_mixed_compute import matrix
    elif version == 4:
        from e07_g3_mixed import matrix
    else:
        raise ValueError('unknown R04 matrix version')
    real = [s for s in paper_matrix() if s.rule != 'SyntheticGuard']
    return tuple(real + [Scenario(p['id'], 'MixedStateScanV2', k=5,
                                 s=p['S'], r=p['R'], n=p['N'], axes=tuple(p['axes']))
                         for p in matrix()])


def placement_order(block):
    bounded('block', block, 0, 11)
    order = ((0, 1, 3, 2), (1, 2, 0, 3), (2, 3, 1, 0), (3, 0, 2, 1))
    return tuple(PLACEMENTS[i] for i in order[block % 4])


def synthetic_mix(payload, seed, rounds):
    """Independent SyntheticMixV1 integer model, OPT-009/E07 §10.1.0."""
    bounded('seed', seed, 0, U32_MAX)
    bounded('R', rounds, 1, 4096)
    if not isinstance(payload, bytes):
        raise ValueError('payload must be bytes')
    x = seed
    for byte in payload:
        x ^= byte
        x = (((x << 5) | (x >> 27)) * 0x9e3779b1) & U32_MAX
    for r in range(rounds):
        x = (x + 0x7f4a7c15 + r) & U32_MAX
        x = (((x << 7) | (x >> 25)) & U32_MAX) ^ 0x85ebca6b
    return x


def synthetic_inputs(s, r, n, transaction_index=0, seed=0):
    """Generate shared deterministic inputs outside measured service windows.

    Payload and seed vary with transaction AND call. Encoding is an oracle
    record, not a new public ABI. Adapters must encode these exact values.
    """
    Scenario('custom', 'SyntheticGuard', s=s, r=r, n=n, k=1)
    bounded('transaction_index', transaction_index, 0, U32_MAX)
    bounded('seed', seed, 0, U32_MAX)
    identity = seed.to_bytes(4, 'little') + transaction_index.to_bytes(4, 'little')
    data = hashlib.shake_256(b'E07-G3-SyntheticMixV1-input-v2' + identity).digest(s + 4)
    # Prefix-stable stream: S changes only payload extent, never the seed.
    base_seed, base_payload = int.from_bytes(data[:4], 'little'), data[4:]
    calls = []
    for call in range(n):
        payload = bytes(byte ^ (call & 255) for byte in base_payload)
        call_seed = (base_seed + call) & U32_MAX
        calls.append(dict(payload_hex=payload.hex(), seed=call_seed, rounds=r,
                          expected_token=synthetic_mix(payload, call_seed, r)))
    return calls


def encode_synthetic_root(calls, object_slot):
    """A args: 24B object slot, S/R/base_seed/N, 12 tokens, base payload.

    S is encoded by the generated exact entry signature; changing S requires
    preparing a matching BPA. R/N/seed may change at run time within bounds.
    """
    if not isinstance(object_slot, bytes) or len(object_slot) != 24:
        raise ValueError('object slot must be exactly 24 bytes')
    bounded('N', len(calls), 1, 12)
    base = calls[0]
    payload = bytes.fromhex(base['payload_hex'])
    Scenario('wire', 'SyntheticGuard', s=len(payload), r=base['rounds'], n=len(calls), k=1)
    bounded('base_seed', base['seed'], 0, U32_MAX)
    for i, call in enumerate(calls):
        if (call['rounds'] != base['rounds'] or call['seed'] != (base['seed'] + i) & U32_MAX
                or bytes.fromhex(call['payload_hex']) != bytes(b ^ i for b in payload)):
            raise ValueError('input sequence does not match the A forwarding protocol')
        bounded('expected_token', call['expected_token'], 0, U32_MAX)
    words = [len(payload), base['rounds'], base['seed'], len(calls)]
    words += [call['expected_token'] for call in calls] + [0] * (12 - len(calls))
    return object_slot + b''.join(word.to_bytes(4, 'little') for word in words) + payload


def encode_synthetic_child(call, call_index, object_slot):
    """B args: object slot, version/S/R/seed/token/index, payload."""
    if not isinstance(object_slot, bytes) or len(object_slot) != 24:
        raise ValueError('object slot must be exactly 24 bytes')
    bounded('call_index', call_index, 0, 11)
    payload = bytes.fromhex(call['payload_hex'])
    Scenario('wire', 'SyntheticGuard', s=len(payload), r=call['rounds'], k=1)
    bounded('seed', call['seed'], 0, U32_MAX)
    bounded('expected_token', call['expected_token'], 0, U32_MAX)
    words = [1, len(payload), call['rounds'], call['seed'], call['expected_token'], call_index]
    return object_slot + b''.join(word.to_bytes(4, 'little') for word in words) + payload


def pack_root(calls):
    """Ordinary root bytes; the control driver inserts the object slot."""
    return encode_synthetic_root(calls, bytes(24))[24:]


def pack_child(call, call_index):
    """Ordinary child bytes; the SDK supplies the object slot."""
    return encode_synthetic_child(call, call_index, bytes(24))[24:]


def input_digest(calls):
    return hashlib.sha256(json.dumps(calls, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def verify_synthetic_observation(calls, observation, initial_state=0, diagnostic=False):
    """Check adapter-normalized committed outcome; missing fields fail closed.

    observations: decisions list (executed prefix only), tokens list (count/
    trace only), final_state, committed, input_digest; diagnostic adds actual
    consumed_bytes/rounds/rule_calls. A denial rolls back all business writes.
    This checks logical observations, not cryptographic authenticity, Gas,
    object bytes outside the counter, or authoritative context provenance.
    Those remain the transaction/receipt oracle's responsibility.
    """
    bounded('initial_state', initial_state, 0, U32_MAX)
    if not calls or len(calls) > 12:
        raise ValueError('one to twelve calls required')
    decisions, tokens = [], []
    total_bytes = total_rounds = 0
    for call in calls:
        payload = bytes.fromhex(call['payload_hex'])
        bounded('S', len(payload), 64, 8192)
        bounded('expected_token', call['expected_token'], 0, U32_MAX)
        token = synthetic_mix(payload, call['seed'], call['rounds'])
        tokens.append(token)
        decisions.append(token == call['expected_token'])
        total_bytes += len(payload)
        total_rounds += call['rounds']
        if not decisions[-1]:
            break
    committed = all(decisions)
    final_state = initial_state + len(decisions) if committed else initial_state
    if final_state > U32_MAX:
        raise ValueError('state overflow requires a separate mandatory-failure test')
    expected = dict(decisions=decisions, committed=committed, final_state=final_state,
                    input_digest=input_digest(calls))
    if diagnostic:
        expected.update(tokens=tokens, consumed_bytes=total_bytes,
                        rounds=total_rounds, rule_calls=len(decisions))
    for key, value in expected.items():
        if key not in observation or type(observation[key]) is not type(value) or observation[key] != value:
            raise ValueError(f'synthetic oracle mismatch: {key}')
    # bool/int equality inside lists must not admit malformed observations.
    if any(type(v) is not bool for v in observation['decisions']):
        raise ValueError('decision is not Boolean')
    return dict(status='PASS', calls=len(decisions), committed=committed)


def manifest():
    return dict(schema='txplane.e07.g3.matrix.v1', status='PLAN_NOT_MEASUREMENT',
                placements=PLACEMENTS, scenarios=[asdict(s) for s in paper_matrix()],
                sampling=dict(blocks=12, cold=1, warmup=2, steady=100,
                              bootstrap_repetitions=10000, bootstrap_seed=0,
                              orders=[placement_order(i) for i in range(12)]),
                custom_bounds=dict(K='static catalog: 2,4,16,64; paired state/config roles',
                                   S='64..8192 bytes, multiples of four; changing S requires prepare', R='1..4096', N='1..12; GrantShape additionally constrained by Grant/WriteEpoch histories'),
                formal_timing_eligible=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', help='write plan JSON; no performance is executed')
    args = parser.parse_args()
    encoded = json.dumps(manifest(), indent=2) + '\n'
    if args.output:
        from pathlib import Path
        Path(args.output).write_text(encoded)
    else:
        print(encoded, end='')
