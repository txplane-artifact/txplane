"""Pure G3/G4 workload definition; importing this module never builds or runs guests.

This integer model is independent of the shared Rust implementation. R counts
scalar work after one complete scan; it never repeats the object traversal.
"""
S_POINTS = tuple(1 << i for i in range(6, 21))
R_POINTS = tuple(1 << i for i in range(13))
N_POINTS = (1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64)
MASK = (1 << 32) - 1


def validate(s, r, n):
    for name, value, low, high in (('S', s, 64, 1048576), ('R', r, 1, 4096), ('N', n, 1, 64)):
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f'{name} outside {low}..{high}')
    if s % 16:
        raise ValueError('S must partition into four aligned word ranges')


def matrix(n_points=N_POINTS):
    points = {}
    for axis, values in (('S', S_POINTS), ('R', R_POINTS), ('N', n_points)):
        for value in values:
            key = (value if axis == 'S' else 1024,
                   value if axis == 'R' else 1,
                   value if axis == 'N' else 1)
            points.setdefault(key, []).append(axis)
    return [dict(id=f'MIX-{s}-{r}-{n}', S=s, R=r, N=n, axes=axes)
            for (s, r, n), axes in points.items()]


def registered_types(deployment, expected_locals):
    """Read B's published declarations and independently check the clean genesis allocation."""
    members = {row['name']: row for row in deployment['modules']}
    if len(deployment['modules']) != 2 or set(members) != {'e07_a', 'e07_b1'}:
        raise ValueError('wrong deployed A/B members')
    from domain_oracle import member_artifacts
    ids = member_artifacts(deployment['bpa_sha256'], ('e07_a', 'e07_b1'))
    a, b = members['e07_a'], members['e07_b1']
    expected = [[local, 0x80000000 + i] for i, local in enumerate(sorted(expected_locals))]
    if (a['artifact_id'] != ids['e07_a'] or b['artifact_id'] != ids['e07_b1']
            or a['declared_domain_id'] == b['declared_domain_id'] or a['type_bindings'] or a['create_set']
            or b['type_bindings'] != expected or b['create_set'] != [row[1] for row in expected]):
        raise ValueError('deployed object types or domain write qualifications differ')
    return dict(b['type_bindings'])


def compute(x, rounds):
    for index in range(rounds):
        x = (x + 0x7f4a7c15 + index) & MASK
        x = (((x << 7) | (x >> 25)) & MASK) ^ 0x85ebca6b
    return x
