"""Independent G4 composition acceptance. Never changes performance CELLS."""
import json
import os
from pathlib import Path
from e07_coin_traps import probe_sites, verify_traps, USER_FAULT

SCENARIOS = {
    20: 'split_join_reuse',
    21: 'abort_after_join',
    22: 'abort_with_live_child',
    23: 'consumed_uid_bind',
    24: 'double_consume',
    25: 'stale_view_read',
    26: 'readonly_view_write',
    27: 'forged_uid_bind',
}
COUNTS = (1, 4, 8)
ABORT_CODE = 0x52550001


def verify(raw):
    """Ledger expectations derived from the fixture, independent of Coin core."""
    op, n = raw['operation'], raw['count']
    assert (op in SCENARIOS or op == 28) and n in COUNTS
    assert raw['fallback_count'] == 0
    if not raw['diagnostic']:
        assert not any(raw['probe_compiled'].values())
    if op == 28:
        assert len(raw['transactions']) >= 2, 'recovery transaction missing'
        assert [r['batch'] for r in raw['transactions']] == list(range(len(raw['transactions']))), 'recovery sequence reordered'
    results = []
    for row in raw['transactions']:
        op = (21 if row['batch'] == 0 else 20) if raw['operation'] == 28 else raw['operation']
        rec = row['receipt']
        base = 10000 + row['batch'] * 128
        expected_uid = b'E7G4' + row['batch'].to_bytes(4, 'little') + bytes(24)
        assert not rec['created_objects'] and not rec['deleted_objects'], 'temporary lifecycle leaked'
        assert not rec['events'] and not rec['events_hex'], 'uncommitted events leaked'
        assert len(row['after']) == 1, 'unexpected surviving object'
        obj = row['after'][0]
        assert obj['id'] == base and obj['type'] == 0x434f0001
        assert obj['owner'] == 'account:42'
        assert bytes.fromhex(obj['data_hex']) == expected_uid + (1000).to_bytes(8, 'little')
        if op == 20:
            assert rec['status'] == 'Committed' and rec['failure'] is None
            assert rec['changed_objects'] == [base] and obj['version'] == 1
            assert rec['returned_hex'] == n.to_bytes(4, 'little').hex()
        else:
            assert rec['status'] == 'Rejected' and row['rollback_equal'] is True
            assert not rec['changed_objects'] and obj['version'] == 0
            failure = rec['failure']
            assert failure is not None
            if op in (21, 22):
                assert failure['kind'] == 'UserPanic' and failure['error_code'] == ABORT_CODE, failure
                assert bytes.fromhex(failure['message_hex']) == b'split_join_reuse deliberate abort'
            elif op in (23, 24, 27):
                assert failure['kind'] == 'SemanticError' and failure['error_code'] == 0x434f1002, failure
            else:
                assert failure['kind'] == 'UserTrap' and failure['error_code'] == USER_FAULT, failure
                assert failure['source_frame_id'] == failure['source_contract_handle'] == 0
        results.append(dict(batch=row['batch'], status=rec['status'], after=row['after'],
                            created=rec['created_objects'], deleted=rec['deleted_objects'],
                            changed=rec['changed_objects'], returned=rec['returned_hex'],
                            failure=None if rec['failure'] is None else {
                                k: rec['failure'][k] for k in ('kind', 'error_code', 'message_hex')},
                            rollback=None if op == 20 else row['rollback_equal']))
    return results


def verify_publication(raw):
    """The span surrounds the real ledger swap, after successful VM execution."""
    assert raw['diagnostic']
    stages = {r['transaction_id']: r for r in raw['diagnostic_stages']}
    for row in raw['transactions']:
        stage = stages[row['receipt']['transaction_id']]
        assert stage['error'] is None, stage['error']
        vm = [s for s in stage['spans'] if s['name'] == 'chain.vm_execute']
        publish = [s for s in stage['spans'] if s['name'] == 'ledger.publish_business']
        assert len(vm) == 1
        if raw['operation'] == 20 or (raw['operation'] == 28 and row['batch'] > 0):
            assert len(publish) == 1 and publish[0]['start_ns'] >= vm[0]['end_ns']
        else:
            assert not publish, 'aborted transaction published business objects'


def verify_progress(raw, route):
    """Reject an early authority/trap failure masquerading as the intended test."""
    op, n = raw['operation'], raw['count']
    # Bound Balance::value() also executes the authenticated Amount service.
    expected = {0x434f0101: 3*n+2, 0x434f0104: n, 0x434f0105: n, 0x434f010a: 3*n+1}
    if op == 22:
        expected[0x434f0101] += 2
        expected[0x434f0104] += 1
        expected[0x434f010a] += 2
    if op == 26:
        expected[0x434f0101] -= 1
        expected[0x434f0105] -= 1
        expected[0x434f010a] -= 1
    expected = {service: count for service, count in expected.items() if count}
    for row in raw['transactions']:
        observations = [json.loads(t.split(';', 1)[1]) for t in row['receipt']['trace']
                        if t.startswith('txplane-workload-observation-v1;')]
        assert len(observations) == 1, 'missing execution evidence'
        work = observations[0]['host_work']
        assert work['error'] is None
        counts = {r['id']: r['returned_calls'] for r in work['coin_kcalls']}
        assert counts == expected, ('did not reach intended permission/abort point', counts, expected)
        assert work['coin_kcall_incomplete'] == (op in (23, 24, 27))
        native = sum(h['calls'] for h in work['hcall_handlers'] if h['id'] == 0x85000001)
        invocations = sum(expected.values()) + int(op in (23, 24, 27))
        assert native == (invocations if route == 'B' else 0)
        assert len(observations[0]['function_invocations']['calls']) == (invocations if route == 'C' else 0)


def campaign(api, build, out):
    build, out = Path(build), Path(out)
    manifest = api.read_json(build / 'manifest.json')
    for name, item in manifest['files'].items():
        assert api.sha(build / name) == item['sha256'], name
    out.mkdir(parents=True, exist_ok=False)
    sealed_user = (build / 'user.bpa').read_bytes()
    trap_context = probe_sites(sealed_user)
    (out / 'sealed-user.bpa').write_bytes(sealed_user)
    api.write(out / 'trap-sites.json', trap_context)
    env = {k: v for k, v in os.environ.items() if k != 'TXPLANE_PERF_CPU'}
    env['TXPLANE_MEMORY_BACKEND'] = 'software-mmu'
    index, projections = [], {}
    with api.exclusive():
        for diagnostic in (False, True):
            for op in SCENARIOS:
                for n in COUNTS:
                    for route in api.ROUTES:
                        name = f'{route}-op{op}-n{n}-' + ('diagnostic' if diagnostic else 'off')
                        req = api.request(build, route, op, n, diagnostic=diagnostic, quick=True)
                        api.write(out / (name + '-request.json'), req)
                        api.run([build / ('driver-diagnostic' if diagnostic else 'driver-off'),
                                 '--coin-sequence', out / (name + '-request.json'), out / (name + '.json')],
                                out / (name + '.log'), env)
                        raw = api.read_json(out / (name + '.json'))
                        rows = verify(raw)
                        assert [r['batch'] for r in rows] == [0, 1], 'must verify cold and retained execution'
                        if diagnostic:
                            verify_publication(raw)
                            verify_progress(raw, route)
                            verify_traps(raw, trap_context)
                        projections[diagnostic, route, op, n] = rows
                        index.append(dict(route=route, operation=op, count=n, diagnostic=diagnostic,
                                          raw=name + '.json', sha256=api.sha(out / (name + '.json'))))
                        print(f'PASS {name}', flush=True)
    for op in SCENARIOS:
        for n in COUNTS:
            expected = projections[False, 'A', op, n]
            for diagnostic in (False, True):
                for route in api.ROUTES:
                    assert projections[diagnostic, route, op, n] == expected, (route, op, n, diagnostic)
    api.write(out / 'index.json', index)
    result = dict(status='PASS', scenarios=SCENARIOS, counts=COUNTS, routes=api.ROUTES,
                  sequences=len(index), transactions=sum(len(v) for v in projections.values()),
                  performance_matrix_unchanged=True,
                  checks=['UID and object identity', 'read-only Bind projection', 'same-transaction reuse',
                          'consumed UID rejection', 'double-consume rejection', 'stale view revocation',
                          'raw write rejection', 'forged UID rejection', 'exact deliberate abort',
                          'sealed fault PC and LoadAccess/StoreAccess cause', 'authenticated child VIEW fault address',
                          'full business rollback', 'atomic publication after VM execution',
                          'A/B/C and probe-off/diagnostic equivalence'])
    api.write(out / 'verification.json', result)
    return result


def verify_saved(api, out):
    """Replay every oracle and cross-route comparison without executing guests."""
    out = Path(out)
    index = api.read_json(out / 'index.json')
    trap_context = probe_sites((out / 'sealed-user.bpa').read_bytes())
    assert api.read_json(out / 'trap-sites.json') == trap_context
    expected = {(d, r, op, n) for d in (False, True) for r in api.ROUTES
                for op in SCENARIOS for n in COUNTS}
    assert len(index) == len(expected)
    projections = {}
    for item in index:
        key = item['diagnostic'], item['route'], item['operation'], item['count']
        assert key in expected and key not in projections
        path = out / item['raw']
        assert api.sha(path) == item['sha256'], 'saved evidence changed'
        raw = api.read_json(path)
        assert (raw['diagnostic'], raw['operation'], raw['count']) == (key[0], key[2], key[3])
        rows = verify(raw)
        assert [r['batch'] for r in rows] == [0, 1]
        if key[0]:
            verify_publication(raw)
            verify_progress(raw, key[1])
            verify_traps(raw, trap_context)
        projections[key] = rows
    for d, route, op, n in expected:
        assert projections[d, route, op, n] == projections[False, 'A', op, n]
    return dict(status='PASS', sequences=len(index),
                transactions=sum(len(v) for v in projections.values()), reexecuted=False)
