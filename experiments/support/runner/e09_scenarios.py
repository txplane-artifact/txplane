"""Independent frozen business vectors and accounting invariants for E09 applications."""
from copy import deepcopy
import hashlib
import json
import struct

from e09_oracle import canonical, exact
from probe_counts import check, verify_counts

COIN = 0x434F0001
TREASURY = 0x434F0002
GAS = 1_000_000_000
LIMIT = 5_000_000
KCALL_EVENT = 4
PAYERS = {0: 87, 42: 90, 43: 89}


def words(values):
    return b''.join(struct.pack('<Q', n) for n in values)


def uid(tx, ordinal):
    return b'TxPlane/TXUID/v1' + words([tx, ordinal])


def address(account):
    return 'address:0x' + account.to_bytes(32, 'little').hex()


def obj(number, kind, owner, data):
    return dict(id=number, type=kind, owner=owner, version=0, bytes=list(data))


def member_ids(spec, digest='00'*32):
    """Independent package-member identity derivation from the frozen BPA SHA256."""
    result = {}
    for unit, name in enumerate(spec.get('members', [spec['module']])):
        value = 0xcbf29ce484222325
        data = b'txplane-suite2-bpa-member-v1\0' + bytes.fromhex(digest) + struct.pack('<I', unit) + name.encode()
        for byte in data:
            value = ((value ^ byte) * 0x100000001b3) & (2**64-1)
        result[name] = 100 if unit == 0 else value | (1 << 63)
    return result


def initial(spec):
    objects = []
    if spec['wallets']:
        supply = sum(wallet[2] for wallet in spec['wallets'])
        metadata = b'\x09\x02TX\x03E09\x00\x00'.ljust(1024, b'\0')
        objects.extend([obj(1, TREASURY, 'account:0', uid(0, 1) + words([supply])),
                        obj(2, COIN+2, 'account:0', uid(0, 2) + metadata),
                        obj(3, COIN+7, 'account:0', uid(0, 3) + uid(0, 1) + uid(0, 2) + bytes(66))])
        objects.extend(obj(i, COIN, f'account:{owner}', uid(0, i) + words([amount]))
                       for i, owner, amount in spec['wallets'])
    bindings = []
    kinds = sorted({o['kind'] for o in spec['objects']})
    for o in spec['objects']:
        bound = 'bound' in o if spec.get('members') else o['id'] in (101, 102)
        contract = spec.get('_members', member_ids(spec)).get(o.get('bound', [spec['module']])[0])
        owner = f'contract:{contract}' if bound else f"account:{o['owner']}"
        if bound:
            bindings.append([contract, o['bound'][1], o['id']] if spec.get('members') else [o['id'] - 100, o['id']])
        objects.append(obj(o['id'], 0x80000000 + kinds.index(o['kind']), owner, words(o['words'])))
    # A linear-transfer receiver declares an initially vacant key for its sender-provided object.
    bindings.extend([key, None] for key in spec.get('empty_bound_keys', []))
    return dict(objects=sorted(objects, key=lambda o: o['id']), bindings=bindings,
                gas=[dict(id=i, owner=owner, balance=GAS, version=0) for owner, i in PAYERS.items()])


def wire(spec, step, state, tx):
    caller = step['caller']
    gas = next(g for g in state['gas'] if g['owner'] == caller)
    if 'program' in step:
        values = step['program']
        check(len(values) <= 64, 'command count')
        payload = bytes([len(values)]) + struct.pack('<' + 'I'*len(values), *values)
    else:
        payload = struct.pack('<I', step['arg'])
    module = step.get('module', spec['module'])
    members = spec.get('_members', member_ids(spec))
    dependencies = sorted(members[m] for m in spec.get('dependencies', {}).get(module, []))
    args = (module+'\0'+step['entry']+'\0').encode() + payload
    versions = {o['id']: o['version'] for o in state['objects']}
    inputs = b''.join(struct.pack('>QQB', i, versions[i], {'read':1, 'write':2, 'consume':3}[mode])
                      for i, mode in step['inputs'])
    return (b'TXPL' + struct.pack('>HQQQBQIQBQI', 8, tx, caller, spec.get('limit', LIMIT), 1, gas['id'], 1,
                                   gas['version'], 1, members[module], len(dependencies))
            + b''.join(struct.pack('>Q', d) for d in dependencies) + struct.pack('>I', len(args)) + args
            + struct.pack('>I', len(step['inputs'])) + inputs)


def amount(o):
    return int.from_bytes(bytes(o['bytes'][32:40]), 'little')


def wallet_or_market_invariants(objects, spec):
    state = {o['id']: struct.unpack('<' + 'Q' * (len(o['bytes']) // 8), bytes(o['bytes'])) for o in objects}
    genesis = {o['id']: o['words'] for o in spec['objects']}
    versions = {o['id']: o['version'] for o in objects}
    case = spec['case_id']
    if case == 'E09-SMART-WALLET':
        instance, owners, nonce, vault, alice, bob = state[101]
        check(instance == genesis[101][0] and owners in (7, 11, 13, 14), 'wallet identity and three active owners')
        exact(nonce, versions[101], 'one consumed nonce per committed wallet change')
        exact(vault + alice + bob, sum(genesis[101][3:]), 'wallet funds and beneficiary credits')
        return
    if case == 'E09-CHAIN-GAME':
        wins = 0
        for game in (o for o in objects if o['id'] != 101):
            board, moves, won = state[game['id']]
            tiles = [(board >> (4*i)) & 15 for i in range(9)]
            check(board < 1 << 36 and sorted(tiles) == list(range(9)), 'nine distinct tiles')
            solved = tiles == [1, 2, 3, 4, 5, 6, 7, 8, 0]
            exact(won, int(solved), 'victory matches board arrangement')
            check(moves <= game['version'] and (not won or moves > 0), 'committed game moves')
            check(game['owner'] in ('account:42', 'account:43', address(42), address(43)), 'game owner')
            wins += won
        exact(state[101], (wins,), 'one recorded win per solved board')
        return

    instance, feed, sequence, published, price, confidence = state[102]
    exact([instance, feed], genesis[102][:2], 'immutable price feed identity')
    if sequence == 0:
        exact((published, price, confidence, versions[102]), (0, 0, 0, 0), 'unpublished feed')
    else:
        check(sequence >= versions[102] > 0 and published > 0 and 0 < price <= 1_000_000
              and 20 * confidence <= price, 'accepted quote and confidence envelope')
    if 101 in state:
        free, locked, debt, alice, bob, seized, supply = state[101]
        exact(supply, debt, 'circulating stablecoin backed by outstanding debt')
        exact(alice + bob, supply, 'all outstanding tokens belong to holders')
        exact(free + locked + seized, genesis[101][0], 'custody of all collateral')
    if 103 in state:
        long, short, bid, limit, quantity, entry, epoch = state[103]
        exact(long + short, sum(genesis[103][:2]), 'two-sided margin, P&L and funding conservation')
        check((bid == 0) == (limit == 0) and not (bid and quantity), 'at most one pending order or position')
        check((quantity == 0 and entry == epoch == 0) or (quantity > 0 and entry > 0 and epoch > 0),
              'open pair has an entry price and funding epoch')


def conservation(objects, spec):
    case = spec['case_id']
    if case in ('E09-SMART-WALLET', 'E09-PRICE-ORACLE', 'E09-CDP-STABLECOIN', 'E09-PERPS', 'E09-CHAIN-GAME'):
        return wallet_or_market_invariants(objects, spec)
    if case in ('E09-POLICY-TRANSFER', 'E09-MERKLE-CLAIM', 'E09-VERSIONED-CONFIG', 'E09-LIQUIDATION-CALLBACK'):
        values = {o['id']: tuple(v for v, in struct.iter_unpack('<Q', bytes(o['bytes']))) for o in objects}
        origin = {o['id']: o['words'] for o in spec['objects']}
        if case == 'E09-POLICY-TRANSFER':
            mask, cap, epoch, spent, transfers = values[101]
            check(mask <= 3 and cap == origin[101][1] and epoch >= origin[101][2] and spent <= cap,
                  'registered holders and epoch transfer limit')
            vouchers = [o for o in objects if o['id'] != 101]
            exact(sum(o['version'] for o in vouchers), transfers, 'one ownership change per completed transfer')
            for voucher in vouchers:
                exact(list(values[voucher['id']]), origin[voucher['id']], 'immutable voucher face value')
                check(voucher['owner'] in ('account:42', 'account:43', address(42), address(43)), 'voucher holder')
        elif case == 'E09-MERKLE-CLAIM':
            root, funds, mask = values[101][:4], values[101][4], values[101][5]
            leaves = [hashlib.sha256(b'E09-MERKLE-CLAIM\0' + struct.pack('<I', i) +
                                     holder.to_bytes(32, 'little') + struct.pack('<I', amount)).digest()
                      for i, (holder, amount) in enumerate(spec['allocations'])]
            exact(words(root), hashlib.sha256(b''.join(leaves)).digest(), 'frozen distribution root')
            check(mask <= 3, 'two distribution leaves')
            paid = {42: 0, 43: 0}
            for i, (holder, entitlement) in enumerate(spec['allocations']):
                if mask & (1 << i):
                    paid[holder] += entitlement
            exact(values[102], (paid[42], paid[43]), 'consumed leaves match beneficiary credits')
            exact(funds + sum(paid.values()), origin[101][4], 'distribution funding')
        elif case == 'E09-VERSIONED-CONFIG':
            active, fee, pending, next_fee, activation = values[101]
            check(active >= origin[101][0] and 1 <= fee <= 100, 'active tariff')
            check((pending, next_fee, activation) == (0, 0, 0) or
                  (pending == active + 1 and 1 <= next_fee <= 100 and activation > 0), 'pending successor')
            credit, earned, units = values[102]
            exact(credit + earned, sum(origin[102][:2]), 'customer credit and service revenue')
            check(units <= earned <= 100 * units, 'delivered units charged within tariff range')
        else:
            collateral, debt, returned, mark, pending = values[101]
            bid, cash, purchased = values[102]
            check(mark > 0 and bid == origin[102][0] and pending == 0, 'settled position and adapter quote')
            exact(collateral + purchased, origin[101][0] + origin[102][2], 'custody of sold collateral')
            exact(debt + returned, origin[101][1] + origin[101][2], 'outstanding and repaid debt')
            exact(cash + returned, origin[102][1] + origin[101][2], 'adapter payment settled at market')
            exact(returned - origin[101][2], bid * (purchased - origin[102][2]), 'proceeds at executed bid')
        return
    if case in ('E09-BRIDGE-CALL', 'E09-ELECTION', 'E09-PREDICTION-MARKET', 'E09-SWAP-AGGREGATOR'):
        values = {o['id']: tuple(v for v, in struct.iter_unpack('<Q', bytes(o['bytes']))) for o in objects}
        origin = {o['id']: o['words'] for o in spec['objects']}
        if case == 'E09-BRIDGE-CALL':
            next_nonce, _ = values[101]
            last, pending = values[102]
            limit, used, applied = values[103]
            check(applied == last < next_nonce and pending == 0, 'ordered delivery and target acknowledgement')
            check(used <= limit, 'vault limit covers outstanding usage')
        elif case == 'E09-ELECTION':
            term, seats, _ = values[101]
            phase, end, secured, eligible, *ballots = values[102]
            check(term >= 1 and seats in (3, 5, 6), 'two distinct committee seats')
            if phase == 0:
                exact(values[102], (0,) * 7, 'closed election')
            else:
                check(phase in (1, 2) and end > 0 and secured in (0, 1, 2, 4), 'election round')
                check(not (eligible & secured) and 0 < eligible <= 7 and
                      (eligible | secured).bit_count() >= 2, 'eligible candidates for vacant seats')
                check(all(b & ~eligible == 0 and b.bit_count() <= 2 - secured.bit_count() for b in ballots),
                      'eligible approvals per voter')
        elif case == 'E09-PREDICTION-MARKET':
            _, result, locked, seller, side, quantity, price = values[101]
            cash_a, yes_a, no_a, cash_b, yes_b, no_b = values[102]
            exact(cash_a + cash_b + locked, origin[102][0] + origin[102][3], 'collateral conservation')
            check(result in (0, 1, 2), 'binary resolution')
            if seller:
                check(not result and seller in (1, 2) and side in (1, 2) and quantity > 0 and 0 < price < 100,
                      'live outcome order')
            else:
                exact((side, quantity, price), (0, 0, 0), 'empty order escrow')
            supplies = (yes_a + yes_b + (quantity if side == 1 else 0),
                        no_a + no_b + (quantity if side == 2 else 0))
            for outcome, supply in enumerate(supplies, 1):
                if result in (0, outcome):
                    exact(100 * supply, locked, 'outstanding conditional claims fully backed')
        else:
            wallet, direct, via = values[101], values[102], values[103]
            exact(wallet[4:], (0, 0), 'router authorization consumed')
            exact(wallet[0] + wallet[2] + direct[0] + via[0],
                  origin[101][0] + origin[101][2] + origin[102][0] + origin[103][0], 'route input conservation')
            exact(wallet[1] + wallet[3] + direct[1] + via[3],
                  origin[101][1] + origin[101][3] + origin[102][1] + origin[103][3], 'route output conservation')
            exact(via[1] + via[2], origin[103][1] + origin[103][2], 'intermediate asset conservation')
            for oid, i in ((102, 0), (103, 0), (103, 2)):
                check(values[oid][i] * values[oid][i+1] >= origin[oid][i] * origin[oid][i+1],
                      'constant-product pool retains its fee')
        return
    if case in ('E09-ORDERBOOK','E09-LIQUID-STAKING','E09-GOVERNANCE','E09-FLASH-COMPOSE','E09-BRIDGE'):
        v = {o['id']: struct.unpack('<' + 'Q'*(len(o['bytes'])//8), bytes(o['bytes'])) for o in objects}
        origin = {o['id']: o['words'] for o in spec['objects']}
        if case == 'E09-ORDERBOOK':
            balances, orders = v[101], v[102]
            active = [orders[i:i+5] for i in range(1,21,5) if orders[i]]
            check(all(q[1] in (0,1) and q[2] in (1,2) and q[3]>0 and q[4]>0 for q in active), 'valid live order')
            exact(len({q[0] for q in active}),len(active),'unique order IDs')
            check(all(q[0]<orders[0] for q in active),'monotonic order IDs')
            for asset in (0,1):
                reserve = sum(q[4] if asset==0 else q[3]*q[4] for q in active if q[2]==asset+1)
                exact(v[110][asset]+v[111][asset]+balances[asset]+balances[2+asset]+reserve,
                      origin[110][asset]+origin[111][asset], 'orderbook escrow conservation')
        elif case == 'E09-LIQUID-STAKING':
            p,q=v[101],v[102]
            exact(v[110][0]+v[111][0]+p[0]+p[2]+p[6]+q[0]+q[2],
                  origin[110][0]+origin[111][0]+origin[101][2], 'staking assets including claims and slash sink')
            exact(p[1],p[4]+p[5],'liquid share supply')
            exact(p[0]==0,p[1]==0,'staking empty supply')
            for i in (0,2): exact(q[i]==0,q[i+1]==0,'withdrawal claim deadline')
        elif case == 'E09-GOVERNANCE':
            s,p=v[101],v[102]
            exact(v[110][0]+v[111][0]+s[2]+s[3],origin[110][0]+origin[111][0],'locked voting tokens')
            exact(p[3]+p[4],sum(p[9+i] for i in (0,1) if p[5]&(1<<i)),'snapshot vote weight once')
            check(p[5]<=3 and p[7]<=5,'proposal state')
        elif case == 'E09-FLASH-COMPOSE':
            exact(v[101][1],0,'no outstanding flash debt at transaction boundary')
            exact(v[101][0]+v[102][0]+v[103][0]+v[110][0],sum(origin[i][0] for i in (101,102,103,110)),'composed base asset')
            exact(v[102][1]+v[103][1]+v[110][1],sum(origin[i][1] for i in (102,103,110)),'composed quote asset')
            exact(v[101][0]-origin[101][0],v[101][2],'lender fee balance')
            for i in (102,103): check(v[i][0]*v[i][1]>=origin[i][0]*origin[i][1],'AMM product cannot decrease')
        else:
            src,dst=v[101],v[102]
            exact(sum(src[:3]),sum(origin[101][:3]),'source escrow conservation')
            exact(dst[0]+dst[1],dst[2],'wrapped supply')
            check(dst[2]<=src[2],'wrapped assets backed by locked source assets')
            check(src[4]&1==dst[4]&1==0,'nonce zero reserved')
        return
    if case in ('E09-VAULT', 'E09-LENDING', 'E09-NAME-SERVICE'):
        values = {o['id']: struct.unpack('<' + 'Q' * (len(o['bytes']) // 8), bytes(o['bytes'])) for o in objects}
        origin = {o['id']: o['words'] for o in spec['objects']}
        wallets = [v for i, v in values.items() if i not in (101, 102)]
        original_wallets = [v for i, v in origin.items() if i not in (101, 102)]
        pool, state = values[101], values[102]
        if case == 'E09-VAULT':
            exact(sum(w[0] for w in wallets) + state[0] + state[1],
                  sum(w[0] for w in original_wallets) + sum(origin[102][:2]), 'vault asset conservation')
            exact(sum(w[1] for w in wallets), pool[0], 'vault share supply')
            exact(pool[0] == 0, state[0] == 0, 'empty vault assets and shares')
        elif case == 'E09-LENDING':
            exact(sum(w[0] for w in wallets) + state[0],
                  sum(w[0] for w in original_wallets) + origin[102][0], 'collateral conservation')
            exact(sum(w[1] for w in wallets) + pool[0],
                  sum(w[1] for w in original_wallets) + origin[101][0], 'loan asset conservation')
            exact(pool[2], state[1], 'total debt equals borrower debt')
            exact(pool[0] + pool[2], pool[1], 'cash plus receivable backs lender claim')
        else:
            exact(sum(w[0] for w in wallets) + state[0],
                  sum(w[0] for w in original_wallets) + origin[102][0], 'registration fee conservation')
            names = [pool[i] for i in range(0, len(pool), 4) if pool[i]]
            exact(len(names), len(set(names)), 'unique names')
            for i in range(0, len(pool), 4):
                if not pool[i]:
                    exact(pool[i:i+4], (0, 0, 0, 0), 'released name cleared')
        return
    if case == 'E09-CLMM':
        ledgers = {o['id']: struct.unpack_from('<QQ', bytes(o['bytes'])) for o in objects if o['id'] != 102}
        exact(tuple(map(sum, zip(*ledgers.values()))), (3000, 6000), 'two-asset conservation')
    else:
        supply, = [amount(o) for o in objects if o['type'] == TREASURY]
        exact(sum(amount(o) for o in objects if o['type'] == COIN), supply, 'circulating Coin supply')


def transition(spec, step, state, tx, next_id, row):
    rc = row['receipt']
    exact(bytes(row['transaction_bytes']), wire(spec, step, state, tx), 'transaction wire')
    exact(rc['transaction'], tx, 'receipt ID')
    expected = step['expect']
    failure = expected.get('failure')
    early = failure == 'unauthorized'
    status = 'Rejected(InvalidTransaction)' if early else 'Rejected(InvalidEffect)' if failure else 'Committed'
    exact(rc['status'], status, step['name'])
    if failure:
        exact(rc['failure']['code'], 1 if early else failure, 'rejection reason')
    else:
        exact(rc['failure'], None, 'success failure material')
    module = step.get('module',spec['module'])
    members = spec.get('_members',member_ids(spec))
    # Execution handles index the sorted artifact closure, including the entry artifact.
    handles = sorted(members[m] for m in [module, *spec.get('dependencies', {}).get(module, [])])
    events = []
    for event in expected.get('events', []):
        item = event if isinstance(event,dict) else dict(words=event)
        events.append(dict(contract=handles.index(members[item.get('module',module)]),frame=item.get('frame',0),
                           type=1,topics=[],payload=list(words(item['words']))))
    exact(rc['events'],events,'business events')
    objects = {o['id']: o for o in state['objects']}
    updates = expected.get('updates', [])
    for change in updates:
        o = objects[change['id']]
        o['version'] += 1
        if 'words' in change:
            o['bytes'] = list(words(change['words']))
        if 'amount' in change:
            o['bytes'][32:40] = words([change['amount']])
        if 'recipient' in change:
            o['owner'] = address(change['recipient'])
            for binding in state['bindings']:
                if binding[-1] == o['id']:
                    binding[-1] = None
    deleted = expected.get('delete', [])
    for i in deleted:
        del objects[i]
    created = []
    for ordinal, (recipient, value) in enumerate(expected.get('create_coins', []), 1):
        objects[next_id] = obj(next_id, COIN, address(recipient), uid(tx, ordinal) + words([value]))
        created.append(next_id)
        next_id += 1
    exact(rc['changed'], sorted([c['id'] for c in updates] + deleted + created), 'changed objects')
    exact(rc['deleted'], deleted, 'deleted objects')
    exact(rc['created'], created, 'created objects')
    state['objects'] = [objects[i] for i in sorted(objects)]
    used = rc['gas']
    payer = next(g for g in state['gas'] if g['owner'] == step['caller'])
    if early:
        exact((used, rc['fee']), (0, None), 'pre-execution fee')
    else:
        check(type(used) is int and 0 < used <= spec.get('limit', LIMIT), 'gas limit')
        exact(rc['fee'], dict(object=payer['id'], gas=used, amount=used), 'unit price settlement')
        payer['balance'] -= used
        payer['version'] += 1
    conservation(state['objects'], spec)
    exact(row['after'], state, 'committed ledger')
    return next_id


def verify_scenario(raw, spec, manifest):
    spec = dict(spec, _members=member_ids(spec,manifest['artifacts']['smoke.bpa']))
    exact(raw['case_id'], spec['case_id'], 'case identity')
    modes = ['off', 'count-only', 'trace']
    exact(spec['probe_modes'], modes, 'frozen modes')
    exact([v['probe'] for v in raw['variants']], modes, 'probe coverage')
    projections = []
    operations = []
    for v in raw['variants']:
        mode = v['probe']
        trace = mode == 'trace'
        exact((v['observer_attached'], v['controller_attached']), (trace, trace), 'probe attachment')
        d = v['deployment']
        exact(d['receipt']['status'], 'Committed', 'deployment')
        for key, filename in [('bpa_sha256', 'smoke.bpa'), ('kernel_sha256', 'kernel.elf')]:
            exact(d[key], manifest['artifacts'][filename], 'deployed artifact')
        if spec.get('members'):
            exact(d['members'],spec['_members'],'independent deployed protocol identities')
        state = initial(spec)
        exact(v['initial'], state, 'deployed ledger')
        conservation(state['objects'], spec)
        clock = [22, 33]
        next_id = max([94] + [o['id'] for o in state['objects']]) + 1
        rows = v['transactions']
        exact([r['name'] for r in rows], [s['name'] for s in spec['steps']], 'sequence')
        for tx, (step, row) in enumerate(zip(spec['steps'], rows), 2):
            try:
                if spec.get('trusted_clock'):
                    next_clock = step.get('clock', clock)
                    check(next_clock[0] >= clock[0] and next_clock[1] >= clock[1], 'monotonic node clock')
                    clock = next_clock
                    exact(row['clock'], clock, 'trusted node epoch and timestamp')
                exact(row['before'], state, 'continuous ledger')
                next_id = transition(spec, step, state, tx, next_id, row)
                ran = step['expect'].get('failure') != 'unauthorized'
                if mode == 'count-only':
                    verify_counts(row['probe_counts'], tx, executed=ran)
                else:
                    exact(row['probe_counts'], None, 'unexpected counts')
                if trace:
                    observation = row['observation']
                    classes = [t['class'] for t in observation['termination']]
                    terminal = 'UserError' if step['expect'].get('failure') else 'Completed'
                    exact(classes, [terminal] if ran else [], 'VM termination')
                    if 'calls' in step['expect']:
                        calls=sum(e['kind']=='UserToKernel' and e['call']==1 for e in observation['vm'])
                        exact(calls,step['expect']['calls'],'real cross-domain protocol calls')
                    if 'tentative_events' in step['expect']:
                        calls = sum(e['kind'] == 'UserToKernel' and e['call'] == KCALL_EVENT
                                    for e in observation['vm'])
                        exact(calls, step['expect']['tentative_events'], 'event staged before rollback')
                        exact(observation['effects'], [], 'failed transaction effects')
                else:
                    exact(row['observation'], None, 'unexpected trace')
                check(row['elapsed_ns'] > 0, 'execution time')
            except (ValueError, KeyError, IndexError, TypeError) as error:
                raise ValueError(f"{spec['case_id']} {mode} {step['name']}: {error}") from error
            operations.append(dict(probe=mode, operation=step['name'], status=row['receipt']['status'],
                                   gas=row['receipt']['gas'], elapsed_ns=row['elapsed_ns']))
        exact(v['final'], state, 'final ledger')
        projections.append([canonical(r) | ({'clock': r['clock']} if spec.get('trusted_clock') else {}) for r in rows])
    for projection in projections[1:]:
        exact(projection, projections[0], 'cross-probe transaction and ledger')
    return dict(semantic_sha256=hashlib.sha256(json.dumps(projections[0], sort_keys=True).encode()).hexdigest(),
                operations=operations)


def check_mutations(raw, spec, manifest):
    verify_scenario(raw, spec, manifest)
    first_commit = next(i for i,s in enumerate(spec['steps']) if not s['expect'].get('failure'))
    first_failure = next(i for i,s in enumerate(spec['steps']) if s['expect'].get('failure'))
    tests = []
    mutations = ['wire', 'balance', 'fee', 'failed-event', 'missing-step', 'probe']
    if spec.get('trusted_clock'):
        mutations += ['ownership', 'partial-commit', 'binding', 'clock']
    if spec.get('members'):
        mutations += ['member-identity']
    if any(s['expect'].get('calls', 0) for s in spec['steps']):
        mutations += ['protocol-call-count']
    for name in mutations:
        value = deepcopy(raw)
        rows = value['variants'][0]['transactions']
        if name == 'wire':
            rows[0]['transaction_bytes'][-1] ^= 1
        elif name == 'balance':
            rows[first_commit]['after']['objects'][0]['bytes'][-1] ^= 1
        elif name == 'fee':
            rows[first_commit]['receipt']['fee']['amount'] += 1
        elif name == 'failed-event':
            rows[first_failure]['receipt']['events'].append({})
        elif name == 'missing-step':
            rows.pop()
        elif name == 'probe':
            value['variants'][1]['transactions'][0]['probe_counts'] = None
        elif name == 'ownership':
            rows[first_commit]['after']['objects'][0]['owner'] = 'account:43'
        elif name == 'partial-commit':
            rows[first_failure]['receipt']['changed'] = [101]
        elif name == 'binding':
            rows[first_commit]['after']['bindings'][0][-1] = None
        elif name == 'clock':
            rows[-1]['clock'][0] += 1
        elif name == 'member-identity':
            value['variants'][0]['deployment']['members'][spec['module']] += 1
        elif name == 'protocol-call-count':
            index = next(i for i,s in enumerate(spec['steps']) if s['expect'].get('calls',0)>0)
            events = value['variants'][2]['transactions'][index]['observation']['vm']
            events.pop(next(i for i,e in enumerate(events) if e['kind']=='UserToKernel' and e['call']==1))
        try:
            verify_scenario(value, spec, manifest)
        except (ValueError, KeyError, TypeError, IndexError):
            tests.append(name)
        else:
            raise ValueError('scenario oracle accepted changed ' + name)
    return dict(status='pass', count=len(tests), tests=tests)
