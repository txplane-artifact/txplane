"""Replay G7 resource identities independently of the producer's counters.

This proves lifecycle/ownership observations, not allocated heap bytes or timing.
Business receipts and artifact provenance must be checked by the caller as well.
"""
from collections import Counter
from e05_experiment import require

KINDS = ('kernel', 'user', 'context')
MANUAL_COUNTS = {'mapping.reused_bindings', 'mapping.refreshed_bindings',
                 'mapping.projected_pages', 'mapping.private_pages', 'mapping.object_pages'}


def inventory(rows):
    result = {}
    for identity, kind, size in rows:
        require(type(identity) is int and identity > 0 and identity not in result and
                kind in KINDS and type(size) is int and size > 0,
                'G7 invalid or duplicate resource inventory')
        result[identity] = (kind, size)
    return result


def live_inventory(snapshot):
    return inventory([(int(identity), *value) for identity, value in snapshot['live_resources'].items()])


def replay(snapshot, mode, committed, all_ids):
    require(snapshot['schema'] == 'txplane.e07.g7.resources.v1' and
            snapshot['probe_mode'] == 'trace' and not snapshot['errors'] and
            snapshot['dropped_events'] == 0, 'G7 invalid or truncated resource trace')
    live = inventory(snapshot['initial_resources'])
    inherited = set(live)
    counts = Counter()
    peaks = {kind: sum(k == kind for k, _ in live.values()) for kind in KINDS}
    views, stack, active, assigned, context_executor = {}, [], {}, {}, {}
    touched, sanitized, published, checked_out = set(), set(), set(), set()
    peak_frames = peak_active = 0
    kernel = shared = finalized = pending = None
    for event in snapshot['events']:
        require(set(event) == {'operation', 'kind', 'id', 'view', 'value'}, 'G7 malformed resource event')
        op, kind, identity, view, value = (event[k] for k in ('operation', 'kind', 'id', 'view', 'value'))
        require(all(type(v) is int and v >= 0 for v in (identity, view, value)), 'G7 invalid event integer')
        counts[kind + '.' + op] += 1
        if op == 'construct':
            require(kind in KINDS and identity > 0 and identity not in all_ids and value > 0,
                    'G7 resource identity reused or invalid construction')
            all_ids.add(identity)
            live[identity] = (kind, value)
            peaks[kind] = max(peaks[kind], sum(k == kind for k, _ in live.values()))
        elif op == 'destroy':
            require(identity in live and live[identity][0] == kind and identity not in active.values(),
                    'G7 destroyed missing or active resource')
            del live[identity]
        elif kind == 'kernel' and op == 'execute':
            require(kernel is None and live.get(identity, (None,))[0] == 'kernel', 'G7 invalid Kernel identity')
            kernel = identity
        elif kind == 'frame' and op == 'verified_context':
            require(kernel is not None and view > 0, 'G7 context precedes Kernel')
            if view in views:
                require(views[view] == (identity, value) and view in stack,
                        'G7 stale or changed View identity')
                index = stack.index(view)
                if index + 1 != len(stack):
                    require(index + 2 == len(stack), 'G7 return skipped its immediate parent')
                    stack.pop()
                    counts['frame.parent_restore'] += 1
            else:
                require(all(views[v][0] != identity for v in stack), 'G7 child overwrote ancestor owner')
                views[view] = (identity, value)
                if stack:
                    counts['frame.parent_suspend'] += 1
                stack.append(view)
                counts['frame.activate'] += 1
            peak_frames = max(peak_frames, len(stack))
        elif kind == 'pool':
            if op == 'begin':
                require(counts['pool.begin'] == 1 and not active, 'G7 duplicate pool begin')
            elif op in ('miss', 'checkout_idle', 'checkout_provisional', 'shared_miss', 'shared_checkout_idle'):
                require(live.get(identity, (None,))[0] == 'user' and identity not in active.values(),
                        'G7 acquired missing or active ancestor resource')
                require(stack and stack[-1] == view and views[view][1] == value,
                        'G7 checkout lacks validated target')
                if mode == 'P':
                    require(op in ('miss', 'checkout_idle', 'checkout_provisional'), 'G7 wrong P acquisition')
                    require(op != 'checkout_provisional' or identity in sanitized, 'G7 reused unsanitized instance')
                    require(op != 'checkout_idle' or identity in inherited and identity not in touched, 'G7 resource falsely claimed idle')
                    require(op != 'miss' or identity not in inherited and identity not in touched, 'G7 false construction miss')
                else:
                    require(mode == 'H' and shared is None and op.startswith('shared_'), 'G7 multiple H executors')
                    require((op == 'shared_checkout_idle') == (identity in inherited), 'G7 false H pool acquisition')
                    shared = identity
                checked_out.add(identity)
            elif op == 'stage_pending':
                require(mode in ('P', 'H') and not active and pending is None, 'G7 invalid pending release')
                pending = identity
            elif op == 'finalize':
                require(pending == identity and finalized is None and value == int(committed),
                        'G7 publication precedes matching final receipt')
                finalized = identity
            else:
                raise ValueError('G7 unknown pool event: ' + op)
        elif kind in ('user', 'context'):
            require(live.get(identity, (None,))[0] == kind, 'G7 event names missing resource')
            if op == 'activate':
                require((kind == 'context') == (mode == 'H') and mode != 'T', 'G7 wrong frame resource kind')
                require(stack and stack[-1] == view and views[view][1] == value and
                        view not in assigned and identity not in active.values(),
                        'G7 activation overwrote ancestor or reused frame')
                if mode == 'P':
                    require(identity in checked_out, 'G7 P activated without acquisition')
                    checked_out.remove(identity)
                active[view] = assigned[view] = identity
                touched.add(identity)
                sanitized.discard(identity)
                peak_active = max(peak_active, len(active))
            elif op == 'context_executor':
                require(mode == 'H' and identity == shared and active.get(view) == value and
                        view not in context_executor, 'G7 H context/executor mismatch')
                context_executor[view] = identity
                touched.add(identity)
            elif op == 'bind':
                require(mode != 'T' and stack and stack[-1] == view and views[view][1] == value and
                        (context_executor.get(view) if mode == 'H' else active.get(view)) == identity,
                        'G7 binding differs from verified frame resource')
                sanitized.discard(identity)
            elif op == 'sanitize':
                sanitized.add(identity)
            elif op == 'frame_release':
                require(active.get(view) == identity and views[view][1] == value and
                        next(reversed(active)) == view, 'G7 released wrong or non-top frame')
                require(mode != 'P' or identity in sanitized, 'G7 P released unsanitized frame')
                del active[view]
            elif op == 'published_idle':
                require(mode in ('P', 'H') and finalized == value and not active and identity not in published,
                        'G7 premature or duplicate idle publication')
                require(identity not in touched or identity in sanitized, 'G7 published unsanitized resource')
                require(mode != 'P' or committed or identity not in touched, 'G7 failed P resource entered pool')
                published.add(identity)
            else:
                raise ValueError('G7 unknown resource event: ' + op)
        else:
            raise ValueError('G7 unknown event kind: ' + kind)
    require(not active and live == live_inventory(snapshot), 'G7 live resource inventory differs from events')
    require(kernel == snapshot['kernel_id'] and kernel is not None, 'G7 Kernel summary differs')
    require(views == {int(v): tuple(info) for v, info in snapshot['views'].items()}, 'G7 View summary differs')
    observed = {k: v for k, v in snapshot['counts'].items() if k not in MANUAL_COUNTS}
    require(dict(counts) == observed, 'G7 lifecycle counters differ from events')
    require(all(snapshot['peak'].get(k, 0) == v for k, v in peaks.items()) and
            snapshot['peak'].get('active_frames', 0) == peak_frames and
            snapshot['peak'].get('active_user_instances', 0) == (int(shared is not None) if mode == 'H' else peak_active) and
            snapshot['peak'].get('active_contexts', 0) == (peak_active if mode == 'H' else 0),
            'G7 lifecycle peaks differ from events')
    if mode == 'T':
        require(not assigned and not touched and peaks['user'] == peaks['context'] == 0, 'G7 T created separate USER resources')
    else:
        require(set(assigned) == set(views), 'G7 verified frame lacks execution resource')
    if mode == 'F':
        require(counts['user.construct'] == counts['user.destroy'] == len(views) and not published,
                'G7 F did not construct and destroy every frame instance')
    if mode in ('P', 'H'):
        require(finalized is not None and {i for i, (k, _) in live.items() if k == 'user'} == published,
                'G7 idle inventory lacks final publication')
    if mode == 'H':
        require(counts['context.construct'] == counts['context.destroy'] == len(views) and
                set(context_executor) == set(views) and peaks['user'] <= 1,
                'G7 H context lifetime or executor count differs')
    return live


def verify_resource_sequence(raw, mode, probe):
    require(mode in ('T', 'F', 'P', 'H') and probe in ('off', 'count', 'trace'), 'G7 invalid resource selection')
    rows = [r for r in raw['transactions'] if r['role'] != 'deploy']
    require(rows and rows[0]['role'] == 'cold', 'G7 resource sequence has no cold first invocation')
    previous, all_ids, last = {}, set(), None
    for row in rows:
        snapshot = row['execution_resources']
        if probe == 'off':
            require(snapshot is None, 'G7 off artifact contains resource observer')
            continue
        require(snapshot['schema'] == 'txplane.e07.g7.resources.v1' and snapshot['probe_mode'] == probe and
                not snapshot['errors'] and snapshot['dropped_events'] == 0, 'G7 invalid resource snapshot')
        require(inventory(snapshot['initial_resources']) == previous, 'G7 resources discontinuous between transactions')
        if probe == 'trace':
            previous = replay(snapshot, mode, row['receipt']['status'] == 'Committed', all_ids)
        else:
            require('events' not in snapshot, 'G7 count artifact contains trace events')
            previous = live_inventory(snapshot)
        last = snapshot
    after = raw['resources_after_factory_drop']
    if probe == 'off':
        require(after is None, 'G7 off artifact contains cleanup observer')
    else:
        require(not after['errors'] and not after['dropped_events'] and not after['live_resources'],
                'G7 Factory retained execution resources')
        if probe == 'trace':
            events = after['events']
            n = len(last['events'])
            require(events[:n] == last['events'], 'G7 Factory cleanup rewrote preceding evidence')
            for event in events[n:]:
                identity = event['id']
                require(event['operation'] == 'destroy' and identity in previous and
                        previous[identity][0] == event['kind'], 'G7 invalid Factory destructor evidence')
                del previous[identity]
            require(not previous, 'G7 Factory destructor evidence incomplete')
    return dict(mode=mode, probe=probe, transactions=len(rows),
                lifecycle_replayed=probe == 'trace', heap_bytes_verified=False, performance_qualified=False)
