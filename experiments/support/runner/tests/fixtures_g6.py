"""Small synthetic G6 oracle inputs; never VM evidence or performance samples."""
from copy import deepcopy

import e07_g6_experiment as g6


def sequence(mode='reuse', probe='count', clear=True):
    receipt = dict(status='Committed', raw_status=0, failure=None, returned_hex='',
                   events_hex=[], changed_objects=[], created_objects=[], deleted_objects=[],
                   gas_consumed=1, native_instructions=1, cross_domain_calls=0, object_effect_count=0)
    transactions = [dict(receipt=deepcopy(receipt), fee_settlement={})]
    rows = []
    counts = dict(lookups=0, hits=0, cold_constructions=0)
    entries = 0
    for i in range(8):
        cleared = clear and i == 4
        if cleared:
            entries = 0
        before = dict(entries=entries, cleared=cleared, reuse_verified_identity=False,
                      counts=counts.copy() if probe == 'count' else None)
        cold = mode == 'bypass' or i == 0 or cleared
        counts['lookups'] += 1
        counts['hits'] += int(not cold)
        counts['cold_constructions'] += int(cold)
        entries = int(mode == 'reuse')
        after = dict(entries=entries, cleared=False, reuse_verified_identity=False,
                     counts=counts.copy() if probe == 'count' else None)
        rows.append(dict(step=i, before=before, after=after))
        tx_receipt = dict(deepcopy(receipt), cache=dict(cache_hits=int(not cold),
                         cache_misses=int(cold), parse_ns=0, prelink_ns=0))
        transactions.append(dict(receipt=tx_receipt, fee_settlement={},
                                 role='warmup' if i < 3 else 'measure',
                                 service_start_ns=i * 10, service_end_ns=i * 10 + 1))
    return dict(terminal_status='completed', fallback_count=0, transactions=transactions,
                objects_before=[], objects_after=[], gas_before={}, gas_after={},
                artifact_cache_experiment=dict(mode=mode, probe=probe, rows=rows))


def correctness_bundle(directory):
    """Exercise the collector with temporary input files, without executing builds."""
    base = {}
    for kind, suffix in (('bpa', '.bpa'), ('kernel', '.elf')):
        path = directory / (kind + suffix)
        path.write_bytes(b'unit-test input, not an executable')
        base[kind + '_sha256'] = g6.sha(path)
    builds, proof = {}, {}
    for variant in g6.VARIANTS:
        (directory / variant).write_bytes(b'unit-test driver identity, not an executable')
        builds[variant] = dict(sha256=g6.sha(directory / variant), features=g6.features(variant))
        proof[variant] = dict(resolved=dict(
            txplane_chain=sorted(set(g6.features(variant)) | {'e07-artifact-cache', 'riscv32-vm', 'software-mmu'}),
            riscv32_vm=['software-mmu', 'software-mmu-only']))
    g6.write(directory / 'manifest.json', dict(schema='txplane.e07-g6.build.v3',
              profile='paper', base=base, builds=builds))
    g6.write(directory / 'compiled-features.json', proof)
    g6.write(directory / 'host.json', {})
    runs = [row for row in g6.run_catalog('paper') if row['clear']]
    g6.write(directory / 'runs.json', runs)
    for run in runs:
        variant = run['variant']
        mode, probe = variant.split('-')
        raw = directory / 'raw' / run['name']
        request = dict(artifact_cache_experiment=dict(mode=mode, clear_before_steps=[4]), steps=[
            dict(module='bench', function='minimal', entry_id=0, payload_hex='', access=None,
                 expected='Committed', role='warmup' if i < 3 else 'measure') for i in range(8)])
        g6.write(raw / 'request.json', request)
        value = sequence(mode, probe)
        value.update(base, process_instance_id=variant, driver_sha256=builds[variant]['sha256'],
                     request_sha256=g6.sha(raw / 'request.json'))
        g6.write(raw / 'sequence.json', value)
        g6.write(raw / 'command.json', dict(binary_sha256=builds[variant]['sha256'], before={}))
        g6.write(raw / 'host-after.json', {})


def compiler_ir(count=False):
    """Minimal LLVM text for the isolation parser, not compiler-generated proof."""
    header = ('source_filename = "unit-g6"\n'
              'target datalayout = "e-p:64:64"\n'
              'target triple = "x86_64-unknown-linux-gnu"\n')
    if count:
        header += '@interpreter2g6COUNTS = global i64 0\n'
        body = ('  %previous = load i64, ptr @interpreter2g6COUNTS\n'
                '  %next = add i64 %previous, 1\n'
                '  store i64 %next, ptr @interpreter2g6COUNTS\n')
    else:
        body = '  %next = add i64 %value, 1\n'
    return header + 'define i64 @interpreter_domain_artifact(i64 %value) {\n' + body + '  ret i64 %next\n}\n'
