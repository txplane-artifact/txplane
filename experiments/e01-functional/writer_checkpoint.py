"""Build and independently replay the E01 definition-domain write and rollback checkpoint."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'experiments/support/runner'), str(ROOT / 'scripts')]

from e05_comp import write
from e07_security_oracle import transcript
from real_evidence import file_digest as sha, meter, no_business_commit, require, returned
from registered_writer_trace import execute, verify_fixture

PROJECT = 'experiments/workloads/w-transaction-writer'
MEMBERS = ('exp_root', 'exp_worker')
OPERATIONS = (('initial', 0), ('root-cancel', 1), ('recovery-root', 0),
              ('worker-cancel', 2), ('recovery-worker', 0))


def make_request(inputs, contract_sha, plan_sha):
    steps = [dict(role=role, module='exp_root', function='write',
                  payload_hex=op.to_bytes(4, 'little').hex(), objects=[dict(id=101, access='write')],
                  limit=8_000_000, transaction_id=1000 + i) for i, (role, op) in enumerate(OPERATIONS)]
    return dict(schema='txplane.control-sequence.request.v1', run_id='e01-registered-writer',
                contract_id='w-transaction-writer-v1', contract_sha256=contract_sha, plan_sha256=plan_sha,
                seed=0, profile='quick', artifacts=inputs,
                genesis=dict(caller=42, gas=dict(id=90, owner=42, version=1, balance=1_000_000_000),
                             objects=[dict(id=101, version=1, owner=42, type_id=61447, data_hex='07000000')]),
                runner_config=dict(max_resource_limit=8_000_000, block_height=100, epoch=1, timestamp=1),
                vectors=[dict(id='E01-WRITER-ROLLBACK', family='e01-registered-writer-v1',
                              case_ids=['E01-SUCCESS', 'E01-PANIC'], path_targets=[], probe='trace', trace_scope='full',
                              setup='history', recipe=dict(steps=steps))])


def verify(output, trace_build):
    output, trace_build = Path(output), Path(trace_build)
    paths, source = verify_fixture(output, trace_build, PROJECT, MEMBERS)
    rows, request = transcript(output / 'raw.jsonl', output / 'request.json')
    expected = make_request({k: dict(path=request['artifacts'][k]['path'], sha256=sha(p)) for k, p in paths.items()},
                            source['files'][PROJECT + '/guest.rs'], source['files']['experiments/e01-functional/writer_checkpoint.py'])
    require(request == expected and rows[0]['memory_backend'] == 'software-mmu' and
            rows[0]['capabilities']['compiled_g3_probe'] == 'trace', 'wrong registered writer request')
    seed = rows[0]['seed_deployment']
    modules = {m['name']: m for m in seed['modules']}
    require(seed['receipt']['status'] == 'Committed' and set(modules) == set(MEMBERS) and
            modules['exp_root']['type_bindings'] == modules['exp_root']['create_set'] == [] and
            modules['exp_worker']['type_bindings'] == [[61447, 0x80000000]] and
            modules['exp_worker']['create_set'] == [0x80000000] and
            (seed['bpa_sha256'], seed['kernel_sha256']) == (sha(paths['guest_bpa']), sha(paths['kernel'])),
            'wrong single defining domain or deployment')
    vector = rows[1]
    require(len(rows) == 3 and vector['completed'] and vector['initialization']['fresh_factory'] and
            vector['initialization']['snapshot_equal'] and vector['initialization']['setup'] == 'history',
            'writer sequence did not start on its sealed ledger')
    require(len(vector['executions']) == len(OPERATIONS), 'writer transaction population differs')
    value, version, previous, results = 7, 1, None, []
    for i, ((role, op), record) in enumerate(zip(OPERATIONS, vector['executions'])):
        execution = record['execution']
        before, after, receipt = (execution[k] for k in ('before', 'after', 'receipt'))
        require(previous is None or previous == before, 'writer recovery did not continue its ledger')
        def state(byte, ver):
            return [dict(id=101, value=dict(owner='account:42', version=ver, type=0x80000000, bytes=[byte, 0, 0, 0]))]
        require(before['objects'] == state(value, version) and receipt['transaction'] == 1000 + i and
                record['role'] == role and record['fault'] is None and receipt['cross_domain_calls'] == 1 and
                before['bindings'] == after['bindings'], 'writer input topology or state differs')
        events = execution['observations']['vm']
        contracts = {c['name']: c for c in execution['observations']['input']['contracts']}
        require(set(contracts) == set(MEMBERS) and all(contracts[n]['artifact'] == modules[n]['artifact_id'] for n in MEMBERS),
                'writer runtime domain differs from deployment')
        stores = [e for e in events if e['kind'] == 'ObjectStore' and e['mode'] == 'User']
        require(len(stores) == 1 and stores[0]['owner'] == contracts['exp_worker']['domain'] and
                stores[0]['output'] == list((value + 1).to_bytes(4, 'little')),
                'actual counter word was not stored by the definition domain')
        store = stores[0]
        publication = max((e for e in events if e['kind'] == 'MemoryPublished' and e['sequence'] < store['sequence']),
                          key=lambda e: e['sequence'])
        args = execution['observations']['input']['arguments']
        require(len(args) == 1 and args[0]['rights'] == 3 and store['ids'] == [0x04000001 + args[0]['object']] and
                any(page['object'] == store['ids'][0] and page['slot'] == store['owner'] and page['perm'] == 11 and
                    page['view'] == store['view'] and page['generation'] == store['generation'] and
                    page['va'] * 4096 == store['access_address'] for page in publication['pages']),
                'writer store lacks the declared object mapping')
        if op:
            no_business_commit(execution)
            failure = receipt['failure']
            require(receipt['status'] == 'Rejected(InvalidEffect)' and failure['code'] == 100 + op and
                    failure['frame'] == op - 1 and returned(execution) is None, 'writer cancellation differs')
        else:
            value += 1
            version += 1
            require(receipt['status'] == 'Committed' and receipt['failure'] is None and
                    returned(execution) == list(value.to_bytes(4, 'little')) and receipt['changed'] == [101] and
                    not any(receipt[k] for k in ('created', 'deleted', 'events')), 'writer commit differs')
        require(after['objects'] == state(value, version), 'writer final object or rollback differs')
        billed = meter(execution, stage_objects=[dict(id=0, operation='Update', length=4, ownership=False)])
        results.append(dict(role=role, status=receipt['status'], byte=value, version=version,
                            gas=billed['actual_gas'], writing_domain=store['owner'], store_sequence=store['sequence']))
        previous = after
    return dict(status='PASS', qualification='E01 development, defined-writer business paths', transactions=results,
                raw_sha256=sha(output / 'raw.jsonl'), request_sha256=sha(output / 'request.json'))


def run(output, trace_build):
    execute(ROOT, output, trace_build, PROJECT, MEMBERS, make_request, __file__)
    return verify(output, trace_build)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run', 'verify'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--trace-build', type=Path, required=True)
    args = parser.parse_args()
    result = (run if args.action == 'run' else verify)(args.output, args.trace_build)
    if args.action == 'run':
        write(args.output / 'verification.json', result)
    print(json.dumps(result, indent=2))
