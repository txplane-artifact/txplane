"""Recompute E04 effect predicates for the ordinary registered-writer checkpoint."""
import argparse
import csv
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))
from domain_oracle import member_artifacts
from e07_security_oracle import transcript
from real_evidence import file_digest, meter, no_business_commit, require, returned, terminal

SUCCESS = ('effect/valid-object-version', 'effect/valid-source-frame')
FAILURE = ('effect/failure-no-object-version-commit', 'effect/failure-no-partial-write', 'effect/failure-no-user-result')
FEE = 'effect/single-fee-settlement'
ROLES = ('initial', 'root-cancel', 'recovery-root', 'worker-cancel', 'recovery-worker')


def verify(cell, retrieval, catalog):
    cell = Path(cell)
    raw = cell / 'raw.jsonl'
    rows, request = transcript(raw, cell / 'request.json')
    release = json.loads(Path(retrieval).read_bytes())
    proof = release['replay']
    require(proof['experiment'] == 'E01' and proof['status'] == 'PASS' and proof['transactions'] == 5
            and proof['raw_sha256'] == file_digest(raw) and request['contract_id'] == 'w-transaction-writer-v1',
            'the E01 transaction stream has no matching independent retrieval')
    with Path(catalog).open() as stream:
        targets = {r['target_id'] for r in csv.DictReader(stream, delimiter='\t') if r['case_id'] == 'E04-EFFECT'}
    require(len(targets) == 20 and set((*SUCCESS, *FAILURE, FEE)) <= targets, 'E04 effect catalog differs')
    seed = rows[0]['seed_deployment']
    members = member_artifacts(request['artifacts']['guest_bpa']['sha256'], ('exp_root', 'exp_worker'))
    require(seed['bpa_sha256'] == request['artifacts']['guest_bpa']['sha256']
            and [(m['name'], m['artifact_id'], m['type_bindings'], m['create_set']) for m in seed['modules']]
            == [('exp_root', members['exp_root'], [], []),
                ('exp_worker', members['exp_worker'], [[61447, 0x80000000]], [0x80000000])],
            'writer type and defining member differ')
    require(len(rows) == 3 and rows[1]['completed'] and rows[1]['initialization']['setup'] == 'history'
            and [r['role'] for r in rows[1]['executions']] == list(ROLES), 'incomplete E01 ledger history')
    evidence = {t: [] for t in (*SUCCESS, *FAILURE, FEE)}
    previous = None
    byte, version = 7, 1
    for index, row in enumerate(rows[1]['executions']):
        x = row['execution']
        before, after, receipt, obs = (x[k] for k in ('before', 'after', 'receipt', 'observations'))
        tx = receipt['transaction']
        require(row['fault'] is None and tx == 1000 + index and (previous is None or before == previous)
                and before['bindings'] == after['bindings']
                and before['objects'] == [dict(id=101, value=dict(owner='account:42', type=0x80000000,
                                                                  version=version, bytes=[byte, 0, 0, 0]))],
                'history, object identity or input state differs')
        store, = [e for e in obs['vm'] if e['kind'] == 'ObjectStore' and e['mode'] == 'User']
        require(store['transaction'] == tx and store['ids'] == [0x04000001] and store['output'] == [byte + 1, 0, 0, 0],
                'missing real provisional store on the input object')
        charged = meter(x, stage_objects=[dict(id=0, operation='Update', length=4, ownership=False)])
        require(receipt['fee']['amount'] == charged['actual_gas'] and receipt['fee']['amount'] > 0,
                'fee payer debit differs from independently priced execution')
        evidence[FEE].append(tx)
        if row['role'].endswith('cancel'):
            expected = (101, 0) if row['role'] == 'root-cancel' else (102, 1)
            require(terminal(x) == 'UserError' and returned(x) is None
                    and (receipt['failure']['code'], receipt['failure']['frame']) == expected, 'wrong application cancellation')
            no_business_commit(x)
            for target in FAILURE:
                evidence[target].append(tx)
        else:
            require(terminal(x) == 'Completed' and receipt['status'] == 'Committed' and receipt['failure'] is None
                    and returned(x) == [byte + 1, 0, 0, 0] and receipt['changed'] == [101], 'incomplete successful write')
            effect, = obs['effects']
            material, = effect['objects']
            write, = material['writes']
            snap, = obs['grant_snapshots']
            dirty, = snap['dirty']['Ok']
            frame = snap['frames']['Ok'][write['frame']]
            contract, = [c for c in obs['input']['contracts'] if c['id'] == frame['contract']]
            require(snap['transaction'] == tx and contract['artifact'] == members['exp_worker']
                    and frame['domain'] == contract['domain'] and write == {'frame': 1, 'grant': 1}
                    and (dirty['frame'], dirty['grant'], dirty['object']) == (write['frame'], write['grant'], 0)
                    and store['owner'] == write['frame'] and material['id'] == 0 and material['data'] == store['output']
                    and material['operation'] == 'Update' and material['type'] == 0x80000000,
                    'committed material differs from its source frame, dirty grant or object')
            byte += 1
            version += 1
            require(after['objects'] == [dict(id=101, value=dict(owner='account:42', type=0x80000000,
                                                                 version=version, bytes=[byte, 0, 0, 0]))],
                    'successful update did not advance exactly one version')
            for target in SUCCESS:
                evidence[target].append(tx)
        previous = after
    return dict(schema='txplane.e04.registered-writer-effects.v1', status='PASS',
                scope='development checkpoint, ordinary transactions on a single registered object',
                original_case='E04-EFFECT', original_denominator=20, full_e04='INCOMPLETE',
                source_patch_sha256=release['source_patch_sha256'], upstream_archive_sha256=release['sha256'],
                raw_sha256=file_digest(raw), request_sha256=file_digest(cell/'request.json'),
                catalog_sha256=file_digest(catalog), reader_sha256=file_digest(Path(__file__)), targets=evidence)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('cell', type=Path)
    cli.add_argument('--retrieval', type=Path, required=True)
    cli.add_argument('--catalog', type=Path, default=Path(__file__).with_name('r02-targets-20261114.tsv'))
    args = cli.parse_args()
    print(json.dumps(verify(args.cell, args.retrieval, args.catalog), sort_keys=True, indent=2))
