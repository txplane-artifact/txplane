"""Execute and replay ordinary three-frame settlement and cancellation on a registered-type ledger."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'experiments/support/runner'), str(ROOT/'scripts')]

from domain_oracle import member_artifacts
from e05_comp import write
from e07_security_oracle import transcript
from real_evidence import file_digest as sha, meter, no_business_commit, require, returned
from registered_writer_trace import execute, verify_fixture

PROJECT = 'experiments/workloads/w-callback-settlement'
READER = 'experiments/e05-composition-evolution/callback_writer.py'
MEMBERS = ('exp_root', 'exp_worker')
MODES = (('settle', 0), ('cancel', 1), ('recover', 0))
POSITION_TYPE, SALE_TYPE = 0x80000000, 0x80000001


def words(*values):
    return b''.join(v.to_bytes(4, 'little') for v in values)


def make_request(artifacts, guest_hash, reader_hash):
    objects = [dict(id=101, version=0, owner=42, type_id=61447, data_hex=words(100,0).hex()),
               dict(id=102, version=0, owner=42, type_id=61448, data_hex=words(7).hex())]
    steps = [dict(role=role, module='exp_root', function='liquidate', payload_hex=words(mode).hex(),
                  objects=[], limit=8_000_000, transaction_id=1000+i) for i,(role,mode) in enumerate(MODES)]
    return dict(schema='txplane.control-sequence.request.v1', run_id='registered-callback-settlement',
                contract_id='w-callback-settlement-v1', contract_sha256=guest_hash, plan_sha256=reader_hash,
                seed=0, profile='quick', artifacts=artifacts,
                genesis=dict(caller=42, gas=dict(id=90, owner=42, version=1, balance=1_000_000_000), objects=objects),
                runner_config=dict(max_resource_limit=8_000_000, block_height=100, epoch=1, timestamp=1),
                vectors=[dict(id='SETTLEMENT-RECOVERY', family='registered-callback', case_ids=['E05-COMP'],
                              path_targets=[], probe='trace', trace_scope='full', setup='history', recipe=dict(steps=steps))])


def business_state(members, debt, settled, sale, version):
    def obj(ident, member, type_id, content):
        return dict(id=ident, value=dict(owner=f'contract:{members[member]}', type=type_id,
                                         version=version, bytes=list(content)))
    return [obj(101, MEMBERS[0], POSITION_TYPE, words(debt,settled)),
            obj(102, MEMBERS[1], SALE_TYPE, words(sale))]


def verify_stores(execution, debt, members):
    obs = execution['observations']
    contracts = {c['name']: c['id'] for c in obs['input']['contracts']}
    domains = {c['name']: c['domain'] for c in obs['input']['contracts']}
    require(len(set(domains.values())) == 2 and {c['name']:c['artifact'] for c in obs['input']['contracts']} == members,
            'callback code or domain identity differs')
    index = {o['id']: i for i,o in enumerate(obs['input']['objects'])}
    require(set(index) == {101,102}, 'callback imports differ')
    routes = [(contracts[MEMBERS[1]], 0), (contracts[MEMBERS[0]], 1)]
    require(obs['input']['root_entry'] == 0 and execution['root_contract'] == members[MEMBERS[0]]
            and [(b['contract'], b['entry']) for b in obs['input']['call_bindings']] == routes,
            'callback entry or call bindings differ')
    for snapshot in obs['grant_snapshots']:
        frames = snapshot['frames']['Ok']
        expected = [(contracts[name], domains[name], entry, parent)
                    for name, entry, parent in ((MEMBERS[0], 0, 0xffffffff), (MEMBERS[1], 0, 0), (MEMBERS[0], 1, 1))]
        require([(f['contract'], f['domain'], f['entry'], f['parent']) for f in frames] == expected,
                'settlement did not re-enter the market domain')
    vm = obs['vm']
    calls = [e for e in vm if e['kind']=='UserToKernel' and e['call']==1]
    stores = [e for e in vm if e['kind']=='ObjectStore' and e['mode']=='User']
    expect = [(101, MEMBERS[0], 0, debt-1), (102, MEMBERS[1], 0, debt), (101, MEMBERS[0], 4, debt)]
    require(len(stores)==3 and len(calls)==2 and
            stores[0]['sequence'] < calls[0]['sequence'] < stores[1]['sequence'] < calls[1]['sequence'] < stores[2]['sequence']
            and all((s['view'],s['generation']) == (c['view'],c['generation']) for s,c in zip(stores,calls))
            and len({(s['view'],s['generation']) for s in stores})==3, 'callback frame or store order differs')
    pages = {}
    installs = [e for e in vm if e['kind']=='ContextInstalled' and e['call']==0 and e['mode']=='User']
    require(len(installs)==3 and bool(obs['grant_snapshots']) == (execution['receipt']['status']=='Committed'),
            'callback initial frame contexts or final grant observations differ')
    for slot, (event, installed, (ident, name, offset, value)) in enumerate(zip(stores, installs, expect)):
        handle = 0x04000001 + index[ident]
        latest = max((e for e in vm if e['kind']=='MemoryPublished' and e['sequence'] < event['sequence']),
                     key=lambda e:e['sequence'])
        page, = [p for p in latest['pages'] if p['view']==event['view'] and p['generation']==event['generation']
                 and p['va']*4096+offset==event['access_address']]
        # VM page owners name invocation slots. The callback executes in slot 2 of the market domain.
        require(installed['sequence'] < event['sequence']
                and (installed['owner'],installed['view'],installed['generation'])==(slot,event['view'],event['generation'])
                and (event['owner'],event['ids'],event['output'])==(slot,[handle],list(words(value)))
                and (page['object'],page['slot'],page['perm'])==(handle,slot,11)
                and not page['immutable'], 'callback wrote a different frame, object or word')
        require(pages.setdefault(ident,page['backing'])==page['backing'], 'market backing changed on callback')
    return index, [s['sequence'] for s in stores]


def verify(output, trace):
    output, trace = Path(output), Path(trace)
    paths, source = verify_fixture(output, trace, PROJECT, MEMBERS)
    rows, req = transcript(output/'raw.jsonl', output/'request.json')
    artifacts = {name:dict(path=req['artifacts'][name]['path'],sha256=sha(p)) for name,p in paths.items()}
    require(req == make_request(artifacts, source['files'][PROJECT+'/guest.rs'], source['files'][READER]),
            'callback request differs from its sealed protocol')
    require(len(rows)==3 and rows[0]['memory_backend']=='software-mmu' and rows[0]['capabilities']['compiled_g3_probe']=='trace',
            'callback software trace missing')
    seed = rows[0]['seed_deployment']
    members = member_artifacts(sha(paths['guest_bpa']), MEMBERS)
    require(seed['receipt']['status']=='Committed' and seed['suite_id']==7 and seed['kernel_sha256']==sha(paths['kernel'])
            and seed['bpa_sha256']==sha(paths['guest_bpa']), 'callback deployment differs')
    expected = [(MEMBERS[0], members[MEMBERS[0]], [[61447,POSITION_TYPE]], [POSITION_TYPE]),
                (MEMBERS[1], members[MEMBERS[1]], [[61448,SALE_TYPE]], [SALE_TYPE])]
    require([(m['name'],m['artifact_id'],m['type_bindings'],m['create_set']) for m in seed['modules']]==expected,
            'callback type publication differs')
    vec = rows[1]
    require(vec['completed'] and vec['initialization']['fresh_factory'] and vec['initialization']['snapshot_equal']
            and vec['initialization']['setup']=='history' and len(vec['executions'])==len(MODES), 'missing ledger history')
    bindings = [[members[MEMBERS[0]],1,101],[members[MEMBERS[1]],2,102]]
    previous = None
    debt, settled, sale, version = 100, 0, 7, 0
    results = []
    for i, ((role, mode), record) in enumerate(zip(MODES,vec['executions'])):
        x = record['execution']
        before, receipt, after = x['before'], x['receipt'], x['after']
        require(before['objects']==business_state(members,debt,settled,sale,version) and before['bindings']==after['bindings']==bindings
                and (previous is None or previous==before) and record['role']==role and record['fault'] is None
                and receipt['transaction']==1000+i and receipt['cross_domain_calls']==2, 'callback history or bindings differ')
        index, stores = verify_stores(x, debt, members)
        if mode:
            no_business_commit(x)
            failure = receipt['failure']
            require(receipt['status']=='Rejected(InvalidEffect)' and returned(x) is None and
                    (failure['kind'],failure['code'],failure['frame'],failure['contract'])==(1,103,2,0),
                    'callback cancellation differs')
        else:
            require(receipt['status']=='Committed' and receipt['failure'] is None and returned(x)==list(words(debt))
                    and receipt['changed']==[101,102] and not any(receipt[k] for k in ('created','deleted','events')),
                    'callback settlement differs')
            settled, sale = debt, debt
            debt -= 1
            version += 1
        require(after['objects']==business_state(members,debt,settled,sale,version), 'callback business state differs')
        charged = meter(x, stage_objects=[dict(id=index[ident],operation='Update',length=size,ownership=False)
                                          for ident,size in ((101,8),(102,4))])
        results.append(dict(role=role,status=receipt['status'],debt=debt,settled=settled,sale=sale,version=version,
                            stores=stores,gas=charged['actual_gas']))
        previous = after
    return dict(status='PASS', scope='registered-type development callback settlement', transactions=results,
                raw_sha256=sha(output/'raw.jsonl'), request_sha256=sha(output/'request.json'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('run','verify'))
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--trace-build',type=Path,required=True)
    args = parser.parse_args()
    if args.action=='run':
        execute(ROOT, args.output, args.trace_build, PROJECT, MEMBERS, make_request, __file__)
    result = verify(args.output, args.trace_build)
    if args.action=='run': write(args.output/'verification.json',result)
    print(json.dumps(result,indent=2))
