"""Run and replay cancellation and settlement for the bound and sender-owned E02 layouts."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'experiments/support/runner'), str(ROOT/'scripts')]
from build_storage import verify_provenance
from domain_oracle import member_artifacts
from e05_comp import command, write
from e07_r06_build import fixture
from performance_host import exclusive, selected_cpu
from real_evidence import file_digest as sha, meter, no_business_commit, require, returned
from oracle import root_authority

PROJECT = 'experiments/workloads/w-ingress-writer'
MEMBERS = ['exp_root', 'exp_worker']
TYPE = 0x80000000


def read(path):
    return json.loads(path.read_bytes())


def ledger(owner, version, word):
    return [dict(id=101, value=dict(owner=owner, version=version, type=TYPE, bytes=list(word.to_bytes(4, 'little'))))]


def verify(output):
    output = Path(output)
    inputs = output/'fixture'
    raw = read(output/'raw.json')
    build = read(output/'build.json')
    guest = read(inputs/'manifest.json')
    source = verify_provenance(inputs/'source')
    require(sha(inputs/'source/source.json') == guest['source_sha256'] == build['source_sha256']
            and build['features'] == ['registered-ingress'] and build['source_commit'] == source['base_commit']
            and build['source_patch'] == source['patch_sha256'], 'ingress source or configuration differs')
    require(guest['members'] == MEMBERS and guest['project'] == PROJECT
            and set(guest['artifacts']) == {'exp_root.so', 'exp_worker.so', 'guest.bpa', 'kernel.elf'}
            and all(sha(inputs/n) == h for n,h in guest['artifacts'].items()), 'ingress guest or kernel changed')
    require(raw['schema'] == 'txplane.e02.registered-writer-ingress.v1'
            and raw['bpa_sha256'] == sha(inputs/'guest.bpa') and raw['kernel_sha256'] == sha(inputs/'kernel.elf')
            and raw['driver_sha256'] == build['driver_sha256'] == sha(output/'driver')
            and raw['symbols_sha256'] == build['symbols_sha256'] == sha(output/'kernel-symbols.txt'),
            'ingress execution artifacts differ')
    deployment = raw['deployment']
    members = member_artifacts(raw['bpa_sha256'], MEMBERS)
    require(deployment['receipt']['status'] == 'Committed' and deployment['receipt']['transaction'] == 1
            and deployment['members'] == [dict(name=n,artifact=members[n],
                definitions=[[61447, TYPE]] if n == 'exp_worker' else [],
                create_set=[TYPE] if n == 'exp_worker' else []) for n in MEMBERS]
            and deployment['state']['objects'] == ledger('contract:100',0,7)
            and deployment['state']['bindings'] == [[100,1,101]], 'ingress publication or genesis binding differs')
    require([(c['entry'], c['operation']) for c in raw['cases']] ==
            [(layout, op) for layout in ('bound','owned') for op in (1,0)], 'missing or reordered ingress cases')
    previous, outcomes, final_states, authorities = {}, [], [], []
    for x in raw['cases']:
        entry, op, obs, receipt, before, after = (x[k] for k in ('entry','operation','observations','receipt','before','after'))
        owner = 'contract:100' if entry == 'bound' else 'account:42'
        key = [[100,1,101 if entry == 'bound' else None]]
        require(x['input_sha256'] == hashlib.sha256(bytes(x['input'])).hexdigest() and x['limit'] == 8_000_000
                and receipt['transaction'] == 11-op and receipt['cross_domain_calls'] == 1
                and before['objects'] == ledger(owner,0,7) and before['bindings'] == key,
                'ingress transaction, caller ownership or binding differs')
        if op:
            require(before['gas'] == deployment['state']['gas'], 'ingress fee payer differs at start')
        else:
            require(previous[entry] == before, 'recovery did not continue the rejected ledger')
        inp = obs['input']
        require(inp['suite'] == 7 and inp['root_entry'] == (0 if entry == 'bound' else 1)
                and inp['objects'] == [dict(id=101,version=0,type=TYPE,layout=1,length=4)]
                and {c['name']:c['artifact'] for c in inp['contracts']} == members, 'registered object or code differs')
        authority = root_authority(dict(layout='bind' if entry=='bound' else 'object',length=4),x,deployment,
                                   registered_writer=True)
        authorities.append(authority)
        events = obs['vm']
        edge, = [e for e in events if e['kind']=='UserToKernel' and e['call']==1]
        store, = [e for e in events if e['kind']=='ObjectStore' and e['mode']=='User']
        child_return, = [e for e in events if e['kind']=='UserToKernel' and e['call']==2 and e['view']==store['view']]
        domains = {c['name']:c['domain'] for c in inp['contracts']}
        require(domains['exp_root'] != domains['exp_worker'] and store['owner'] == domains['exp_worker']
                and store['ids'] == [0x04000001]
                and store['output'] == [8,0,0,0] and edge['sequence'] < store['sequence'] < child_return['sequence'],
                'defining domain write or call order differs')
        backing = []
        # A UserToKernel event retains the caller's view and generation. Its
        # owner slot is available in that view's published mapping.
        for event, slot, permission in ((edge, domains['exp_root'], 9), (store, domains['exp_worker'], 11)):
            published = max((e for e in events if e['kind']=='MemoryPublished' and e['sequence'] < event['sequence']),
                            key=lambda e:e['sequence'])
            page, = [p for p in published['pages'] if p['view']==event['view']
                     and p['generation']==event['generation'] and p['va']*4096==store['access_address']]
            require((page['object'],page['slot'],page['perm'])==(0x04000001,slot,permission),
                    'ingress object page, frame or permissions differ')
            backing.append(page['backing'])
        require(backing[0]==backing[1], 'ingress backing changed across the call')
        if op:
            no_business_commit(x)
            failure=receipt['failure']
            require(receipt['status']=='Rejected(InvalidEffect)' and
                    (failure['kind'],failure['code'],failure['contract'],failure['frame'])==(1,101,0,0)
                    and returned(x) is None, 'settlement cancellation differs')
        else:
            recipient='address:0x'+(bytes([77])+bytes(31)).hex()
            require(receipt['status']=='Committed' and returned(x)==[8,0,0,0] and receipt['failure'] is None
                    and receipt['changed']==[101] and not any(receipt[k] for k in ('events','created','deleted'))
                    and after['objects']==ledger(recipient,1,8) and after['bindings']==[[100,1,None]],
                    'settlement result, final owner, return or fee-independent state differs')
            final_states.append([after['objects'],after['bindings'],returned(x)])
        gas=meter(x,stage_objects=[dict(id=0,operation='Update',length=4,ownership=True)])
        previous[entry]=after
        outcomes.append(dict(entry=entry, cancel=bool(op), gas=gas['actual_gas'], status=receipt['status'],
                             writer_artifact=members['exp_worker'], store_sequence=store['sequence']))
    require(all(a==authorities[0] for a in authorities) and final_states[0]==final_states[1],
            'ingress authority or settled business endpoint differs')
    return dict(status='PASS', scope='E02 registered-writer development checkpoint', transactions=outcomes,
                root_authority=authorities[0], raw_sha256=sha(output/'raw.json'))


def run(output,kernel,symbols):
    output,kernel,symbols = (Path(p).resolve() for p in (output,kernel,symbols))
    with exclusive():
        output.mkdir(parents=True,exist_ok=False)
        fixture(output/'fixture',PROJECT,MEMBERS,kernel=kernel)
        shutil.copy2(symbols,output/'kernel-symbols.txt')
        manifest=ROOT/'experiments/e02-authorization/driver/Cargo.toml'
        target=ROOT/'target/e02-registered-ingress'
        command(['cargo','build','--release','--locked','--offline','--manifest-path',manifest,
                 '--features','registered-ingress','--bin','e02-writer-ingress'],ROOT,output,
                env={'CARGO_TARGET_DIR':str(target)})
        shutil.copy2(target/'release/e02-writer-ingress',output/'driver')
        source=verify_provenance(output/'fixture/source')
        write(output/'build.json',dict(source_commit=source['base_commit'],source_patch=source['patch_sha256'],
              source_sha256=sha(output/'fixture/source/source.json'),features=['registered-ingress'],
              driver_sha256=sha(output/'driver'),symbols_sha256=sha(output/'kernel-symbols.txt')))
        command(['taskset','-c',str(selected_cpu()),output/'driver',output/'fixture/kernel.elf',output/'kernel-symbols.txt',
                 output/'fixture/guest.bpa',output/'raw.json'],ROOT,output)
    result=verify(output)
    write(output/'verification.json',result)
    return result


if __name__ == '__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action',choices=('run','verify'))
    cli.add_argument('--output',type=Path,required=True)
    cli.add_argument('--kernel',type=Path)
    cli.add_argument('--symbols',type=Path)
    args=cli.parse_args()
    if args.action=='run' and (not args.kernel or not args.symbols):
        cli.error('run requires --kernel and --symbols from the same diagnostic build')
    print(json.dumps(run(args.output,args.kernel,args.symbols) if args.action=='run' else verify(args.output),indent=2))
