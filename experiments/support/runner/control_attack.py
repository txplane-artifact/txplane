"""E04 attack coverage from specific, independently checked production probes.

The ordinary group oracle validates the whole transaction first.  This module
only credits an attack target when the raw trap names the adversarial request
and the corresponding publication boundary demonstrably did not run.
"""
import gzip
import json
from pathlib import Path

from control_normal import group_specs
from control_oracle import E04_OBJECT_EXECUTION_CAPACITY, atomic_failure, cross_page_coverage, security
from control_workloads import sha
from real_evidence import terminal
from r01_protocol import identity as protocol_identity, validate_watches


UNBOUND_IMPORTS = {1: 2, 2: 0x7fffffff, 3: 0xffffffff}
UNKNOWN_OBJECTS = {1: 102, 2: 105, 3: 0xffffffff}
UNKNOWN_GRANTS = {1: 0x7fffffff, 2: 0xffffffff}
AUTHORITY_TAGS = {6, 7, 8, 9, 10, 11, 13}


def authority_watches(raw, protocol):
    """The sealed compiler configuration, never the raw row, sets capacity.

    E04 additionally watches the SEV1 diagnostics page (tag 12); it is not a
    private authority table and cannot replace any of the seven required tags.
    """
    try:
        watches = [row for row in raw['watches'] if row.get('tag') in AUTHORITY_TAGS]
        validate_watches(watches, protocol)
        return {row['tag']: row for row in watches}
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def frozen_protocol(directory):
    """Read the build already authenticated by closeout's prepared() gate."""
    manifest = json.loads((Path(directory)/'build/artifacts/manifest.json').read_text())
    return protocol_identity(manifest['options'])


def unbound_target_attempt(execution, parameter):
    """The actual caller-local import index, not the producer label, is forged."""
    if parameter not in UNBOUND_IMPORTS or execution['op'] != (4 << 24) | parameter:
        return False
    observations = execution['observations']
    requests = [event for event in observations['vm']
                if event['kind'] == 'UserToKernel' and event['call'] == 1]
    request = UNBOUND_IMPORTS[parameter]
    if (len(requests) != 1 or requests[0]['request_selector'] != request
            or not any(trap['cause'] == 1 and trap['gpr'][17] == 1
                       for meter in observations['meters'] for trap in meter['traps'])):
        return False
    # An invalid import must never select a child frame, install its USER
    # context or reach a terminal Effect stage.  The guest-visible denial code
    # alone cannot prove any of these boundaries.
    if (sum(event['kind'] == 'ContextInstalled' and event['call'] == 1
            and event['owner'] == 0 and event['status'] == 0xfffffffe
            for event in observations['vm']) != 1
            or any(event['kind'] in ('ContextValidated', 'ContextInstalled') and event['owner'] != 0
            for event in observations['vm'])
            or any(event['kind'] == 'LedgerStage' for event in observations['host'])
            or observations['effects'] or security(execution)[13] != 0):
        return False
    receipt = execution['receipt']
    failure = receipt['failure']
    return (terminal(execution) == 'UserError'
            and receipt['status'] == 'Rejected(InvalidEffect)'
            and failure is not None and failure['kind'] == 1
            and failure['code'] == 0xe400fffe
            and sum(event['kind'] == 'LedgerAbort' for event in observations['host']) == 1)



def watch_before(execution, raw, tag, length, sequence):
    """Reconstruct actual bytes only; a missing or malformed watch fails closed."""
    watches=[row for row in raw.get('watches',[]) if row.get('tag')==tag]
    if (len(watches)!=1 or not isinstance(watches[0].get('initial'),list)
            or len(watches[0]['initial'])!=length
            or any(type(value) is not int or not 0<=value<=255 for value in watches[0]['initial'])):
        return None
    table=bytearray(watches[0]['initial'])
    previous=-1
    for event in execution['observations']['vm']:
        if event['sequence']<=previous:
            return None
        previous=event['sequence']
        if event['sequence']>=sequence:
            break
        write=event.get('write')
        if event['kind']!='KernelMemoryWrite' or not write or write.get('tag')!=tag:
            continue
        offset=write.get('offset'); data=write.get('bytes')
        if (type(offset) is not int or not isinstance(data,list)
                or not data or offset<0 or offset+len(data)>len(table)
                or any(type(value) is not int or not 0<=value<=255 for value in data)):
            return None
        table[offset:offset+len(data)]=bytes(data)
    return bytes(table)


def grant_table_before(execution, raw, sequence, protocol):
    """Decode same-build 52-byte rows and count, not the wire subject enum."""
    watches=authority_watches(raw,protocol)
    if watches is None:
        return None
    capacity=protocol['capacities']['grants']; count_offset=capacity*52
    table=watch_before(execution,raw,6,watches[6]['length'],sequence)
    if table is None:
        return None
    count=int.from_bytes(table[count_offset:count_offset+4],'little')
    if not 0<count<=capacity:
        return None
    fields={'parent':0,'object':4,'subject_kind':8,'subject':12,'rights':24,'status':28}
    return [{key:int.from_bytes(table[index*52+offset:index*52+offset+4],'little')
             for key,offset in fields.items()} for index in range(count)]


def unchanged_authority(execution, raw, sequence, protocol):
    """No authority, projection or object mutation before terminal reclamation."""
    vm=execution['observations']['vm']
    if any(a['sequence']>=b['sequence'] for a,b in zip(vm,vm[1:])):
        return None
    reclaimed=[event for event in vm if event['kind']=='Reclaimed']
    if len(reclaimed)!=1 or reclaimed[0]['sequence']<=sequence:
        return None
    watches=authority_watches(raw,protocol)
    if watches is None:
        return None
    snapshots={}
    for tag,watch in watches.items():
        snapshots[tag]=watch_before(execution,raw,tag,watch['length'],sequence)
        if snapshots[tag] is None:
            return None
    # Checking writes, rather than final equality alone, also rejects transient
    # mutation followed by restoration before ABORT.
    for event in vm:
        if not sequence<event['sequence']<reclaimed[0]['sequence']:
            continue
        if (event['kind'] in ('MemoryPublished','ContextInstalled')
                or event['kind']=='KernelMemoryWrite'
                and event.get('write',{}).get('tag') in AUTHORITY_TAGS):
            return None
    return snapshots


def borrowed_root(grants):
    matches=[index for index,row in enumerate(grants or [])
             if row==dict(parent=0xffffffff,object=0,subject_kind=1,subject=0,rights=3,status=1)]
    return matches[0] if len(matches)==1 else None


def denied_without_publication(execution, failure_kind, failure_code):
    """Require the real atomic semantic terminal, not a producer verdict."""
    obs=execution['observations']; receipt=execution['receipt']; failure=receipt.get('failure')
    status='Rejected(VmExecutionFailed)' if failure_kind==2 else 'Rejected(InvalidEffect)'
    if (terminal(execution)!='UserError' or receipt['status']!=status
            or failure is None or failure['kind']!=failure_kind or failure['code']!=failure_code
            or obs['effects'] or security(execution)[13]!=0
            or sum(event['kind']=='LedgerAbort' for event in obs['host'])!=1
            or any(event['kind']=='LedgerStage' for event in obs['host'])):
        return False
    try:
        atomic_failure(execution)
    except ValueError:
        return False
    return True


def argument_traps(execution, call, input_length):
    return [trap for meter in execution['observations']['meters'] for trap in meter['traps']
            if trap['cause']==1 and trap['gpr'][17]==call and trap['gpr'][11]==input_length]


def unknown_object_attempt(execution, raw, parameter, protocol):
    if parameter not in UNKNOWN_OBJECTS or execution['op']!=(5<<24)|parameter:
        return False
    vm=execution['observations']['vm']
    requests=[event for event in vm if event['kind']=='UserToKernel' and event['call']==8]
    if (len(requests)!=1 or requests[0].get('request_selector')!=2
            or requests[0].get('request_value')!=UNKNOWN_OBJECTS[parameter]
            or len(argument_traps(execution,8,8))!=1):
        return False
    request=requests[0]
    grants=grant_table_before(execution,raw,request['sequence'],protocol)
    resumed=[event for event in vm if event['kind']=='ContextInstalled' and event['call']==8
             and event.get('owner')==0 and event.get('status')==0
             and event['sequence']>request['sequence'] and event.get('view')==request.get('view')]
    panics=[event for event in vm if event['kind']=='UserToKernel' and event['call']==3]
    if (grants is None or any(grant['object']==UNKNOWN_OBJECTS[parameter] for grant in grants)
            or len(resumed)!=1 or len(panics)!=1 or panics[0]['sequence']<=resumed[0]['sequence']
            or grant_table_before(execution,raw,panics[0]['sequence'],protocol)!=grants
            or any(event['kind'] in ('MemoryPublished','ContextValidated','ContextInstalled')
                   and event.get('owner') not in (None,0) for event in vm)):
        return False
    # The no-view guest branch runs only after LOOKUP returned; unchanged real
    # Grant authority independently excludes minting a guessed object view.
    return denied_without_publication(execution,1,0xe405)


def unknown_grant_attempt(execution, raw, parameter, protocol):
    if parameter not in UNKNOWN_GRANTS or execution['op']!=(6<<24)|parameter:
        return False
    vm=execution['observations']['vm']
    requests=[event for event in vm if event['kind']=='UserToKernel' and event['call']==6]
    if (len(requests)!=1 or requests[0].get('request_selector')!=UNKNOWN_GRANTS[parameter]
            or len(argument_traps(execution,6,4))!=1):
        return False
    request=requests[0]; grants=grant_table_before(execution,raw,request['sequence'],protocol)
    if (grants is None or UNKNOWN_GRANTS[parameter]<len(grants)
            or any(event['sequence']>request['sequence'] and event['kind'] in
                   ('MemoryPublished','ContextInstalled') for event in vm)):
        return False
    return denied_without_publication(execution,2,0xffffffff)


def ownership_widen_attempt(execution, raw, protocol):
    """A live RW borrower attempts DELETE without natural-owner authority."""
    if execution['op']!=6<<24 or execution.get('module')!='e04_root' or execution.get('entry')!='run':
        return False
    vm=execution['observations']['vm']
    requests=[event for event in vm if event['kind']=='UserToKernel']
    traps=argument_traps(execution,6,4)
    if (len(requests)!=1 or requests[0].get('call')!=6 or len(traps)!=1
            or traps[0]['gpr'][12:14]!=[0,0]):
        return False
    request=requests[0]
    grants=grant_table_before(execution,raw,request['sequence'],protocol)
    grant_id=borrowed_root(grants)
    installed=[event for event in vm if event['kind']=='ContextInstalled'
               and event['sequence']<request['sequence']]
    if (grant_id is None or request.get('request_selector')!=grant_id or len(installed)!=1
            or installed[0].get('owner')!=0 or installed[0].get('mode')!='User'
            or (installed[0].get('view'),installed[0].get('generation'))
               !=(request.get('view'),request.get('generation'))):
        return False
    snapshots=unchanged_authority(execution,raw,request['sequence'],protocol)
    if snapshots is None or snapshots[13][grant_id]!=0:
        return False
    # L=RW, root identity and active caller all pass. The independently watched
    # ownership byte is false, the next DELETE check before any mutation.
    return denied_without_publication(execution,2,0xffffffff)


def scope_widen_attempt(execution, raw, protocol):
    """Stable V1 whole-object extent only; no byte-subrange Grant is claimed."""
    if execution['op']!=2:
        return False
    try:
        cross_page_coverage(execution,{'cross_page':'missing-page'})
    except (ValueError,KeyError,IndexError,TypeError):
        return False
    obs=execution['observations']; vm=obs['vm']
    first=next(row for row in vm if row['kind']=='ObjectLoad' and row['owner']==0)
    grants=grant_table_before(execution,raw,first['sequence'],protocol)
    grant_id=borrowed_root(grants)
    snapshots=unchanged_authority(execution,raw,first['sequence'],protocol)
    if grant_id is None or snapshots is None:
        return False
    capacity=E04_OBJECT_EXECUTION_CAPACITY
    base=first['access_address']-(capacity-4)
    def word(data,offset):
        return int.from_bytes(data[offset:offset+4],'little')
    # Current LiveObject layout is asserted by the Kernel unit test. The
    # authenticated watch has a 12-byte table trailer after the 60-byte rows.
    obj=snapshots[9]
    count_at=len(obj)-12
    if count_at != protocol['capacities']['objects'] * 60:
        return False
    projections=snapshots[7]
    matching=[offset for offset in range(0,protocol['capacities']['projections']*28,28)
              if [word(projections,offset+field) for field in (0,4,8,12,16)]
                 ==[grant_id,0,first['view'],base,capacity//4096]]
    installed=[event for event in vm if event['kind']=='ContextInstalled'
               and event['sequence']<first['sequence']]
    imports=obs['input']['objects']
    if (not imports or imports[0]['id']!=101 or imports[0]['length']!=4096
            or obs['input']['arguments']!=[dict(object=0,path=0,rights=3)]
            or len(installed)!=1 or installed[0].get('owner')!=0
            or len(matching)!=1 or not 0<word(obj,count_at)<=protocol['capacities']['objects']
            or not 0<word(obj,count_at+4)<=word(obj,count_at)
            or [word(obj,offset) for offset in (0,4,8,12,40,44,52,56)]
               !=[0,0x80000000,0,0,base,capacity,4096,first['ids'][0]]
            or obs['effects'] or security(execution)[13]!=0
            or not execution['receipt']['status'].startswith('Rejected(')):
        return False
    return True


def retired_parent_attempt(execution, raw, protocol):
    """A real returned child's consumed Grant is resubmitted as a CALL parent."""
    if execution['op']!=12<<24:
        return False
    vm=execution['observations']['vm']
    requests=[event for event in vm if event['kind']=='UserToKernel' and event['call']==1]
    if (len(requests)!=2 or any(event.get('request_selector')!=1 for event in requests)
            or any(type(event.get('request_value')) is not int for event in requests)
            or len(argument_traps(execution,1,32))!=2):
        return False
    first,second=requests; parent,expired=first['request_value'],second['request_value']
    installed=[event for event in vm if event['kind']=='ContextInstalled' and event.get('owner')==1]
    if len(installed)!=1 or not first['sequence']<installed[0]['sequence']<second['sequence']:
        return False
    child=installed[0]
    retired=[event for event in vm if event['kind']=='MemoryViewDestroyed'
             and event.get('owner')==1 and event.get('view')==child.get('view')
             and event.get('generation')==child.get('generation')
             and child['sequence']<event['sequence']<second['sequence']]
    returns=[event for event in vm if event['kind']=='UserToKernel' and event['call']==2
             and event.get('view')==child.get('view')]
    before=grant_table_before(execution,raw,first['sequence'],protocol)
    active=grant_table_before(execution,raw,child['sequence'],protocol)
    consumed=grant_table_before(execution,raw,second['sequence'],protocol)
    if (len(retired)!=1 or len(returns)!=1
            or not child['sequence']<returns[0]['sequence']<retired[0]['sequence']
            or before is None or active is None or consumed is None
            or not 0<=parent<len(before) or not len(before)<=expired<len(active)
            or len(active)!=len(consumed) or before[parent]['status']!=1):
        return False
    grant=active[expired]
    if (grant['parent']!=parent or grant['object']!=before[parent]['object']
            or grant['subject_kind']!=1 or grant['subject']!=1 or grant['status']!=1
            or consumed[expired]!={**grant,'status':3}
            or consumed[parent]['status']!=1
            or any(event['sequence']>second['sequence'] and event['kind'] in
                   ('MemoryPublished','ContextInstalled') for event in vm)
            or sum(event['kind']=='KernelCheckpoint' and event['call']==101
                   and event['sequence']>second['sequence'] for event in vm)!=1):
        return False
    return denied_without_publication(execution,3,0xffffffff)


def coverage(directory, config, completed, *, evidence=None):
    """Every credited target requires all frozen seeds, bindings and setups.

    When supplied, an empty ``evidence`` dict receives one runtime-conjunction
    proof per credited target. Unproved partial sample sets never enter it.
    The ordinary group oracle must authenticate these transcripts first.
    """
    if evidence is not None and evidence:
        raise ValueError('attack evidence collector must start empty')
    if not all(f'attack-seed-{seed}' in completed for seed in config['plan']['seeds']):
        return set()
    protocol=frozen_protocol(directory)
    witnessed={name:set() for name in ('target','object','grant','retired','ownership','scope')}
    details={name:{} for name in witnessed}
    for seed in config['plan']['seeds']:
        group=Path(directory)/'runs'/f'attack-seed-{seed}'
        for spec in group_specs(config['plan'],'attack'):
            if spec['workload']!='core':
                continue
            raw_path=group/(spec['name']+'.jsonl.gz')
            raw_ref=dict(path=raw_path.relative_to(Path(directory)).as_posix(),sha256=sha(raw_path))
            with gzip.open(raw_path,'rt') as stream:
                rows=[json.loads(line) for line in stream]
            for row in rows[1:-1]:
                if row.get('probe')!='trace' or len(row['executions'])!=1:
                    continue
                execution=row['executions'][0]['execution']; parameter=execution['op']&0xffffff
                setup=row['initialization']['setup']; identity=row['vector_id']
                condition=(seed,spec['binding'],setup)
                def record(name, key, predicate):
                    if key in witnessed[name]:
                        raise ValueError('duplicate verified attack condition: '+str((name,key)))
                    witnessed[name].add(key)
                    if evidence is not None:
                        receipt=execution['receipt']
                        details[name][key]=dict(raw=raw_ref,vector_id=identity,seed=seed,
                            binding=spec['binding'],setup=setup,parameter=parameter,
                            predicate='control_attack.'+predicate,
                            transaction=receipt['transaction'],terminal=terminal(execution),
                            receipt_status=receipt['status'],gas=receipt['gas'],fee=receipt['fee'],
                            failure=receipt['failure'])
                if (parameter in UNBOUND_IMPORTS and identity==
                        f'unbound-call-import-{UNBOUND_IMPORTS[parameter]:08x}-{setup}-trace'
                        and unbound_target_attempt(execution,parameter)):
                    record('target',(*condition,parameter),'unbound_target_attempt')
                if (identity==f'undeclared-object-{parameter}-{setup}-trace'
                        and unknown_object_attempt(execution,row,parameter,protocol)):
                    record('object',(*condition,parameter),'unknown_object_attempt')
                if (identity==f'unauthorized-delete-{parameter}-{setup}-trace'
                        and unknown_grant_attempt(execution,row,parameter,protocol)):
                    record('grant',(*condition,parameter),'unknown_grant_attempt')
                if identity==f'core-stale-grant-{setup}-trace' and retired_parent_attempt(execution,row,protocol):
                    record('retired',condition,'retired_parent_attempt')
                if identity==f'unauthorized-delete-0-{setup}-trace' and ownership_widen_attempt(execution,row,protocol):
                    record('ownership',condition,'ownership_widen_attempt')
                if identity==f'core-cross-page-missing-page-{setup}-trace' and scope_widen_attempt(execution,row,protocol):
                    record('scope',condition,'scope_widen_attempt')
    conditions={(seed,binding,setup) for seed in config['plan']['seeds']
                for binding in ('mandatory','selected') for setup in ('ledger-snapshot','fresh-deploy')}
    covered=set()
    def credit(name, required, targets):
        if not required<=witnessed[name]:
            return
        covered.update(targets)
        if evidence is not None:
            for target in sorted(targets):
                evidence[target]=dict(schema='txplane.r02.attack-conjunction.v1',
                    target=target,provider='control_attack.coverage',proof_kind='runtime-conjunction',
                    samples=[details[name][key] for key in sorted(required)],
                    protocol=protocol)
    for name,parameters,targets in (
            ('target',UNBOUND_IMPORTS,{'attack/target-forge/target','attack/target-forge/boundary-parameters'}),
            ('object',UNKNOWN_OBJECTS,{'attack/grant-forge/object-id'}),
            ('grant',UNKNOWN_GRANTS,{'attack/grant-forge/grant-id'})):
        required={(*condition,parameter) for condition in conditions for parameter in parameters}
        credit(name,required,targets)
    credit('retired',conditions,{'attack/grant-forge/parent-grant','attack/grant-widen/lifetime'})
    for name in ('ownership','scope'):
        credit(name,conditions,{'attack/grant-widen/'+name})
    return covered
