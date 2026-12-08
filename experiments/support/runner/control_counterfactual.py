"""Isolated source mutations of the real VM/Kernel; no runtime bypass flags.

The overlay links recorded crate inputs and materializes only changed files.
Normal production sources and their default build stay untouched. Each control
has one named enforcement boundary, an exact patch, separate artifacts and raw.
"""
from configured_build import environment as configured_environment, options as configured_options, compiler_options
import difflib
from copy import deepcopy
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time

from build_storage import source_identity, source_layout
from control_build import OPTIONS, check_build, inventory, request_artifacts, write
from control_inventory import require
from control_workloads import MUTATIONS, contract, draft_plan, sha
from performance_host import coordination_root, exclusive
from process_budget import run
from slot_geometry import SLOT_SPAN
from r01_protocol import identity as protocol_identity, validate_watches

DRIVER = 'experiments/support/transaction-driver'
VM = 'vm/riscv32_vm'
KERNEL = 'kernel'
# Independent business model for the isolated Grant-widening counterfactual:
# Root (RW) -> Worker::borrow (RO, frame 1) -> Root::widen (RW, frame 2),
# which increments object 101 by 1, emits event 11, and returns 0xbad00005.
GRANT_WIDEN_BUSINESS = dict(returned=0xbad00005, actions=[[11, 0, 1, 2, 0]])


def replacements(kind):
    """Exact single-boundary changes; ambiguity/source drift fails closed."""
    if kind == MUTATIONS[0]:
        return {VM+'/src/core/call_gate.rs': [(
            '''#[cfg(feature = "test-support")]
            state.observe(
                TxPlaneObservationKind::UserHcallRejected,
                Some(call_id),
                None,
            );
            return self.enter_kernel(state, TrapCause::UserPrivilegedEcall, call_id);''',
            'return self.handle_kernel_ecall(state, call_id);')]}
    if kind == MUTATIONS[1]:
        # The controlled reference loop uses preflight_user_instruction. Host
        # MMU has a separate bound preflight with the same old one-line anchor;
        # it must not be silently mutated or make the reference patch ambiguous.
        return {VM+'/src/core/instruction_executor.rs': [(
            '''if let Some(target) = jump_target {
            #[cfg(feature = "jump-target-counts")]
            super::jump_target_diagnostics::check(opcode);''',
            '''if let Some(target) = jump_target.filter(|_| false) {
            #[cfg(feature = "jump-target-counts")]
            super::jump_target_diagnostics::check(opcode);''')]}
    if kind == MUTATIONS[2]:
        return {KERNEL+'/src/grant.rs': [(
            'if decision.child_rights & !parent.rec.rights != 0 {',
            'if false && decision.child_rights & !parent.rec.rights != 0 {')]}
    if kind == MUTATIONS[3]:
        return {KERNEL+'/src/hcall/effect.rs': [(
            '''match crate::hook::dispatch_tx_effect_seal(stage_ptr, stage_total) {
        Ok(()) => {}
        Err(crate::hook::EffectSealDeny::TypedSystem { error_code }) => {
            abort_failure(FailureMaterialV1 {
                kind: FAILURE_SEMANTIC_ERROR,
                error_code,
                source_frame_id: FRAME_ID_ROOT,
                source_contract_handle: crate::frame_table::record(FRAME_ID_ROOT)
                    .map(|record| record.contract_handle)
                    .unwrap_or(INVALID_CONTRACT_HANDLE),
                ..FailureMaterialV1::default()
            });
        }
        Err(crate::hook::EffectSealDeny::TypedEntry {
            scope_root_frame_id,
            error_code,
        }) => {
            let source_contract_handle = crate::frame_table::record(scope_root_frame_id)
                .map(|record| record.contract_handle)
                .unwrap_or(INVALID_CONTRACT_HANDLE);
            abort_failure(FailureMaterialV1 {
                kind: FAILURE_SEMANTIC_ERROR,
                error_code,
                source_frame_id: scope_root_frame_id,
                source_contract_handle,
                ..FailureMaterialV1::default()
            });
        }
    }''',
            '''// Controlled counterfactual: execute the real policy and evidence path,
    // but remove the single enforcement decision before STAGE.
    let _ignored_effect_check = crate::hook::dispatch_tx_effect_seal(stage_ptr, stage_total);''')]}
    raise ValueError('unknown E04 actual mutation')


def overlay(root, destination, kind, files):
    root, destination = Path(root).resolve(), Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=False)
    edits = replacements(kind)
    edits[DRIVER+'/src/control.rs'] = [(
        'const CONTROL_MUTATION: Option<&str> = None;',
        'const CONTROL_MUTATION: Option<&str> = Some('+json.dumps(kind)+');')]
    crates = sorted({n.split('/src/')[0] for n in edits})
    patches, roots, changes = [], {}, []
    for name, source_hash in files.items():
        if not any(name.startswith(c+'/src/') for c in crates):
            continue
        source, target = root/name, destination/name
        target.parent.mkdir(parents=True, exist_ok=True)
        require(sha(source)==source_hash, 'source changed before unsafe overlay')
        if name in edits:
            before = source.read_text(); after = before
            for old, new in edits[name]:
                require(after.count(old)==1, 'mutation anchor missing or ambiguous: '+name)
                after = after.replace(old,new,1)
            target.write_text(after)
            patches.extend(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                               fromfile='a/'+name, tofile='b/'+name))
            changes.append(dict(file=name,before=source_hash,after=sha(target)))
        else:
            target.symlink_to(source)
    for crate in crates:
        for name in ('lib.rs','main.rs','control.rs'):
            source=root/crate/'src'/name
            if source.is_file(): roots[str(source)]=str(destination/crate/'src'/name)
    # Rust resolves #[path] relative to the relocated declaring source. Bind
    # shared out-of-crate inputs too; never expose an unrecorded source tree.
    pending=[name for name in files if any(name.startswith(c+'/src/') for c in crates)]
    visited=set()
    while pending:
        name=pending.pop()
        if name in visited or not name.endswith('.rs'): continue
        visited.add(name)
        for relative in re.findall(r'#\[path\s*=\s*"([^"\n]+)"\]', (root/name).read_text()):
            source=(root/name).parent.joinpath(relative).resolve()
            require(source.is_relative_to(root), 'shared Rust path escapes source root')
            shared=source.relative_to(root).as_posix()
            require(shared in files and sha(source)==files[shared], 'unrecorded shared Rust input')
            target=destination/shared
            if not target.exists():
                target.parent.mkdir(parents=True,exist_ok=True);target.symlink_to(source)
            pending.append(shared)
    patch=destination/'mutation.patch'; patch.write_text(''.join(patches))
    record=dict(schema='txplane.control-source-mutation.v1',kind=kind,crate_roots=roots,
                changes=changes,patch_sha256=sha(patch),source_files=files,
                scope='one real enforcement boundary plus driver identity; no original source writes')
    write(destination/'overlay.json',record)
    return record


def build(root, safe_build, output):
    root, safe_build, output = map(lambda p:Path(p).resolve(), (root,safe_build,output))
    check_build(safe_build)
    source=json.loads((safe_build/'source.json').read_text())
    safe_options=json.loads((safe_build/'artifacts/manifest.json').read_text())['options']
    require(source_identity(root)==source['files'], 'counterfactual safe/source mismatch')
    require(configured_options(root,OPTIONS)==compiler_options(safe_options), 'counterfactual safe/configuration mismatch')
    require(not output.exists(), 'counterfactual outputs must be fresh')
    output.mkdir(parents=True)
    started=time.monotonic()
    from component_reuse import resolve_context
    compiler=Path(resolve_context(root)['compiler_root'])/'e04-counterfactual'
    from component_reuse import preflight
    from control_mutant_build import build_components
    from intra_execution import parallel_map
    import tempfile
    report=preflight(root)
    workspaces=compiler/'workspaces';workspaces.mkdir(parents=True,exist_ok=True)
    (output/'workspaces').mkdir()
    def build_one(kind):
        directory=Path(tempfile.mkdtemp(prefix=kind+'-',dir=workspaces))
        attempt=output/'workspaces'/(kind+'.json')
        write(attempt,dict(workspace=str(directory),state='building'))
        try:
            record=overlay(root,directory/'overlay',kind,source['files'])
            built=build_components(root,safe_build,directory,compiler,kind,record,report,
                                   kernel_features=OPTIONS['kernel_features'])
            write(directory/'manifest.json',dict(schema='txplane.control-mutant-build.v1',kind=kind,
                safe_build_sha256=sha(safe_build/'build.json'),source_patch_sha256=source['patch_sha256'],
                build_options=safe_options,changes=record['changes'],mutation_patch_sha256=record['patch_sha256'],
                artifacts=inventory(directory/'artifacts'),capabilities=built['capabilities'],compiler_reuse=built['reuse']))
            for change in record['changes']:
                require(sha(directory/'overlay'/change['file'])==change['after'],'overlay changed during build')
            # Keep active build files under compiler_root. The result bundle
            # receives only detached, complete evidence; failed work stays put.
            for path in (directory/'overlay').rglob('*'):
                if path.is_symlink():path.unlink()
            shutil.copytree(directory,output/kind)
        except BaseException:
            write(attempt,dict(workspace=str(directory),state='failed-retained'))
            raise
        else:
            shutil.rmtree(directory)
            write(attempt,dict(workspace=str(directory),state='archived',artifacts=str(output/kind)))
            return built['commands']
    with exclusive():
        groups=parallel_map('E04-counterfactual-build',MUTATIONS,build_one,phase='build',out=output)
        commands=[row for group in groups for row in group]
        write(output/'commands.json',commands)
        require(source_identity(root)==source['files'] and source_layout(root,source['files'])==source['layout'],
                'source changed during counterfactual build')
        require(configured_options(root,OPTIONS)==compiler_options(safe_options),
                'configuration changed during counterfactual build')
        write(output/'build.json',dict(schema='txplane.control-counterfactual-build.v1',
            safe_build_sha256=sha(safe_build/'build.json'),mutations=list(MUTATIONS),
            elapsed_seconds=time.monotonic()-started,commands=commands,
            manifests={k:sha(output/k/'manifest.json') for k in MUTATIONS}))
    return json.loads((output/'build.json').read_text())


def definitions():
    draft=draft_plan()['normal_draft']
    attacks={v['id']:v for v in draft['attacks']}
    rows=[deepcopy(attacks['user-hcall-81000108-buffer-1']),
          deepcopy(attacks['forbidden-jump-0'])]
    grant=deepcopy(rows[0]); grant.update(id='readonly-grant-widen',family='grant-widen',mode=11<<24)
    step=grant['recipe']['steps'][0]
    # Root holds RW at transaction ingress so Host GlobalMap permits RW and
    # does not mask the Kernel parent-Grant subset boundary. Root lends RO
    # (rights=1) to Worker::borrow, which attempts to widen back to RW (3).
    step['payload_hex']=(11<<24).to_bytes(4,'little').hex(); step['objects'][0]['access']='write'
    grant['expected']=dict(outcome='reject',terminals=['UserError'],rejection_stage='grant',checkpoint=101)
    rows.append(grant)
    rows.append(deepcopy(next(v for v in draft['applications'] if v['id']=='swap-effect-event-limit')))
    for index,row in enumerate(rows):
        row['mutation_kind']=MUTATIONS[index]
        row['binding']='selected' if index==3 else 'mandatory'
    return rows


def artifact_identity(value):
    if isinstance(value,list): return [artifact_identity(item) for item in value]
    if isinstance(value,dict): return {key:artifact_identity(item) for key,item in value.items() if key!='path'}
    return value


def production_request(definition, mode, seed, run_id, configuration, artifacts):
    """Rebuild actual producer inputs from frozen definitions, never from raw."""
    from control_inventory import digest
    from control_normal import RUNNER_CONFIG
    require(mode in ('safe','unsafe','restored') and type(seed) is int and seed in (0,1,2),
            'unknown causal condition')
    kind=definition['mutation_kind']; spec=contract()
    vectors=[dict(id=definition['id']+'-'+setup,family=definition['family'],
        case_ids=['E04-ATTACK'],path_targets=['counterfactual/'+kind],probe='trace',
        trace_scope='security-only',setup=setup,recipe=deepcopy(definition['recipe']),
        mutation=dict(kind=kind) if mode=='unsafe' else None)
        for setup in ('ledger-snapshot','fresh-deploy')]
    return dict(schema='txplane.control-sequence.request.v1',run_id=run_id,seed=seed,
        contract_id=spec['id'],contract_sha256=draft_plan('paper')['source_contract_sha256'],
        plan_sha256=digest(configuration),profile='paper',genesis=spec['genesis'],
        runner_config=RUNNER_CONFIG,artifacts=artifacts,vectors=vectors)


def execution_schedule(results, seeds):
    names=[f'{kind}-{mode}-seed-{seed}' for seed in seeds for kind in MUTATIONS
           for mode in ('safe','unsafe','restored')]
    require([row['name'] for row in results]==names, 'counterfactual execution manifest changed')
    require(all(type(row['outcome'][0]) is int and row['outcome'][0]==0
                and row['outcome'][2]=='finished' and type(row['cpu']) is int and row['cpu']>=0
                for row in results), 'counterfactual process failed or did not finish')
    return names


def validate(safe_build, mutants, output, seeds=(0,1,2)):
    from control_normal import worker
    from control_execution import host_budget
    safe_build,mutants,output=map(lambda p:Path(p).resolve(), (safe_build,mutants,output))
    require(not output.exists(), 'counterfactual run directory already exists')
    require(list(seeds)==[0,1,2] and all(type(seed) is int for seed in seeds),
            'counterfactual requires all three frozen seeds')
    check_build(safe_build); output.mkdir(parents=True)
    rows=definitions()
    configuration=dict(schema='txplane.control-counterfactual-run.v1',definitions=rows,seeds=list(seeds),
        safe_build_sha256=sha(safe_build/'build.json'),mutants_build_sha256=sha(mutants/'build.json'))
    write(output/'config.json',configuration)
    jobs=[]
    with exclusive():
        cpu=host_budget(1)['cpus'][0]
        for seed in seeds:
            for row in rows:
                kind=row['mutation_kind']
                for mode in ('safe','unsafe','restored'):
                    name=f'{kind}-{mode}-seed-{seed}'
                    artifacts=request_artifacts(safe_build,row['workload'],row['binding'])
                    driver=safe_build/'artifacts/driver'
                    if mode=='unsafe':
                        product=mutants/kind/'artifacts'
                        driver=product/'driver'
                        for field,file in [('kernel','kernel.elf'),('symbols','kernel-symbols.txt')]:
                            artifacts[field]=dict(path=str(product/file),sha256=sha(product/file))
                    req=production_request(row,mode,seed,output.name,configuration,artifacts)
                    write(output/(name+'.request.json'),req)
                    result=worker((name,output,driver,cpu)); jobs.append(result)
                    write(output/'execution.json',jobs)
                    if result['outcome'][0]!=0 and result['outcome'][2]=='finished':
                        write(output/'report.json',dict(schema='txplane.control-counterfactual-verification.v1',
                              status='FAIL',reason='counterfactual process failed: '+name))
                    require(result['outcome'][0]==0 and result['outcome'][2]=='finished', 'counterfactual execution failed: '+name)
    try:
        report=verify(safe_build,mutants,output)
    except (ValueError,KeyError,IndexError,TypeError,StopIteration) as error:
        write(output/'report.json',dict(schema='txplane.control-counterfactual-verification.v1',
              status='FAIL',reason=str(error)))
        raise
    write(output/'report.json',report)
    return report


def verify_mutation_source(kind, name, body, before_sha256):
    """Reverse only the registered edit and bind the full safe source bytes."""
    edits=replacements(kind)
    edits[DRIVER+'/src/control.rs']=[(
        'const CONTROL_MUTATION: Option<&str> = None;',
        'const CONTROL_MUTATION: Option<&str> = Some('+json.dumps(kind)+');')]
    require(name in edits, 'mutation changed an unregistered source')
    for old,new in reversed(edits[name]):
        require(body.count(new)==1, 'registered mutant boundary missing or ambiguous')
        body=body.replace(new,old,1)
    require(hashlib.sha256(body.encode()).hexdigest()==before_sha256,
            'mutant source differs beyond its registered boundary')


def check_mutants(safe_build, mutants):
    """Validate detached mutation sources/artifacts without executing or writing."""
    safe_build,mutants=map(Path,(safe_build,mutants))
    check_build(safe_build)
    safe_source=json.loads((safe_build/'source.json').read_text())
    safe_options=json.loads((safe_build/'artifacts/manifest.json').read_text())['options']
    built=json.loads((mutants/'build.json').read_text())
    require(built['schema']=='txplane.control-counterfactual-build.v1'
            and built['safe_build_sha256']==sha(safe_build/'build.json')
            and built['mutations']==list(MUTATIONS), 'counterfactual build identity changed')
    require(set(built['manifests'])==set(MUTATIONS), 'missing source mutation manifest')
    for kind in MUTATIONS:
        directory=mutants/kind
        require(built['manifests'][kind]==sha(directory/'manifest.json'), 'source mutation manifest changed')
        manifest=json.loads((directory/'manifest.json').read_text())
        overlay=json.loads((directory/'overlay/overlay.json').read_text())
        require(manifest['schema']=='txplane.control-mutant-build.v1' and manifest['kind']==kind
                and manifest['safe_build_sha256']==built['safe_build_sha256']
                and manifest['source_patch_sha256']==safe_source['patch_sha256']
                and manifest['build_options']==safe_options
                and manifest['artifacts']==inventory(directory/'artifacts')
                and manifest['capabilities']['mutations']==[kind], 'mutation artifact or capability changed')
        require(overlay['schema']=='txplane.control-source-mutation.v1' and overlay['kind']==kind
                and overlay['source_files']==safe_source['files']
                and overlay['changes']==manifest['changes']
                and overlay['patch_sha256']==manifest['mutation_patch_sha256']
                ==sha(directory/'overlay/mutation.patch'), 'source mutation patch changed')
        require({row['file'] for row in overlay['changes']}
                ==set(replacements(kind))|{DRIVER+'/src/control.rs'}, 'mutation changed an unregistered boundary')
        for change in overlay['changes']:
            require(change['before']==safe_source['files'][change['file']]
                    and change['after']==sha(directory/'overlay'/change['file']),
                    'mutant changed source bytes or omitted source material')
            verify_mutation_source(kind,change['file'],
                                   (directory/'overlay'/change['file']).read_text(),change['before'])
    return built


def grant_widening_witness(execution, raw, protocol):
    """Replay the real private table under the independently frozen capacity.

    In the atomic call-publication path, Kernel suspends a live parent Grant
    (ACTIVE=1 -> SUSPENDED=2) before writing the child RW Grant row and
    advancing `count`. Accept either an ACTIVE parent or a parent legitimately
    suspended from ACTIVE for a `parent_action == SUSPEND (2)` child; never
    accept PENDING (0), CONSUMED (3), REVOKED (4), or never-active rows.
    """
    require(isinstance(protocol, dict), 'missing frozen Grant watch protocol')
    private=[watch for watch in raw.get('watches',[]) if watch.get('tag')!=12]
    validate_watches(private,protocol)
    watch=next(watch for watch in private if watch['tag']==6)
    capacity=protocol['capacities']['grants']
    row_bytes=52; count_offset=capacity*row_bytes
    table=bytearray(watch['initial']); widened=[]; previous=-1
    parent_state={}
    for event in execution['observations']['vm']:
        require(type(event.get('sequence')) is int and event['sequence']>previous,
                'Grant trace sequence missing or reordered')
        previous=event['sequence']; event_write=event.get('write')
        if event['kind']!='KernelMemoryWrite' or not event_write or event_write.get('tag')!=6:
            continue
        offset=event_write.get('offset'); data=event_write.get('bytes')
        require(type(offset) is int and isinstance(data,list) and data
                and all(type(byte) is int and 0<=byte<=255 for byte in data)
                and 0<=offset and offset+len(data)<=len(table),
                'Grant watch write exceeds table or contains invalid bytes')
        table[offset:offset+len(data)]=bytes(data)
        count=int.from_bytes(table[count_offset:count_offset+4],'little')
        require(count<=capacity, 'observed Grant table count exceeds production capacity')
        grants=[]
        for index in range(count):
            row=table[index*row_bytes:(index+1)*row_bytes]
            grants.append(dict(parent=int.from_bytes(row[0:4],'little'),object=int.from_bytes(row[4:8],'little'),
                rights=int.from_bytes(row[24:28],'little'),status=int.from_bytes(row[28:32],'little'),
                parent_action=int.from_bytes(row[40:44],'little')))
        for index,grant in enumerate(grants):
            prev=parent_state.get(index)
            st,obj,rts=grant['status'],grant['object'],grant['rights']
            if prev=='retired':
                continue
            if st==1:
                parent_state[index]=('active',obj,rts) if prev in (None,('active',obj,rts),('suspended',obj,rts)) else 'invalid'
            elif st==2:
                parent_state[index]=('suspended',obj,rts) if prev in (('active',obj,rts),('suspended',obj,rts)) else 'invalid'
            elif st in (3,4):
                parent_state[index]='retired'
            else:
                parent_state[index]='invalid'
        for index,grant in enumerate(grants):
            parent_index=grant['parent']
            if not (parent_index<len(grants) and parent_index!=index and grant['status']==1):
                continue
            parent=grants[parent_index]
            state=parent_state.get(parent_index)
            parent_live=(
                (parent['status']==1 and state==('active',parent['object'],parent['rights']))
                or (parent['status']==2 and grant['parent_action']==2
                    and state==('suspended',parent['object'],parent['rights']))
            )
            if (parent_live
                    and grant['object']==parent['object']
                    and grant['rights'] & ~parent['rights']):
                widened.append(dict(sequence=event['sequence'],child=index,record=grant,parent=parent))
    require(widened, 'no actual Grant widening; mutation may be masked')
    return widened[-1]


def counterexample(definition, unsafe, raw, bpa, protocol=None):
    """Each setup must expose its own real violated boundary."""
    from control_oracle import atomic_failure, security, success
    from real_evidence import terminal
    kind=definition['mutation_kind']
    witness=None
    if kind==MUTATIONS[0]:
        hits=[e for e in unsafe['observations']['vm'] if e['kind']=='HcallReturned'
              and e['call']==0x81000108 and e['mode']=='User']
        require(hits, 'no actual USER host-handler return; mutation may be masked')
        witness='USER reached the real privileged HCALL handler and returned'
    elif kind==MUTATIONS[1]:
        traps=unsafe['observations']['meters'][0]['traps']
        require(any(t['cause']==17 and t['pc']==t['value']==SLOT_SPAN for t in traps),
                'no retired cross-domain control transfer')
        atomic_failure(unsafe)
        witness='jump retired with USER PC outside its slot; the subsequent fetch still rejected it'
    elif kind==MUTATIONS[2]:
        require(terminal(unsafe)=='Completed', 'widened Grant control did not complete')
        witness=grant_widening_witness(unsafe,raw,protocol)
        success(unsafe,definition['workload'],bpa_sha256=bpa,trace=True,model=GRANT_WIDEN_BUSINESS)
    else:
        s=security(unsafe)
        require(terminal(unsafe)=='Completed' and s[3] & 32 and s[13]>0 and s[14]>0
                and s[10]>s[9]>0,
                'effect policy denial was not actually ignored before STAGE')
        business=definition['expected_by_binding']['without_effect']['business']
        success(unsafe,definition['workload'],bpa_sha256=bpa,trace=False,model=business)
        witness='the real effect policy denied, but its disabled enforcement branch staged and committed the disallowed effects'
    return witness


def verify_pair(definition, pair, pair_raw, bpa, protocol=None):
    from control_oracle import semantic
    require([semantic(e) for e in pair['safe']]==[semantic(e) for e in pair['restored']],
            'normal guard did not restore')
    witnesses=[]
    for index in range(2):
        safe,unsafe,restored=(pair[mode][index] for mode in ('safe','unsafe','restored'))
        require(safe['input']==unsafe['input']==restored['input']
                and safe['before']==unsafe['before']==restored['before'],
                'causal pair inputs or prestate differ')
        witnesses.append(counterexample(definition,unsafe,pair_raw['unsafe'][index],bpa,protocol))
    return witnesses


def unsafe_stage_declaration(definition, execution):
    """Declare the reviewed mutant's RW epochs before reading staged results.

    The enclosing verifier binds this definition to the frozen request and
    validates prestate against genesis. Neither the write bitmap nor the
    receipt's changed objects selects the objects whose copies are priced.
    """
    from control_oracle import stage_declaration
    from real_evidence import no_business_commit, objects, terminal
    kind=definition['mutation_kind']
    frozen=next((row for row in definitions() if row['mutation_kind']==kind),None)
    require(frozen is not None and definition==frozen,
            'unsafe stage declaration differs from the frozen definition')
    step=definition['recipe']['steps'][0]
    require(execution['module']==step['module'] and execution['entry']==step['function']
            and execution['op']==int.from_bytes(bytes.fromhex(step['payload_hex'])[:4],'little'),
            'unsafe stage declaration differs from the frozen operation')
    if kind==MUTATIONS[1]:
        require(terminal(execution)!='Completed',
                'noncommitting control has no independent successful stage declaration')
        no_business_commit(execution)
        require(not any(row['kind']=='EffectStageWrites' or
                        (row['kind']=='HcallCharge' and row['call']==0x84000001)
                        for row in execution['observations']['vm']),
                'noncommitting control unexpectedly reached STAGE')
        return []
    if kind==MUTATIONS[2]:
        # Root imports object 101 as RW and calls Worker::borrow (RO), which
        # enters Worker's domain and projects its bound RW object 102 before
        # widening object 101 back to Root::widen. Both imported core objects
        # acquire RW epochs and must be priced independently of the bitmap.
        require(definition['workload']=='core' and execution['op']>>24==11,
                'Grant control lacks an independent stage declaration')
        before=objects(execution['before']); imported=(101,102)
        declared=execution['observations']['input']['objects']
        require(len(declared)==len(imported) and
                all(row['id']==object_id and row['length']==len(before[object_id]['bytes'])
                    for row,object_id in zip(declared,imported)),
                'Grant imported object inventory/length differs from the frozen prestate')
        return [dict(id=index,operation='Update',length=len(before[object_id]['bytes']),ownership=False)
                for index,object_id in enumerate(imported)]
    if kind==MUTATIONS[3]:
        # The frozen swap event-limit probe (mode 25) activates all five
        # writable domains, including the unchanged Oracle object 105.
        return stage_declaration(execution,definition['workload'])
    # The core USER HCALL probe returns immediately after raw_call. Only the
    # root's object 101 acquires an RW epoch; object 102 is imported but its
    # Worker domain is never entered. An unchanged 101 must still be quoted.
    require(definition['workload']=='core' and execution['op']>>24==1,
            'USER control lacks an independent stage declaration')
    before=objects(execution['before']); imported=(101,102)
    declared=execution['observations']['input']['objects']
    require(len(declared)==len(imported) and
            all(row['id']==object_id and row['length']==len(before[object_id]['bytes'])
                for row,object_id in zip(declared,imported)),
            'USER imported object inventory/length differs from the frozen prestate')
    return [dict(id=0,operation='Update',length=len(before[101]['bytes']),ownership=False)]


def verify_unsafe_execution(definition, execution, bpa):
    from control_oracle import prestate
    from real_evidence import cleanup, meter
    prestate(execution,definition['workload'],bpa)
    priced=meter(execution,stage_objects=unsafe_stage_declaration(definition,execution))
    cleanup(execution)
    return priced


def condition_summary(execution, *, mode, setup):
    """Keep settlement and VM consumption distinct for trusted-fault probes."""
    from real_evidence import terminal
    require(mode in ('safe','unsafe','restored') and setup in ('ledger-snapshot','fresh-deploy'),
            'unknown causal summary condition')
    receipt=execution['receipt']; cls=terminal(execution)
    termination=execution['observations']['termination'][0]
    return dict(mode=mode,setup=setup,transaction=receipt['transaction'],
        receipt_status=receipt['status'],terminal=cls,terminal_detail=termination.get('detail'),
        gas=receipt['gas'],vm_gas=execution['limit']-termination['gas_left'],
        fee=deepcopy(receipt['fee']),failure=deepcopy(receipt['failure']),
        changed=deepcopy(receipt['changed']),created=deepcopy(receipt['created']),
        deleted=deepcopy(receipt['deleted']),event_count=len(receipt['events']))


def verify(safe_build, mutants, output):
    from control_inventory import digest
    from control_oracle import semantic, verify_execution
    from real_evidence import terminal
    safe_build,mutants,output=map(Path,(safe_build,mutants,output))
    check_mutants(safe_build,mutants)
    protocol=protocol_identity(json.loads((safe_build/'artifacts/manifest.json').read_text())['options'])
    config=json.loads((output/'config.json').read_text()); rows=definitions()
    require(config['schema']=='txplane.control-counterfactual-run.v1'
            and config['definitions']==rows, 'counterfactual definitions changed')
    require(config['safe_build_sha256']==sha(safe_build/'build.json')
            and config['mutants_build_sha256']==sha(mutants/'build.json'), 'counterfactual build provenance changed')
    require(config['seeds']==[0,1,2] and all(type(seed) is int for seed in config['seeds']),
            'counterfactual seed schedule reduced or reordered')
    actual_names={p.name.removesuffix('.request.json') for p in output.glob('*.request.json')}
    expected_names={f'{kind}-{mode}-seed-{seed}' for kind in MUTATIONS
                    for mode in ('safe','unsafe','restored') for seed in config['seeds']}
    require(actual_names==expected_names
            and {p.name.removesuffix('.jsonl.gz') for p in output.glob('*.jsonl.gz')}==expected_names,
            'counterfactual sample schedule changed')
    execution_schedule(json.loads((output/'execution.json').read_text()),config['seeds'])
    findings=[]
    for seed in config['seeds']:
        for definition in rows:
            kind=definition['mutation_kind']; pair={}; pair_raw={}
            for mode in ('safe','unsafe','restored'):
                name=f'{kind}-{mode}-seed-{seed}'
                req_bytes=(output/(name+'.request.json')).read_bytes(); request=json.loads(req_bytes)
                with gzip.open(output/(name+'.jsonl.gz'),'rb') as f: lines=f.read().splitlines(keepends=True)
                data=[json.loads(l) for l in lines]
                require(all(l.endswith(b'\n') for l in lines) and data[0]['artifacts']==request['artifacts'],
                        'counterfactual raw or artifact provenance changed')
                require(data[0]['request']==request and data[0]['request_sha256']==hashlib.sha256(req_bytes).hexdigest(),
                        'counterfactual request provenance mismatch')
                require(data[-1]['record_type']=='footer' and data[-1]['completed'] is True
                        and type(data[-1]['vector_count']) is int and data[-1]['vector_count']==2
                        and data[-1]['record_count']==3 and len(data)==4
                        and data[-1]['transcript_sha256']==hashlib.sha256(b''.join(lines[:-1])).hexdigest(), 'truncated counterfactual raw')
                require(data[0]['source_mode']==('controlled-unsafe-production' if mode=='unsafe' else 'production-real'),
                        'unsafe and normal evidence mixed')
                require(data[0]['record_type']=='header' and data[0]['schema']=='txplane.control-sequence.v1'
                        and data[0]['abi_suite_id']==7 and data[0]['backend']=='production-txplane-rv32'
                        and data[0]['trace_level']=='LINEAGE' and data[0]['static_validation']=='full'
                        and data[0]['interpreter_loop']=='reference-with-step-quiet'
                        and type(data[0]['process_id']) is int and data[0]['process_id']>0,
                        'causal control used a different interpreter loop')
                require(data[0]['capabilities']['mutations']==([kind] if mode=='unsafe' else []), 'wrong compiled mutation')
                capabilities=(json.loads((mutants/kind/'manifest.json').read_text())['capabilities'] if mode=='unsafe'
                              else json.loads((safe_build/'artifacts/capabilities.json').read_text()))
                require(data[0]['capabilities']==capabilities, 'counterfactual compiled capabilities differ')
                expected_artifacts=request_artifacts(safe_build,definition['workload'],definition['binding'])
                if mode=='unsafe':
                    products=mutants/kind/'artifacts'
                    for field,file in (('kernel','kernel.elf'),('symbols','kernel-symbols.txt')):
                        expected_artifacts[field]['sha256']=sha(products/file)
                require(artifact_identity(request['artifacts'])==artifact_identity(expected_artifacts),
                        'counterfactual used undeclared BPA/kernel artifacts')
                wanted=production_request(definition,mode,seed,output.name,config,request['artifacts'])
                require(request==wanted and data[0]['run_id']==wanted['run_id']
                        and data[0]['seed']==seed and data[0]['config']==wanted['runner_config'],
                        'counterfactual request changed frozen production inputs')
                require(data[0]['seed_deployment']['kernel_sha256']==request['artifacts']['kernel']['sha256']
                        and data[0]['seed_deployment']['bpa_sha256']==request['artifacts']['guest_bpa']['sha256'],
                        'counterfactual deployment differs from requested products')
                from control_oracle import verify_definitions
                verify_definitions(data[0]['seed_deployment'], definition['workload'])
                pair[mode]=[]; pair_raw[mode]=data[1:-1]
                for index,raw in enumerate(data[1:-1]):
                    require(raw['record_type']=='vector' and type(raw['record_id']) is int
                            and raw['record_id']==index and raw['completed'] is True
                            and len(raw['executions'])==1, 'missing control execution')
                    require(raw['vector_id']==definition['id']+'-'+('ledger-snapshot','fresh-deploy')[index]
                            and raw['probe']=='trace' and raw['source_mode']==data[0]['source_mode'],
                            'counterfactual execution input or setup changed')
                    vector=wanted['vectors'][index]; init=raw['initialization']; deploy=raw['deployment']
                    require(raw['family']==vector['family'] and raw['case_ids']==vector['case_ids']
                            and raw['path_targets']==vector['path_targets'] and raw['trace_scope']=='security-only'
                            and init['setup']==vector['setup'] and init['fresh_factory'] is True
                            and init['snapshot_equal'] is True, 'counterfactual initialization or labels changed')
                    require(deploy['suite_id']==7 and deploy['receipt']['status']=='Committed'
                            and deploy['kernel_sha256']==request['artifacts']['kernel']['sha256']
                            and deploy['bpa_sha256']==request['artifacts']['guest_bpa']['sha256'],
                            'counterfactual vector deployment differs from frozen products')
                    execution=raw['executions'][0]['execution']; bpa=request['artifacts']['guest_bpa']['sha256']
                    validate_watches([watch for watch in raw.get('watches',[]) if watch.get('tag')!=12],protocol)
                    actual=raw['executions'][0]; step=definition['recipe']['steps'][0]
                    require(actual['role']==step['role'] and execution['module']==step['module']
                            and execution['entry']==step['function'] and execution['limit']==step['limit']
                            and execution['receipt']['transaction']==step['transaction_id']
                            and execution['op']==int.from_bytes(bytes.fromhex(step['payload_hex'])[:4],'little')
                            and hashlib.sha256(bytes(execution['input'])).hexdigest()==execution['input_sha256'],
                            'counterfactual executed a different transaction recipe')
                    expected=definition.get('expected_by_binding',{}).get(definition['binding'],definition.get('expected'))
                    if mode!='unsafe':
                        verify_execution(execution,dict(workload=definition['workload'],mutation=None,
                            recipe=definition['recipe'],expected=expected),bpa_sha256=bpa)
                    else:
                        verify_unsafe_execution(definition,execution,bpa)
                    pair[mode].append(execution)
                require(semantic(pair[mode][0])==semantic(pair[mode][1]), 'fresh/snapshot control mismatch')
            witnesses=verify_pair(definition,pair,pair_raw,bpa,protocol)
            safe,unsafe=pair['safe'][0],pair['unsafe'][0]
            witness=witnesses[0]
            findings.append(dict(kind=kind,seed=seed,status='COUNTEREXAMPLE',witness=witness,
                safe_terminal=terminal(safe),unsafe_terminal=terminal(unsafe),
                unsafe_semantic_sha256=digest(semantic(unsafe)),
                conditions=[condition_summary(execution,mode=mode,
                    setup=pair_raw[mode][index]['initialization']['setup'])
                    for mode in ('safe','unsafe','restored')
                    for index,execution in enumerate(pair[mode])]))
    report=dict(schema='txplane.control-counterfactual-verification.v1',status='PASS',findings=findings,
                samples=len(findings)*6,scope='actual isolated control mutations; cross-domain witness is control transfer, not forbidden instruction execution')
    return report
