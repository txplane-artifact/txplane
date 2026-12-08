"""G5 P4 full documented quick matrix and bounded terminal recovery; no timing claims."""
import argparse
import json
from pathlib import Path
import shutil

from domain_oracle import canonical_receipt, observation
from e07_g5_historical import frames
from e07_g5_p0 import ROOT, BUDGET, GAS_LIMIT, command, request, sha, write
from e07_g5_p1 import prepare as prepare_variants
from e07_g5_p2 import verify_guards, NAMES
from e07_g5_oracle import verify, ranges
from e07_g5_scenarios import SCENES, scene, validate_scene, validate_view_scene, coverage
from performance_host import exclusive
from sensitive_evidence import decode
from sensitive_workloads import symbol_range
from t6_scan import require

PROJECT=ROOT/'contract-examples/txplane_frame_reuse_p4'
CONTEXT=scene('03000000')
SCENE_SET=[scene(a.to_bytes(4,'little').hex()) for a in SCENES]
MATRIX_PURPOSES=['first quick correctness admission with fresh ledger/Factory',
                 'repeat same scene to verify leased backing, reset and continuous ledger/Factory']
TERMINALS={'UserPanic77':('panic_after',1),'UserTrap':('fault_after',2),'OutOfGas':('oog_after',3),'Deny77':('deny_after',4)}


def cell_names(mode):
    require(mode in ('quick','terminals'),'unknown P4 mode')
    return [s['slug']+'-'+p+('-'+t if t else '-quick') for p in ('retain','reclaim')
            for s,t in ([(x,None)for x in SCENE_SET]if mode=='quick' else [(CONTEXT,t)for t in TERMINALS])]


def check_terminal_frames(history,expected):
    roots={'Committed':1,'UserPanic77':2,'UserTrap':0,'OutOfGas':0,'Deny77':1}
    require(expected in roots and all(h[3]==1 for h in history[1:]) and history[0][3]==roots[expected],
            'wrong logical Frame terminal state for actual exit class')


def prepare(output,baseline):
    prepare_variants(output,baseline,compiler=ROOT/'target/e07-g5-p4/compiler')
    old=ROOT/'target/e07-g5-p2/build-v5'
    for file in ('data-ranges.json','guard-ranges.json','shared-inputs.json','frame-reuse-p2.bpa'):
        shutil.copyfile(old/file,output/file)
    for name in NAMES: shutil.copyfile(old/(name+'.so'),output/(name+'.so'))
    shared=dict(guest_sha256=sha(PROJECT/'guest.rs'),linker_sha256=sha(PROJECT/'.platform/txplane-domain.ld'))
    terminal_build=output/('terminal-'+CONTEXT['slug']);terminal_build.mkdir()
    for name in ('frame_b','frame_c','root_a'):
        module=PROJECT/'modules'/name
        write(module/'g5-p4-inputs.json',shared)
        command(terminal_build,CONTEXT['slug']+'-'+name+'-build',['make','-f',ROOT/
            'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',f'PROJECT_NAME={name}',
            f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={module}/','RISCV_TOOLCHAIN_MODE=check',
            'CARGO_FLAGS=--offline --locked','artifacts'],module)
    args=['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack']
    for name in ('frame_b','frame_c','root_a'):
        args+=['--module',PROJECT/'modules'/name]
        shutil.copyfile(PROJECT/'modules'/name/'out'/(name+'.so'),terminal_build/(name+'.so'))
    command(terminal_build,CONTEXT['slug']+'-pack',args+['-o',terminal_build/'terminals.bpa'])
    write(terminal_build/'data-ranges.json',ranges(PROJECT))
    guards={}
    for name in NAMES:
        path=terminal_build/(name+'.so')
        guards[name]={k:symbol_range(path.read_bytes(),s,kind=1) for k,s in
            [('data','G5_P2_DATA_GUARD'),('bss','G5_P2_BSS_GUARD')]}
        guards[name]['elf_sha256']=sha(path)
    write(terminal_build/'guard-ranges.json',guards)
    write(terminal_build/'shared-inputs.json',shared)
    command(terminal_build,CONTEXT['slug']+'-final-deny-pack',[
        ROOT/'sdk-and-tools/target/debug/txplane-security-pack','pack','--input',
        ROOT/'contract-examples/txplane_perf_sensitive/security-modules/target/riscv32im-unknown-linux-musl/release/libcost_guard.so',
        '--output',terminal_build/'final-deny.txar','--module-id','49','--hook-mask','4','--stack-budget','1024',
        '--error-code','77','--config-hex','00000000','--target-profile','stable-v1','--kernel',output/'kernel.elf'])
    for policy in ('retain','reclaim'):
        file=output/policy/'artifacts.json';a=json.loads(file.read_text())
        a['bpa']=dict(path=str(output/'frame-reuse-p2.bpa'),sha256=sha(output/'frame-reuse-p2.bpa'));write(file,a)
        t={**a,'bpa':dict(path=str(terminal_build/'terminals.bpa'),sha256=sha(terminal_build/'terminals.bpa'))}
        write(output/policy/'terminal-artifacts.json',t)
        write(output/policy/'final-deny-artifacts.json',{**t,'guard':dict(path=str(terminal_build/'final-deny.txar'),sha256=sha(terminal_build/'final-deny.txar'))})
    write(output/'workload-contract.json',dict(schema='txplane.e07.g5.p4-build.v1',scenes=SCENE_SET,
        common_budget_sha256=sha(BUDGET),quick='byte-identical P2 ancestor canary BPA, both sides same budget',
        terminal=dict(scene=CONTEXT,scope='panic/trap/OOG/final-policy-rejection only AFTER full B/C/B and all private guards',
                      cases={k:dict(function=v[0],entry_id=v[1])for k,v in TERMINALS.items()},
                      failure_gas_limit=700000,repeat='warmup, failure, same-ledger/Factory recovery'),
        formal_performance_sampling=False))


def make_request(artifacts,identity,argument,terminal=None):
    if terminal:
        steps=[(argument,GAS_LIMIT,'warmup','Committed'),(argument,700000 if terminal=='OutOfGas' else GAS_LIMIT,'measure',terminal),
               (argument,GAS_LIMIT,'recovery','Committed')]
    else:steps=[(argument,GAS_LIMIT,'measure','Committed')]*2
    req=request(artifacts,identity,steps)
    if terminal:
        req['steps'][1].update(function=TERMINALS[terminal][0],entry_id=TERMINALS[terminal][1])
    return req


def reset_check(seq,policy):
    required={'views','spans','global_mappings','private_owners','slot_backings','g5_store_active_lease','g5_retired_resident_bytes'}
    if policy=='retain':required.add('lifetime_history')
    resets=seq['e06_reset_observation']['transactions']
    require([r['transaction_id']for r in resets]==[r['receipt']['transaction_id']for r in seq['transactions'][1:]],'missing transaction reclaim snapshot')
    require(all(required<={c['name'] for c in r['counts']} and all(c['value']==0 for c in r['counts'])for r in resets),'reclaim leaked authority/backing/lease')


def backing_check(seq,row,symbols,policy):
    obs=row['receipt']['workload_observation'];storage=obs['authority_diagnostics']['frame_storage']
    require(storage['policy']==policy,'wrong compiled backing policy')
    records=storage['current']+storage['history'];pages=[p['page']for b in records for p in b['pages']]
    require(len(pages)==len(set(pages)) and len({b['local_id']for b in records})==len(records),'private backing ownership overlaps')
    retired=sum(len(b['pages'])*4096 for b in records if b['state']=='Retired')
    require(storage['retired_resident_bytes']==retired,'retired watermark differs from actual unique resident pages')
    if policy=='retain':
        require(len(records)==len(obs['user_execution']['views']),'retained activation missing')
        values={p['page']:p['word']for b in records for p in b['pages']}
        trace=decode(obs['user_execution'])
        accesses={}
        for r in trace:accesses.setdefault(r[0],[]).append(r)
        for view in obs['user_execution']['views']:
            m,=view['members'];name=next(n for n in NAMES if seq['member_artifact_ids'][n]==m['artifact_id'])
            if name=='root_a':continue
            start=m['image_base']+symbols[name]['rva']
            require(all(values.get(p//4096)==x for v,pc,a,w,s,x,p in accesses[view['id']] if s and start<=a<start+65536),'retained real business bytes lost')
    else:require(not storage['history'],'reclaim archived history')
    return dict(private_pages=len(pages),history_backings=len(storage['history']),
                retired_resident_bytes=storage['retired_resident_bytes'])


def verify_cell(side,plan,*,budget=None,artifact_resolver=Path):
    info=json.loads((side/'cell-plan.json').read_text());policy=info['policy'];terminal=info['terminal']
    a=json.loads((side/'artifacts.json').read_text());req=json.loads((side/'request.json').read_text());seq=json.loads((side/'output.json').read_text())
    identity=scene(req['steps'][0]['payload_hex'])
    require(identity==info['scene'] and identity['slug'] in side.name,'name differs from actual argument')
    require(req==make_request(a,side.name,identity['argument'],terminal),'request schedule drift')
    require(len(info['purposes'])==len(req['steps']) and all(isinstance(p,str) and p.strip() for p in info['purposes']),'missing repeat purpose')
    build=Path(plan['build']);manifest=build/policy/('final-deny-artifacts.json' if terminal=='Deny77' else 'terminal-artifacts.json' if terminal else 'artifacts.json')
    require(a==json.loads(manifest.read_text()) and all(sha(artifact_resolver(x['path']))==x['sha256']for x in a.values()),'artifact drift')
    require(seq['request_sha256']==sha(side/'request.json') and seq['driver_sha256']==a['driver']['sha256'] and seq['bpa_sha256']==a['bpa']['sha256'] and seq['kernel_sha256']==a['kernel']['sha256'],'producer identity mismatch')
    require(seq['terminal_status']=='completed' and seq['backend']=='TxPlaneRv32' and seq['fallback_count']==0 and seq['configuration']==req['execution']['configuration'],'wrong terminal/backend/config')
    require(seq['objects_before']==seq['objects_after']==[] and seq['activation']['active_hex']==seq['activation']['final_hex'],'business/policy drift')
    metadata=side.parent/('terminal-'+CONTEXT['slug'] if terminal else 'quick-sidecars')
    symbols=json.loads((metadata/'data-ranges.json').read_text());guards=json.loads((metadata/'guard-ranges.json').read_text())
    if budget is None:budget=json.loads(BUDGET.read_text())
    rows=seq['transactions'];require(len(rows)==len(req['steps'])+1,'missing transactions')
    require(all(l['gas_after']==r['gas_before'] and l['objects_after']==r['objects_before'] for l,r in zip(rows[1:],rows[2:])),'not continuous ledger')
    # Verify successful rows with the established complete P0/P2 oracle; never
    # convert failure material into a fabricated success receipt.
    success=[i for i,s in enumerate(req['steps'])if s['expected']=='Committed']
    sr={**req,'steps':[req['steps'][i]for i in success]};ss={**seq,'transactions':[rows[0]]+[rows[i+1]for i in success]}
    accepted=iter(verify(ss,sr,symbols,budget,backing_policy=policy,ancestor_resume=True))
    results=[]
    for i,(step,row,purpose)in enumerate(zip(req['steps'],rows[1:],info['purposes'])):
        receipt=row['receipt'];canonical_receipt(receipt);obs=observation(receipt)
        require(obs==receipt['workload_observation'],'observation differs from canonical trace')
        physical_stop=terminal in ('UserTrap','OutOfGas') and i==1
        view_parents=None
        if terminal=='OutOfGas' and i==1:
            require(obs['frame_history_hex'] is None,'USER loop OOG must not claim a final Kernel history publication')
            scene_id,view_parents=validate_view_scene(step,receipt,obs['user_execution'])
            history=None
        else:
            history=frames(obs,physical_trap=physical_stop)
            scene_id=validate_scene(step,receipt,history)
            check_terminal_frames(history,step['expected'])
        if step['expected']=='Committed':
            result=next(accepted);result['guards']=verify_guards(seq,row,identity['argument'],guards)
        else:
            gas=receipt['gas_consumed'];fee=row['fee_settlement'];f=receipt['failure']
            require(receipt['status']=='Rejected' and all(not receipt[k]for k in ('changed_objects','created_objects','deleted_objects','events','returned_hex')),'failure leaked business effects')
            require(0<gas<=step['resource_limit'] and fee['gas_used']==fee['fee_amount']==gas and row['gas_before']['balance']-row['gas_after']['balance']==gas and row['gas_after']['version']==row['gas_before']['version']+1,'failure Gas/Fee incorrect')
            if terminal=='Deny77':
                hook,=obs['security_invocations']['calls']
                require(hook['module_id']==49 and hook['output_hex']=='020000004d000000' and hook['config_hex']=='00000000'
                        and hook['candidate']['events']==[dict(topics_hex=b'G5-P4'.hex(),payload_hex=b'P4-final-policy'.hex())]
                        and all(h[3]==1 for h in history),'not real final policy rejection after completed scene')
            else:require(obs['security_invocations']['calls']==[],'failure reached final success guard')
            if terminal=='OutOfGas':
                require(receipt['raw_status']=='Rejected(ResourceExhausted)' and f is None and gas==step['resource_limit'] and obs['user_execution']['oog'] is not None and any(m['name']=='vm.out_of_gas_terminal'for m in obs['failure_observation']['markers']),'not real fail-stop OOG')
            else:
                require(f and f['kind']==({'UserPanic77':'UserPanic','UserTrap':'UserTrap','Deny77':'SemanticError'}[terminal]) and f['source_frame_id']==0,'wrong actual failure class/source')
                require(f['source_contract_handle']==history[0][1],'wrong failure contract source')
                if terminal in ('UserPanic77','Deny77'):require(f['error_code']==77 and receipt['raw_status']=='Rejected(InvalidEffect)','wrong panic/policy rejection')
                else:require(receipt['raw_status']=='Rejected(VmExecutionFailed)','wrong USER fault status')
            result=dict(gas=gas,fee=fee['fee_amount'],failure=f)
            # The whole scene and all data/bss/heap/stack guards ran before the
            # deliberate root terminal action, including its child returns.
            result['guards']=verify_guards(seq,row,identity['argument'],guards,physical_trap=physical_stop,view_parents=view_parents)
            if terminal=='OutOfGas':result.update(kernel_final_history='not published before physical fail-stop',view_parents=view_parents)
        result.update(scene=scene_id,policy=policy,terminal=step['expected'],purpose=purpose,
                      storage=backing_check(seq,row,symbols,policy))
        results.append(result)
    reset_check(seq,policy)
    write(side/'verification.json',dict(status='PASS',results=results,coverage=coverage(results),output_sha256=sha(side/'output.json')))
    return results,seq


def verify_run(output):
    plan=json.loads((output/'plan.json').read_text())
    require(plan['cells']==cell_names(plan['mode']) and plan['scenes']==(SCENE_SET if plan['mode']=='quick' else [CONTEXT]),'missing/misnamed P4 scene/strategy cells')
    require(sha(BUDGET)==sha(output/'budget.json')==plan['common_budget_sha256'],'common budget drift')
    for file,h in plan['frozen_files'].items():require(sha(output/file)==h,'frozen sidecar drift')
    results=[];sequences={}
    for name in plan['cells']:
        result,seq=verify_cell(output/name,plan);results+=result
        key=name.replace('-retain','').replace('-reclaim','');sequences.setdefault(key,{})[result[0]['policy']]=seq
    for cell,pair in sequences.items():
        require(set(pair)=={'retain','reclaim'},'missing backing side')
        for l,r in zip(pair['retain']['transactions'],pair['reclaim']['transactions']):
            for key in ('status','raw_status','failure','gas_consumed','cross_domain_calls','changed_objects','created_objects','deleted_objects','events','returned_hex'):
                require(l['receipt'][key]==r['receipt'][key],'two backing semantics/Gas mismatch: '+cell+':'+key)
            require(l['fee_settlement']==r['fee_settlement'],'two backing Fee mismatch')
    write(output/'verification.json',dict(status='PASS',results=results,coverage=coverage(results),formal_performance_sampling=False,science_pass=False))


def run(output,build,mode):
    output.mkdir(parents=True,exist_ok=False)
    shutil.copyfile(BUDGET,output/'budget.json')
    quick=output/'quick-sidecars';quick.mkdir()
    for file in ('data-ranges.json','guard-ranges.json','shared-inputs.json'):shutil.copyfile(build/file,quick/file)
    terminal_dir=output/('terminal-'+CONTEXT['slug']);terminal_dir.mkdir()
    for file in ('data-ranges.json','guard-ranges.json','shared-inputs.json'):
        shutil.copyfile(build/terminal_dir.name/file,terminal_dir/file)
    cells=[]
    for policy in ('retain','reclaim'):
        for identity,terminal in ([(s,None)for s in SCENE_SET] if mode=='quick' else [(CONTEXT,t)for t in TERMINALS]):
            name=identity['slug']+'-'+policy+('-'+terminal if terminal else '-quick');side=output/name;side.mkdir();cells.append(name)
            a=json.loads((build/policy/('final-deny-artifacts.json' if terminal=='Deny77' else 'terminal-artifacts.json' if terminal else 'artifacts.json')).read_text())
            require(all(sha(x['path'])==x['sha256']for x in a.values()),'artifact changed before run')
            req=make_request(a,name,identity['argument'],terminal)
            purposes=(['warmup to issue real Factory leases before failure',
                       terminal+' after full '+identity['name']+' with old backing already retired',
                       'repeat '+identity['name']+' to verify same-ledger/Factory recovery after '+terminal]if terminal else MATRIX_PURPOSES)
            write(side/'artifacts.json',a);write(side/'request.json',req)
            write(side/'cell-plan.json',dict(scene=scene(req['steps'][0]['payload_hex']),policy=policy,terminal=terminal,purposes=purposes))
    frozen={str(f.relative_to(output)):sha(f)for f in output.rglob('*.json')}
    write(output/'plan.json',dict(schema='txplane.e07.g5.p4-run.v1',mode=mode,build=str(build),scenes=SCENE_SET if mode=='quick' else [CONTEXT],
        cells=cells,common_budget_sha256=sha(BUDGET),frozen_files=frozen,formal_performance_sampling=False))
    for name in cells:
        side=output/name;a=json.loads((side/'artifacts.json').read_text())
        command(side,name+'-execute',[a['driver']['path'],'--workload-sequence',side/'request.json',side/'output.json'])
        verify_cell(side,json.loads((output/'plan.json').read_text()))
    verify_run(output)


def native(output):
    output.mkdir(parents=True,exist_ok=False)
    for policy in ('retain','reclaim'):
        command(output,CONTEXT['slug']+'-'+policy+'-native-P4',['cargo','test','-p','riscv32_vm','--lib',
            '--features','e07-lifetime-'+policy+',test-support,workload-measurement','g5_p4','--offline','--','--nocapture'])
    write(output/'verification.json',dict(status='PASS',context=CONTEXT,
        scope='native injected terminal/response allocation/8-page allocator pressure/begin-finish retry; no additional real guest scene coverage'))


def resume(output):
    # Continue only never-started cells. Completed successful executions are
    # checked offline; failed/partial attempts are preserved and never retried.
    plan=json.loads((output/'plan.json').read_text())
    require(plan['cells']==cell_names(plan['mode']),'partial/misnamed resume plan')
    require(sha(BUDGET)==plan['common_budget_sha256'],'resume budget drift')
    for file,h in plan['frozen_files'].items():require(sha(output/file)==h,'resume frozen input drift')
    for name in plan['cells']:
        side=output/name;command_file=side/(name+'-execute.command.json')
        if (side/'output.json').exists():
            require(command_file.exists() and json.loads(command_file.read_text())['exit_code']==0,'refusing to overwrite failed/partial execution')
        else:
            require(not command_file.exists() and not (side/(name+'-execute.log')).exists(),'refusing automatic retry of a started cell')
            a=json.loads((side/'artifacts.json').read_text())
            require(all(sha(x['path'])==x['sha256']for x in a.values()),'resume artifact drift before execution')
            command(side,name+'-execute',[a['driver']['path'],'--workload-sequence',side/'request.json',side/'output.json'])
        verify_cell(side,plan)
    verify_run(output)


def regress(output):
    output.mkdir(parents=True,exist_ok=False)
    prefix=CONTEXT['slug']
    command(output,prefix+'-all-G5-oracles',['python3','-B','-m','unittest','discover','-s',
        'experiments/support/runner/tests','-p','test_e07_g5*.py','-v'])
    for policy in ('retain','reclaim'):
        command(output,prefix+'-'+policy+'-VM-full',['cargo','test','-p','riscv32_vm','--lib','--offline',
            '--features','e07-lifetime-'+policy+',test-support,workload-measurement'])
        command(output,prefix+'-'+policy+'-cleanup-probe-trace',['cargo','test','-p','riscv32_vm','--lib','--offline',
            '--features','e07-lifetime-'+policy+',test-support,workload-measurement,e07-probe-trace','e07_cleanup_'])
        command(output,prefix+'-'+policy+'-Chain-full',['cargo','test','-p','txplane-chain','--lib','--offline',
            '--features','software-mmu-only,workload-measurement,e07-lifetime-'+policy+',e07-probe-count'])
    command(output,prefix+'-clean-Chain',['cargo','test','-p','txplane-chain','--lib','--offline',
        '--features','software-mmu-only,workload-measurement'])
    command(output,prefix+'-clean-VM',['cargo','test','-p','riscv32_vm','--lib','--offline','--features','software-mmu-only'])
    command(output,prefix+'-Kernel-serial',['cargo','+nightly-2025-11-25','test','--lib','--target',
        'x86_64-unknown-linux-gnu','--offline','--','--test-threads=1'],ROOT/'kernel')
    write(output/'verification.json',dict(status='PASS',context=CONTEXT,
        scope='native regression supporting full P4 matrix; does not add real guest scenario coverage',formal_performance_sampling=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('prepare','quick','terminals','verify','native','regress','resume'))
    p.add_argument('--output',type=Path,required=True);p.add_argument('--build',type=Path);a=p.parse_args()
    if a.action=='verify':verify_run(a.output.resolve())
    elif a.action in ('native','regress'):
        with exclusive():(native if a.action=='native' else regress)(a.output.resolve())
    elif a.action=='resume':
        with exclusive():resume(a.output.resolve())
    else:
        require(a.build is not None,'--build required')
        with exclusive():
            if a.action=='prepare':prepare(a.output.resolve(),a.build.resolve())
            else:run(a.output.resolve(),a.build.resolve(),'quick' if a.action=='quick' else 'terminals')
