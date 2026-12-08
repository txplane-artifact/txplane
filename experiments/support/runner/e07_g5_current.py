"""R06 re-freeze of G5's existing master65 fixtures and independent oracles.

No historical P0--P5 output is edited. Logical histories, physical leases and
business effects remain separate observations. A quick run is not admission.
"""
from pathlib import Path
import json
import re
import shutil
import statistics

import e07_r06_build as build
from build_storage import record_source, source_identity, verify_provenance
from e05_experiment import read, require, write
from e07_build import sha
from e07_g5_master65 import IDENTITIES, CONTEXT
from e07_g5_wire import CURRENT as BUDGET_SCHEMA, freeze as wire_sources, check_wire
from e07_g5_oracle import ranges
from e07_g5_p0 import GAS_LIMIT
from e07_g5_p3 import make_request as effect_request, policy_config
from e07_g5_p3_oracle import verify_effect_rows
from e07_g5_p4 import TERMINALS, make_request, verify_cell, reset_check
from e07_g5_workload import features, make_request as timed_request, verify_output, projection
from e07_g5_scenarios import validate_scene
from execution_protocol import execution_environment
from performance_host import selected_cpu, snapshot, topology, check_snapshot
from sensitive_workloads import symbol_range
from e07_stats import paired

ROOT=build.ROOT
POLICIES=('retain','reclaim')


def budget():
    from txplane_config.integration import project
    config=project(ROOT);abi=config['projections']['abi'];derived=config['derived']
    require(derived['frame_history_rows']==65,'G5 R06 retains the 65-row history contract')
    require(derived['active_slots']==31,'G5 snapshot slot geometry needs review')
    return dict(schema=BUDGET_SCHEMA,frame_history_capacity=65,frame_history_version=3,
        frame_history_slot_cap=32,grant_snapshot_version=4,dirty_set_snapshot_version=5,
        wire_sources=wire_sources(ROOT),gas_limit=GAS_LIMIT,gas_price=1,
        grant_capacity=abi['protocol.objects.grant_history_rows'],
        max_copied_bytes=abi['protocol.abi.max_copied_bytes_per_tx'],
        max_call_bindings=abi['protocol.execution.max_call_bindings'],
        memory_backend_geometry=dict(backend_page_count=1048576,alloc_base_page=0,
            alloc_limit_page=derived['kernel_base']//4096,max_slots=derived['active_slots'],slot_span=derived['slot_span']),
        scope='common sparse address/allocator capacity; never RSS or logical-history reclamation',
        abi=abi,expected_grants_per_transaction=0,business_pages_per_nonroot_activation=16)


def jobs():
    return [dict(id=identity['slug']+'-'+policy+'-'+(option or 'quick'),policy=policy,scene=identity,
                 group=group,option=option)
        for policy in POLICIES for group,identities in (('quick',IDENTITIES),('effects',[CONTEXT]),('terminals',[CONTEXT]))
        for identity in identities for option in ([None] if group=='quick' else ['allow','deny'] if group=='effects' else list(TERMINALS))]


def sampling_jobs(profile):
    require(profile in ('quick','paper'),'G5 unknown sampling profile')
    return [dict(id=f'b{block:02}-{ident["slug"]}-{policy}',block=block,scene=ident,policy=policy,
                 cold=1,warmup=2,steady=100 if profile=='paper' else 8)
        for block in range(10 if profile=='paper' else 1) for ident in IDENTITIES
        for policy in (POLICIES if block%2==0 else POLICIES[::-1])]


def artifact(path):return dict(path=str(path),sha256=sha(path))

GUARD_TARGET = ROOT/'experiments/results/compiler-cache/r06-g5-guards'


def test_lineage_policy(directory):
    build.command(directory,'lineage-native',['cargo','+nightly-2025-11-25','test','--manifest-path',
        ROOT/'contract-examples/txplane_frame_reuse_p3/security-modules/Cargo.toml','--lib','--offline','--locked',
        '-p','g5_lineage_guard','--target','x86_64-unknown-linux-gnu'],env=dict(CARGO_TARGET_DIR=str(GUARD_TARGET/'native')))


def build_policy(directory, kind, project, package):
    target = GUARD_TARGET/kind
    build.command(directory,kind+'-build',['cargo','+nightly-2025-11-25','build','--release','--locked','--offline',
        '--target','.platform/riscv32im-unknown-linux-musl.json','--target-dir',target,'-p',package],
        cwd=ROOT/'contract-examples'/project/'security-modules')
    path = directory/(kind+'.so')
    shutil.copy2(target/'riscv32im-unknown-linux-musl/release'/('lib'+package+'.so'),path)
    return path


def pack_policies(directory, kind, elf, kernel, destination):
    for decision in ('allow','deny'):
        config = policy_config(decision) if kind=='p3' else int(decision=='allow').to_bytes(4,'little')
        build.command(directory,kind+'-'+decision,['cargo','run','--offline','--locked','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml',
            '--target-dir',GUARD_TARGET/'packer','-p','txplane-kernel-module','--bin','txplane-security-pack','--','pack',
            '--input',elf,'--output',destination/(decision+'.txar'),
            '--module-id','49','--hook-mask','4','--stack-budget','1024','--error-code','77',
            '--config-hex',config.hex(),'--target-profile','stable-v1','--kernel',kernel])


def prepare(directory, *, reuse_build=None):
    directory=Path(directory).resolve();directory.mkdir(parents=True,exist_ok=False)
    source=record_source(ROOT,directory/'source');write(directory/'budget.json',budget())
    test_lineage_policy(directory)
    if reuse_build is not None:
        reuse(directory,source,Path(reuse_build).resolve())
        return seal_build(directory,source)
    for kind in ('p2','p3','p4'):
        side=directory/kind
        build.fixture(side,'contract-examples/txplane_frame_reuse_'+kind,('frame_b','frame_c','root_a'),
                      kernel=None if kind=='p2' else directory/'p2/kernel.elf')
        write(side/'data-ranges.json',ranges(side/'work'))
        write(side/'shared-inputs.json',dict(guest_sha256=sha(ROOT/f'contract-examples/txplane_frame_reuse_{kind}/guest.rs')))
        if kind!='p3':
            write(side/'guard-ranges.json',{name:dict(elf_sha256=sha(side/(name+'.so')),
                **{key:symbol_range((side/(name+'.so')).read_bytes(),symbol,kind=1) for key,symbol in
                   (('data','G5_P2_DATA_GUARD'),('bss','G5_P2_BSS_GUARD'))}) for name in ('root_a','frame_b','frame_c')})
    for kind,project,package in (('cost','txplane_perf_sensitive','cost_guard'),('lineage','txplane_frame_reuse_p3','g5_lineage_guard')):
        build_policy(directory,kind,project,package)
    for kind in ('p2','p3','p4'):
        pack_policies(directory,kind,directory/('lineage.so' if kind=='p3' else 'cost.so'),directory/'p2/kernel.elf',directory/kind)
    from intra_execution import parallel_map
    def build_host(job):
        policy,probe=job
        side=directory/(policy+'-'+probe)
        build.host(side,features(policy+'-'+probe))
        base=dict(driver=artifact(side/'driver'),kernel=artifact(directory/'p2/kernel.elf'))
        for filename,kind,decision in (('artifacts.json','p2','allow'),('terminal-artifacts.json','p4','allow'),
            ('final-deny-artifacts.json','p4','deny'),('effect-allow.json','p3','allow'),('effect-deny.json','p3','deny')):
            write(side/filename,base|dict(bpa=artifact(directory/kind/'guest.bpa'),guard=artifact(directory/kind/(decision+'.txar'))))
    parallel_map('E07-G5-hosts',[(p,q) for p in POLICIES for q in ('off','count','trace')],build_host,phase='build',out=directory)
    for policy in POLICIES:
        # Existing terminal oracle addresses policies, using the count artifact.
        (directory/policy).mkdir()
        for path in (directory/(policy+'-count')).glob('*artifacts.json'):shutil.copy2(path,directory/policy/path.name)
        for decision in ('allow','deny'):shutil.copy2(directory/(policy+'-count')/('effect-'+decision+'.json'),directory/policy/('effect-'+decision+'.json'))
    for name in ('data-ranges.json','guard-ranges.json'):shutil.copy2(directory/'p2'/name,directory/name)
    return seal_build(directory,source)


def reuse(directory,source,previous):
    """Reuse only identical compiler inputs; new raw and oracle are independent."""
    require(previous.is_relative_to(ROOT/'experiments/results/E07'),'G5 reuse requires a local retained build')
    manifest=checked_build(previous);parent=verify_provenance(previous/'source')
    from source_applicability import require_applicable
    applicability=require_applicable(parent,source,'e07-g5-build')
    from txplane_build_cache.components import preflight
    from build_storage import tool_identity
    tools=tool_identity(preflight(ROOT))
    for kind in ('p2','p3','p4'):
        fixture=read(previous/kind/'manifest.json')
        require(fixture['tools']==tools and all(sha(previous/kind/n)==h for n,h in fixture['artifacts'].items()),
                'G5 reused fixture/toolchain changed')
    names=['p2','p3','p4',*POLICIES,*[p+'-'+q for p in POLICIES for q in ('off','count','trace')]]
    for name in names:shutil.copytree(previous/name,directory/name,ignore=shutil.ignore_patterns('work'))
    for path in previous.iterdir():
        if path.is_file() and path.name not in ('manifest.json','budget.json') and not path.name.startswith('lineage-native.'):
            shutil.copy2(path,directory/path.name)
    original=Path(manifest['original_directory'])
    for name in names:
        for path in (directory/name).glob('*.json'):
            if not (path.name.endswith('artifacts.json') or path.name in ('effect-allow.json','effect-deny.json')):continue
            value=read(path)
            for item in value.values():
                old=Path(item['path']);require(old.is_relative_to(original),'G5 original artifact escaped its build')
                local=directory/old.relative_to(original)
                require(sha(local)==item['sha256'],'G5 reused artifact changed')
                item['path']=str(local)
            write(path,value)
    proof=directory/'reuse';proof.mkdir()
    for name in ('source.json','source.patch'):shutil.copy2(previous/'source'/name,proof/name)
    shutil.copy2(previous/'manifest.json',proof/'parent-manifest.json')
    write(proof/'record.json',dict(parent=str(previous),source_sha256=sha(proof/'source.json'),
        parent_manifest_sha256=sha(proof/'parent-manifest.json'),
        source_applicability=applicability,
        scope='compiler inputs, recipes and tools identical; copied artifacts, fresh native checks and new business sequences; no prior verdict inherited'))


def seal_build(directory,source):
    require(source_identity(ROOT)==source['files'],'G5 source changed during preparation')
    write(directory/'manifest.json',dict(schema='txplane.r06.g5-build.v2',source_sha256=sha(directory/'source/source.json'),
        original_directory=str(directory),
        reuse_sha256=sha(directory/'reuse/record.json') if (directory/'reuse').exists() else None,
        budget_sha256=sha(directory/'budget.json'),jobs=jobs(),sampling=sampling_jobs('paper'),
        lineage_native={n:sha(directory/n) for n in ('lineage-native.command.json','lineage-native.stdout','lineage-native.stderr')},
        builds={p.name:sha(p/'build.json') for p in directory.iterdir() if p.is_dir() and (p/'build.json').exists()},
        files={p.relative_to(directory).as_posix():sha(p) for p in directory.rglob('*') if p.is_file()
               and 'work' not in p.relative_to(directory).parts and
               (p.relative_to(directory).parts[0]=='reuse' or p.suffix in ('.bpa','.elf','.so','.txar') or p.name=='driver' or p.name.endswith('artifacts.json')
                or p.name in ('effect-allow.json','effect-deny.json','data-ranges.json','guard-ranges.json','budget.json'))},
        qualification='development-only; current clean regression/calibration and layout admission remain independent'))


def execute(directory):
    directory=Path(directory).resolve();out=directory/'functional';out.mkdir()
    manifest=read(directory/'manifest.json');require(manifest['jobs']==jobs(),'G5 frozen jobs changed')
    for name,kind in (('quick-sidecars','p2'),('terminal-'+CONTEXT['slug'],'p4'),('effect-sidecars','p3')):
        target=out/name;target.mkdir()
        for path in (directory/kind).glob('*ranges.json'):shutil.copy2(path,target/path.name)
    cpu=selected_cpu();completed=0
    for job in jobs():
        side=out/job['id'];side.mkdir();policy=job['policy'];option=job['option']
        filename=('effect-'+option+'.json' if job['group']=='effects' else 'final-deny-artifacts.json' if option=='Deny77'
                  else 'terminal-artifacts.json' if job['group']=='terminals' else 'artifacts.json')
        artifacts=read(directory/policy/filename)
        req=effect_request(artifacts,side.name,option) if job['group']=='effects' else make_request(artifacts,side.name,job['scene']['argument'],option)
        purposes=['real scene on continuous ledger/Factory: '+str(i) for i in range(len(req['steps']))]
        write(side/'cell-plan.json',dict(scene=job['scene'],policy=policy,terminal=option if job['group']=='terminals' else None,
            group=job['group'],decision=option if job['group']=='effects' else None,purposes=purposes))
        write(side/'artifacts.json',artifacts);write(side/'request.json',req)
        before=snapshot(cpu)
        build.command(side,'execute',['taskset','-c',str(cpu),artifacts['driver']['path'],'--workload-sequence',
            side/'request.json',side/'output.json'],env=execution_environment(),inherit=False)
        write(side/'attempt.json',dict(before=before,after=snapshot(cpu),cpu=cpu))
        check_cell(directory,side,job)
        completed+=1;write(out/'progress.json',dict(completed=completed,total=len(jobs())))
    result=verify_functional(directory);write(out/'verification.json',result);return result


def lineage_output(log):
    required=('real_old_lineage_passes_policy_validation','later_same_contract_frame_cannot_replace_old_update_or_event',
        'policy_cannot_finalize_before_later_b_returns','fixed_scope_cannot_authorize_a_parent_effect_from_a_child_binding',
        'fixed_scope_requires_the_complete_returned_star')
    matched=re.search(r'test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;',log)
    rows=re.findall(r'^test (\S+) \.\.\. (.+)$',log,re.MULTILINE)
    require(matched and int(matched[1])>=len(required)
        and all([status for test,status in rows if test.rsplit('::',1)[-1]==name]==['ok']
                for name in required),'G5 lineage scope/return/source tests missing')


def checked_build(directory):
    manifest=read(directory/'manifest.json');source=verify_provenance(directory/'source')
    require(manifest['schema'] == 'txplane.r06.g5-build.v2', 'G5 unknown build schema')
    bound=read(directory/'budget.json')
    require(sha(directory/'source/source.json')==manifest['source_sha256'] and sha(directory/'budget.json')==manifest['budget_sha256'],
            'G5 frozen source or budget changed')
    require(all(sha(directory/n)==h for n,h in manifest['files'].items()),'G5 artifact or oracle sidecar changed')
    require(set(manifest['lineage_native'])=={'lineage-native.command.json','lineage-native.stdout','lineage-native.stderr'} and
        all(sha(directory/n)==h for n,h in manifest['lineage_native'].items()),'G5 lineage test evidence changed')
    native=read(directory/'lineage-native.command.json');log=(directory/'lineage-native.stdout').read_text()
    require(native['exit_code']==0 and native['outcome']=='finished','G5 lineage scope/return/source tests missing')
    lineage_output(log)
    for name,digest in manifest['builds'].items():
        require(sha(directory/name/'build.json')==digest,'G5 compiled feature evidence changed')
        record=read(directory/name/'build.json');probe=name.split('-')[1];vm=set(record['resolved']['riscv32_vm'])
        require(record['requested']==features(name) and record['options']['configuration']['projections']['abi']==bound['abi'],
                'G5 compiled policy or public budget differs')
        require('e07-lifetime-'+name.split('-')[0] in vm,'G5 wrong compiled lifetime policy')
        require(not vm.intersection({'e07-probe-count','e07-probe-trace','workload-measurement'}) if probe=='off'
                else 'e07-probe-'+probe in vm and 'workload-measurement' in vm,'G5 probe isolation differs')
    if bound['schema']==BUDGET_SCHEMA:
        from e07_g5_wire import SOURCES
        require(set(bound['wire_sources'])==set(SOURCES) and all(
            source['files'][n]==item['sha256'] and item['constants']==SOURCES[n]
            for n,item in bound['wire_sources'].items()),'G5 snapshot contract is not bound to source')
    require(bool(manifest.get('reuse_sha256'))==(directory/'reuse').exists(),'G5 reuse binding absent')
    if manifest.get('reuse_sha256'):
        proof=directory/'reuse';record=read(proof/'record.json');parent=verify_provenance(proof)
        require(sha(proof/'record.json')==manifest['reuse_sha256'] and sha(proof/'source.json')==record['source_sha256'] and sha(proof/'parent-manifest.json')==record['parent_manifest_sha256'],
                'G5 reuse provenance changed')
        if 'source_applicability' in record:
            from source_applicability import verify as verify_applicability
            verify_applicability(record['source_applicability'],parent,source,'e07-g5-build')
        else:
            require({n:h for n,h in source['files'].items() if not n.startswith('experiments/')}==
                    {n:h for n,h in parent['files'].items() if not n.startswith('experiments/')},'G5 reuse production inputs differ')
            require({n:h for n,h in source['layout'].items() if not n.startswith('experiments/')}==
                    {n:h for n,h in parent['layout'].items() if not n.startswith('experiments/')},'G5 reuse input modes differ')
    return manifest


def resolve_artifact(directory,old):
    base=Path(read(directory/'manifest.json')['original_directory']);path=Path(old)
    require(path.is_absolute() and '..' not in path.parts and path.is_relative_to(base),'G5 artifact escaped recorded build')
    return directory/path.relative_to(base)


def check_effect_receipts(raw, req, job, symbols, budget):
    require(raw['terminal_status']=='completed' and len(raw['transactions'])==3 and raw['fallback_count']==0,
            'G5 incomplete effects')
    checked=verify_effect_rows(raw,req['steps'],symbols,budget,job['policy'],job['option'],
        ['continuous-ledger independent check']*len(req['steps']))
    require(all(row['scene']==job['scene'] for row in checked),'G5 actual N/D differs')
    reset_check(raw,job['policy'])
    return checked


def check_cell(directory,side,job):
        option=job['option'];req=read(side/'request.json');artifacts=read(side/'artifacts.json')
        raw=read(side/'output.json')
        bound=read(directory/'budget.json')
        require(raw['request_sha256']==sha(side/'request.json') and raw['driver_sha256']==artifacts['driver']['sha256']
            and all(raw[k+'_sha256']==artifacts[k]['sha256'] for k in ('kernel','bpa')),'G5 artifact binding differs')
        if job['group']=='effects':
            require(req==effect_request(artifacts,side.name,option),'G5 effects request differs from frozen recipe')
            require(all(sha(resolve_artifact(directory,a['path']))==a['sha256'] for a in artifacts.values()),'G5 effect artifacts changed')
            checked=check_effect_receipts(raw,req,job,read(directory/'p3/data-ranges.json'),bound)
        else:
            checked,_=verify_cell(side,dict(build=str(directory)),budget=bound,
                                  artifact_resolver=lambda p:resolve_artifact(directory,p))
            for row,step in zip(raw['transactions'][1:],req['steps']):
                obs=row['receipt']['workload_observation']
                if obs['frame_history_hex'] is not None:
                    history=check_wire(obs,bound,physical_trap=step['expected']=='UserTrap')
                    require(validate_scene(step,row['receipt'],history)==job['scene'],'G5 actual N/D differs')
        return dict(checks=checked,projections=[projection(row) for row in raw['transactions'][1:]],
                    process=raw['process_instance_id'],output_sha256=sha(side/'output.json'))


def verify_functional(directory):
    directory=Path(directory).resolve();manifest=checked_build(directory);pairs={};processes=set();results=[]
    require(manifest['jobs']==jobs(),'G5 semantic job catalog changed')
    for job in jobs():
        row=check_cell(directory,directory/'functional'/job['id'],job);option=job['option']
        require(row['process'] not in processes,'G5 independent semantic sequence reused a process');processes.add(row['process'])
        key=job['group'],job['scene']['argument'],option
        require(pairs.setdefault(key,row['projections'])==row['projections'],'G5 policies differ in business/Gas/Fee')
        results.append(dict(job=job,**row))
    return dict(status='PASS',scope='22 current-budget semantic sequences only',checks=results,formal_sampling=False)


def probes(directory):
    directory=Path(directory).resolve();checked_build(directory);out=directory/'probes';out.mkdir();cpu=selected_cpu()
    for scene in IDENTITIES:
        for policy in POLICIES:
            for probe in ('off','count','trace'):
                variant=policy+'-'+probe;side=out/(scene['slug']+'-'+variant);side.mkdir()
                req=timed_request(directory,variant,'r06-g5-probe-'+scene['slug'],scene['argument'],diagnostic=probe!='off')
                write(side/'request.json',req)
                build.command(side,'execute',['taskset','-c',str(cpu),directory/variant/'driver','--workload-sequence',
                    side/'request.json',side/'output.json'],env=execution_environment(),inherit=False)
    result=verify_probes(directory);write(out/'verification.json',result);return result


def verify_probes(directory):
    directory=Path(directory).resolve();checked_build(directory);observed={};cells=[]
    for scene in IDENTITIES:
        for policy in POLICIES:
            rows=[];counts=[]
            for probe in ('off','count','trace'):
                variant=policy+'-'+probe;side=directory/'probes'/(scene['slug']+'-'+variant)
                value=verify_output(side,directory,variant,diagnostic=probe!='off',budget=read(directory/'budget.json'))
                require(len(value['services'])==3,'G5 probe population changed');rows.append(value['projections'])
                if probe!='off':
                    c=value['raw']['e07_cleanup_observation']
                    counts.append({p:{k:v for k,v in row.items() if not k.endswith('_ns')} for p,row in c['paths'].items()})
                cells.append(dict(scene=scene,policy=policy,probe=probe,output_sha256=sha(side/'output.json')))
            require(rows[0]==rows[1]==rows[2] and counts[0]==counts[1],'G5 probe changed semantics or deterministic counters')
            require(observed.setdefault(scene['argument'],rows[0])==rows[0],'G5 policies differ under probes')
    return dict(status='PASS',cells=cells,transactions=90,formal_sampling=False)


def verify_admission(directory,config):
    from e07_g5_current_calibration import verify
    functional=verify_functional(directory);probe=verify_probes(directory);control=verify(directory,'paper')
    require(control['status']=='PASS','G5 current-source calibration HOLD or incomplete; no old P5 qualification inherited')
    return dict(status='PASS',functional=functional,probe=probe,calibration=control)


def sample(directory,profile='quick',*,admission=None):
    directory=Path(directory).resolve()
    if profile=='paper':
        from e07_r06 import require_formal
        require_formal(directory,admission,'G5')
    out=directory/('samples-'+profile);out.mkdir()
    cpu=selected_cpu();frozen=sampling_jobs(profile)
    from intra_execution import measurement_plan,measure,input_files
    groups=[frozen[i:i+2] for i in range(0,len(frozen),2)]
    schedule=measurement_plan('E07-G5',groups,dict(runner=sha(__file__),
        files=input_files({v:str(directory/v/'driver') for v in ('retain-off','reclaim-off')}),
        budget=read(directory/'budget.json'),artifacts={n:h for n,h in read(directory/'manifest.json')['files'].items() if Path(n).suffix in ('.elf','.bpa','.txar')}),
        cpu,out,strata=[g[0]['scene']['slug'] for g in groups])
    write(out/'plan.json',dict(schema='txplane.r06.g5-sampling.v1',jobs=frozen,cpu=cpu,host=topology(cpu),
        formal_sampling=profile=='paper' and schedule['mode']=='normal',intra=schedule))
    def run_block(index,group,cpu):
        active=out/'active'/str(cpu);active.mkdir(parents=True,exist_ok=True)
        rows=[];inputs={}
        for job in group:
            variant=job['policy']+'-off';side=out/job['id'];side.mkdir()
            req=timed_request(directory,variant,'G5-'+job['scene']['slug'],job['scene']['argument'],diagnostic=False,repetitions=103)
            req['steps']=req['steps'][:3+job['steady']]
            blob=(json.dumps(req,sort_keys=True,separators=(',',':'))+'\n').encode()
            (side/'request.json').write_bytes(blob);digest=sha(side/'request.json')
            require(inputs.setdefault(job['scene']['slug'],digest)==digest,'G5 policy/block-dependent input bytes')
            driver=active/'driver';inode=driver.stat().st_ino if driver.exists() else None
            driver.write_bytes((directory/variant/'driver').read_bytes());driver.chmod(0o755)
            require(inode is None or driver.stat().st_ino==inode,'G5 launch inode changed')
            (active/'request.json').write_bytes(blob)
            before=snapshot(cpu)
            build.command(side,'execute',['taskset','-c',str(cpu),driver,'--workload-sequence',active/'request.json',active/'output.json'],
                          env=execution_environment(),inherit=False)
            write(side/'host.json',dict(before=before,after=snapshot(cpu)))
            (active/'output.json').rename(side/'output.json')
            checked=verify_output(side,directory,variant,diagnostic=False,budget=read(directory/'budget.json'))
            raw=read(side/'output.json');steady=raw['transactions'][4:]
            require(len(steady)==job['steady'],'G5 steady population differs')
            row=dict(job=job,median_ns=statistics.median(t['service_end_ns']-t['service_start_ns'] for t in steady),
                     tx_s=job['steady']*1e9/(raw['measure_end_ns']-raw['measure_start_ns']),
                     request_sha256=digest,output_sha256=sha(side/'output.json'),driver_inode=driver.stat().st_ino,
                     semantics=checked['projections'])
            row['cpu']=cpu
            rows.append(dict(row,host_before=before,host_after=read(side/'host.json')['after']));write(side/'verification.json',row)
        return rows
    measure(schedule,run_block,out,metrics=lambda rows:{r['job']['policy']:r['median_ns'] for r in rows})
    return collect_samples(directory,profile)


def collect_samples(directory,profile,*,save=True):
    directory=Path(directory);checked_build(directory);out=directory/('samples-'+profile);results=[];processes=set();inodes=set();inputs={}
    require(read(out/'plan.json')['jobs']==sampling_jobs(profile),'G5 sampling plan changed')
    from intra_execution import read_plan,formal
    schedule=read_plan(out,'E07-G5');lane_inodes={}
    for scene in IDENTITIES:
        deltas=[];percents=[]
        for block in range(10 if profile=='paper' else 1):
            rows=[]
            for policy in POLICIES:
                side=out/f'b{block:02}-{scene["slug"]}-{policy}'
                row=read(side/'verification.json');checked=verify_output(side,directory,policy+'-off',diagnostic=False,budget=read(directory/'budget.json'))
                require(row['semantics']==checked['projections'] and row['output_sha256']==sha(side/'output.json'),
                        'G5 sample changed after validation')
                raw=checked['raw'];instance=raw['process_instance_id'];require(instance not in processes,'G5 paired process reused');processes.add(instance)
                inodes.add(row['driver_inode'])
                host=read(out/'plan.json')['host']
                if schedule is not None:
                    i=next(i for i,g in enumerate(schedule['units']) if row['job'] in g)
                    cpu=schedule['cpus'][i]
                    require(row['cpu']==cpu,'G5 paired CPU changed')
                    require(lane_inodes.setdefault(cpu,row['driver_inode'])==row['driver_inode'],'G5 lane inode changed')
                    host=schedule['host'][str(cpu)]
                steady=checked['services'][3:];require(len(steady)==(100 if profile=='paper' else 8),'G5 steady population changed')
                require(row['median_ns']==statistics.median(steady) and row['request_sha256']==sha(side/'request.json'),
                        'G5 saved statistics do not reconstruct from raw')
                require(raw['measure_end_ns']>raw['measure_start_ns'] and
                    row['tx_s']==len(steady)*1e9/(raw['measure_end_ns']-raw['measure_start_ns']),
                    'G5 batch throughput does not reconstruct from raw')
                require(inputs.setdefault(scene['slug'],row['request_sha256'])==row['request_sha256'],
                        'G5 input bytes differ across blocks')
                for state in read(side/'host.json').values():check_snapshot(host,state)
                rows.append(row)
            require(rows[0]['request_sha256']==rows[1]['request_sha256'] and rows[0]['semantics']==rows[1]['semantics'],
                    'G5 paired input or business/Gas/Fee differs')
            a,b=[r['median_ns'] for r in rows];deltas.append(b-a);percents.append(100*(b/a-1))
        results.append(dict(scene=scene,delta_ns=paired(deltas,profile=='paper'),percent=paired(percents,profile=='paper')))
    result=dict(status='PASS',formal_sampling=profile=='paper' and formal(schedule),comparisons=results)
    require(len(inodes)==(1 if schedule is None else len(lane_inodes)),'G5 launch slots share or change an inode')
    if save:write(out/'statistics.json',result)
    return result
