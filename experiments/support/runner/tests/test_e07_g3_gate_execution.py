"""Negative evidence tests; these parser fixtures are not VM measurements."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_g3_r04_admission as admission
import e07_g3_gs_overwide as overwide
from e07_g3_build_profile import ENV
from e07_security import sha, ROOT


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))


def command_fixture(directory, driver):
    directory.mkdir(parents=True)
    write(directory/'request.json', {'vectors': [{'probe': 'off'}]})
    (directory/'raw.jsonl').write_text('unit-only raw; no fabricated measurement\n')
    (directory/'command-000.log').write_text('unit-only process log\n')
    record=dict(argv=['env','-u','TXPLANE_CACHE_ROOT',str(driver),'--control-sequence',
                     str(directory/'request.json'),str(directory/'raw.jsonl')],
                cwd=str(directory),environment={},exit_code=0,outcome='finished',
                elapsed_seconds=1.0,log='command-000.log')
    write(directory/'commands.json',[record])
    return record


def query_fixture(a0):
    gpr=[0]*32;gpr[10:14]=[a0,0,4096,2320];gpr[17]=0x708
    return dict(receipt={'transaction':1000},observations=dict(
        vm=[dict(kind='EcallEnter',call=0x708,mode='User',transaction=1000,pc=2048,sequence=4)],
        meters=[dict(traps=[dict(cause=1,pc=2048,gpr=gpr)])]))


def bpa_fixture(path, members):
    payloads=[]
    for index,(name,abi,elf) in enumerate(members):
        abi=json.dumps(abi,separators=(',',':')).encode();layout=b'x'
        payloads.append(struct.pack('<IBBHIII',index,1,1,0,len(abi),len(layout),len(elf))+abi+layout+elf)
    start=40+sum(48+len(name) for name,_,_ in members)
    directory=b'';offset=start
    for index,((name,_,_),payload) in enumerate(zip(members,payloads)):
        content=payload[4:6]+payload[8:]
        directory+=struct.pack('<II',index,len(name))+name.encode()+struct.pack('<II',offset,len(payload))+hashlib.sha256(content).digest()
        offset+=len(payload)
    path.write_bytes(struct.pack('<4s9I',b'BPA\0',1,40,0,0,2,40,40,40,start)+directory+b''.join(payloads))


def forged_fixture(root):
    base=root/'base';variant=root/'forged';work=variant/'workspace';cache=root/'cache'
    (base/'workspace').mkdir(parents=True)
    guest=(ROOT/'experiments/workloads/w-grant-shape-v1/guest.rs').read_text()
    (base/'workspace/guest.rs').write_text(guest)
    work.mkdir(parents=True);(work/'guest.rs').write_text(overwide.variant_source(guest,'forged'))
    manifest='[features]\ndefault=["static-rule","e07-stage-trace"]\nstatic-rule=[]\ne07-stage-trace=[]\n'
    members=[]
    for name in ('e07_a','e07_b1'):
        original=base/'workspace/modules'/name;original.mkdir(parents=True)
        (original/'Cargo.toml').write_text(manifest)
        member=work/'modules'/name;(member/'out').mkdir(parents=True)
        (member/'Cargo.toml').write_text(overwide.variant_features(manifest,'forged'))
        abi=[{'unit-only':name}];elf=b'\x7fELFunit-only-'+name.encode()
        write(member/'out/package.abi',abi);(member/'out'/(name+'.so')).write_bytes(elf)
        members.append((name,abi,elf))
    write(base/'workspace-inputs.json',{str(p.relative_to(base/'workspace')):sha(p)
          for p in (base/'workspace').rglob('*') if p.is_file()})
    write(base/'resolved.json',{'files':{'workspace-inputs.json':sha(base/'workspace-inputs.json')}})
    meta={'rustc':{'path':'/fixture/rustc'},'cargo':{'path':'/fixture/cargo'}}
    write(base/'toolchains.json',{'toolchains':{'metadata':meta}})
    env=dict(ENV,CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',
        RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),
        RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'),GEN_CONTRACT_META_RUSTC='/fixture/rustc',
        GEN_CONTRACT_META_CARGO='/fixture/cargo')
    commands=[]
    for name,_,_ in members:
        member=work/'modules'/name
        commands.append(dict(argv=['make','-f',str(root/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk'),
            'PROJECT_NAME='+name,'SDK_ROOT='+str(root/'sdk-and-tools'),'MAKEFILE_DIR='+str(member)+'/',
            'CARGO_TARGET_DIR='+str(cache/'guest'),'CARGO_FLAGS=--offline --locked','artifacts'],cwd=str(member)))
    commands.append(dict(argv=['sh',str(root/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh'),'pack',
        *[x for name,_,_ in members for x in ('--module',str(work/'modules'/name))],'-o',str(variant/'guest.bpa')],cwd=str(root)))
    for i,command in enumerate(commands):
        command.update(environment=env,exit_code=0,outcome='finished',log=f'command-{i:03}.log')
        (variant/command['log']).write_text('unit-only command log\n')
    write(variant/'commands.json',commands)
    bpa_fixture(variant/'guest.bpa',members)
    return base,variant,commands,members


class GateExecutionTests(unittest.TestCase):
    def test_shared_diagnostic_keeps_the_measured_capacity_command_after_relocation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            driver = root/'plain-off-driver'
            driver.write_bytes(b'fixture')
            write(root/'resolved.json', dict(compiled_probe='off', files={driver.name: sha(driver)}))
            relative = 'MIX-1048576-1-1/test-placement'
            source = root/'capacity'/relative
            command_fixture(source, driver)
            diagnostic = root/'relocated'/'diagnostics'
            shutil.copytree(source, diagnostic/relative/'off')
            shutil.rmtree(root/'capacity')
            evidence = dict(files=admission.inventory(diagnostic), original_root=str(root/'diagnostics'))
            self.assertEqual(admission.raw_cell(diagnostic, evidence, relative+'/off', driver, original_directory=source),
                             diagnostic/relative/'off')
            with self.assertRaisesRegex(ValueError, 'frozen driver/request/raw'):
                admission.raw_cell(diagnostic, evidence, relative+'/off', driver)

    def test_moved_driver_keeps_its_original_process_locator(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / 'original-build'
            build.mkdir()
            driver = build / 'plain-off-driver'
            driver.write_bytes(b'fixture driver')
            write(build / 'resolved.json', dict(compiled_probe='off', files={driver.name: sha(driver)}))
            cell = root / 'cell'
            command_fixture(cell, driver)
            moved = build.rename(root / 'restored-build') / driver.name
            evidence = {'files': admission.inventory(root)}
            self.assertEqual(admission.raw_cell(root, evidence, 'cell', moved, original_driver=driver), cell)
            with self.assertRaisesRegex(ValueError, 'frozen driver/request/raw'):
                admission.raw_cell(root, evidence, 'cell', moved, original_driver=moved)
            moved.write_bytes(b'different driver')
            with self.assertRaisesRegex(ValueError, 'differs from sealed build'):
                admission.raw_cell(root, evidence, 'cell', moved, original_driver=driver)

    def test_sealed_raw_without_successful_process_never_qualifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);build=root/'build';build.mkdir();driver=build/'plain-off-driver'
            driver.write_bytes(b'unit-only driver')
            write(build/'resolved.json',dict(compiled_probe='off',files={driver.name:sha(driver)}))
            cell=root/'cell';record=command_fixture(cell,driver)
            evidence={'files':admission.inventory(root)}
            self.assertEqual(admission.raw_cell(root,evidence,'cell',driver),cell)
            for change in ({'exit_code':1},{'outcome':'timeout'}):
                write(cell/'commands.json',[dict(record,**change)])
                evidence['files']=admission.inventory(root)
                with self.assertRaisesRegex(ValueError,'failed/incomplete process'):
                    admission.raw_cell(root,evidence,'cell',driver)

    def test_unsealed_command_or_log_and_swapped_driver_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);build=root/'build';build.mkdir();driver=build/'plain-off-driver'
            driver.write_bytes(b'unit-only driver');write(build/'resolved.json',dict(compiled_probe='off',files={driver.name:sha(driver)}))
            cell=root/'cell';record=command_fixture(cell,driver)
            for name in ('commands.json','command-000.log'):
                files=admission.inventory(root);del files['cell/'+name]
                with self.assertRaisesRegex(ValueError,'unsealed gate process'):
                    admission.raw_cell(root,{'files':files},'cell',driver)
            record['argv'][3]=str(build/'another-driver');write(cell/'commands.json',[record])
            with self.assertRaisesRegex(ValueError,'frozen driver/request/raw'):
                admission.raw_cell(root,{'files':admission.inventory(root)},'cell',driver)

    def test_static_denial_cannot_be_relabelled_forged(self):
        normal=query_fixture(0)
        self.assertEqual(overwide.query_registers(normal,'contract-static',0)['a0'],0)
        with self.assertRaisesRegex(ValueError,'A0/A1'):overwide.query_registers(normal,'forged',0)
        forged=query_fixture(1)
        self.assertEqual(overwide.query_registers(forged,'forged',0)['a0'],1)
        with self.assertRaisesRegex(ValueError,'A0/A1'):overwide.query_registers(forged,'forged',1)
        self.assertEqual(overwide.query_registers(normal,'forged',1)['a0'],0)

    def test_query_requires_actual_architectural_correspondence_and_unwired_absence(self):
        for mutation in ('pc','a1','a3','duplicate','unwired'):
            execution=query_fixture(1);trap=execution['observations']['meters'][0]['traps'][0]
            if mutation=='pc':trap['pc']+=4
            if mutation=='a1':trap['gpr'][11]=1
            if mutation=='a3':trap['gpr'][13]=0
            if mutation=='duplicate':execution['observations']['meters'][0]['traps'].append(deepcopy(trap))
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                overwide.query_registers(execution,'unwired' if mutation=='unwired' else 'forged',0)


    def test_forged_build_binds_source_commands_and_packaged_member(self):
        with tempfile.TemporaryDirectory() as tmp:
            base,variant,commands,members=forged_fixture(Path(tmp))
            self.assertEqual(overwide.verify_forged_build(variant,base)['status'],'PASS')
            bpa_fixture(variant/'guest.bpa',[(n,a,e+b'other code') for n,a,e in members])
            with self.assertRaisesRegex(ValueError,'another member ELF'):
                overwide.verify_forged_build(variant,base)
            bpa_fixture(variant/'guest.bpa',members)
            commands[0]['exit_code']=1;write(variant/'commands.json',commands)
            with self.assertRaisesRegex(ValueError,'successful make'):
                overwide.verify_forged_build(variant,base)

    def test_forged_build_rejects_replaced_source_or_unsealed_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            base,variant,_,_=forged_fixture(Path(tmp))
            source=variant/'workspace/guest.rs';original=source.read_text()
            source.write_text(original.replace('if forged {1u32}else{0u32}','0u32'))
            with self.assertRaisesRegex(ValueError,'workspace differs'):
                overwide.verify_forged_build(variant,base)
            source.write_text(original)
            (base/'workspace/guest.rs').write_text('// changed baseline')
            with self.assertRaisesRegex(ValueError,'baseline workspace input changed'):
                overwide.verify_forged_build(variant,base)


class DefinedWriterScopeTests(unittest.TestCase):
    def test_bpa_content_identity_excludes_unit_but_validates_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'guest.bpa'
            bpa_fixture(path,[(name,[{'x':1}],b'\x7fELFtest') for name in ('e07_a','e07_b1')])
            self.assertEqual(set(overwide.packaged_members(path)),{'e07_a','e07_b1'})
            data=bytearray(path.read_bytes());start=struct.unpack_from('<I',data,36)[0]
            struct.pack_into('<I',data,start,1);path.write_bytes(data)
            with self.assertRaisesRegex(ValueError,'payload recipe'):overwide.packaged_members(path)

    def test_bpa_member_content_corruption_cannot_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'guest.bpa'
            bpa_fixture(path,[(name,[{'x':1}],b'\x7fELFtest') for name in ('e07_a','e07_b1')])
            data=bytearray(path.read_bytes());data[-1]^=1;path.write_bytes(data)
            with self.assertRaisesRegex(ValueError,'content hash'):overwide.packaged_members(path)

    def test_bpa_reserved_flags_are_not_authorized_by_content_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'guest.bpa'
            bpa_fixture(path,[(name,[{'x':1}],b'\x7fELFtest') for name in ('e07_a','e07_b1')])
            data=bytearray(path.read_bytes());start=struct.unpack_from('<I',data,36)[0]
            data[start+6]=1;path.write_bytes(data)
            with self.assertRaisesRegex(ValueError,'payload recipe'):overwide.packaged_members(path)

    def test_preupdate_query_cannot_be_forged_or_omitted(self):
        normal=query_fixture(0);bad=query_fixture(1)
        normal['observations']['vm'] += [dict(bad['observations']['vm'][0],sequence=8)]
        normal['observations']['meters'][0]['traps'] += bad['observations']['meters'][0]['traps']
        got=overwide.query_registers(normal,'forged',0,defined_writer=True)
        self.assertEqual([r['a0'] for r in got['requests']],[0,1])
        wrong=deepcopy(normal);wrong['observations']['meters'][0]['traps'][0]['gpr'][10]=1
        with self.assertRaisesRegex(ValueError,'A0/A1'):
            overwide.query_registers(wrong,'forged',0,defined_writer=True)
        with self.assertRaisesRegex(ValueError,'query count'):
            overwide.query_registers(query_fixture(1),'forged',0,defined_writer=True)
        with self.assertRaisesRegex(ValueError,'A0/A1'):
            overwide.query_registers(normal,'contract-static',0,defined_writer=True)

    def test_registered_guest_scope_variants_keep_the_defining_writer(self):
        guest=(ROOT/'experiments/workloads/w-grant-shape-v1/guest.rs').read_text()
        for tag in ('bound','static','unwired','forged'):
            source=overwide.variant_source(guest,tag)
            self.assertIn('if fault == 4 {',source)
            self.assertNotIn('0x12345678',source)
            pre=source.index('if fault == 4 {')
            call=source.index('call::invoke(',pre)
            forward=source.index('child[k*24..k*24+4].copy_from_slice(&control.to_le_bytes());',pre)
            self.assertLess(call,forward)
            self.assertEqual('for i in k/2..k {' in source,tag!='forged')
            self.assertEqual('if ROLE==1 {guard();}' in source,tag in ('bound','static'))
            if tag=='forged':self.assertIn('guard(control>>16==4)',source)
        with self.assertRaisesRegex(ValueError,'source anchor'):
            overwide.variant_source(guest.replace('if fault != 0 {','if false {'),'bound')


if __name__=='__main__':unittest.main()
