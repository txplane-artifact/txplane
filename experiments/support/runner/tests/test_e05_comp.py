"""Independent Hook golden wire and policy counterexamples for E05."""
import copy
import struct
import unittest
import tempfile
import json
import os
from pathlib import Path
import sys
from contextlib import contextmanager
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e05_comp_oracle import (business_return, call_context, effect_context, effect_error,
    native_call_context, observation_limits, policy, selected, transaction_wire, words, verify, frozen_prestate)
import e05_comp
from build_storage import cache_key, tool_identity
from real_evidence import file_digest


class CompositionBuild(unittest.TestCase):
    def test_native_sequence_environment_preserves_explicit_overrides(self):
        python = 'TXPLANE_EXPERIMENT_PYTHON'
        docs = 'TXPLANE_DESIGN_DOCS'
        launcher = {python: 'launcher-python', docs: 'launcher-design', 'TXPLANE_PLOT_PYTHON': 'plot-python',
                    'TXPLANE_CLOC_BIN': '/tools/cloc', 'TXPLANE_STABLE_RESULTS': '/strict', 'TXPLANE_STRICT_SOURCE': '1',
                    'TXPLANE_ACCEPTANCE_CACHE_ROOT': '/compiler-cache', 'TXPLANE_ARTIFACT_CACHE_DIR': '/artifacts',
                    'TXPLANE_WORKSPACE_ROOT': '/checkout', 'TXPLANE_DATA_ROOT': '/data', 'TXPLANE_BUILD_ROOT': '/build',
                    'TXPLANE_RESULT_ROOT': '/results', 'TXPLANE_STORAGE_SELECTION': '{}'}
        inherited = launcher | {'TXPLANE_CONFIG': 'config', 'TXPLANE_FAULT_INJECTION': 'test', 'RISCV_ITEXT': '1'}
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, inherited):
            root = Path(directory)
            with patch.object(e05_comp, 'supervised', return_value=(0, 0.01, 'finished')) as invoke:
                for mode in ('--control-sequence', '--coin-sequence', '--execution-lifecycle-sequence'):
                    with self.subTest(mode=mode):
                        argv = ['env', '-u', 'TXPLANE_CACHE_ROOT', 'taskset', '-c', '0',
                                'driver', mode, 'request.json', 'result.json']
                        e05_comp.command(argv, root, root)
                        child = invoke.call_args.kwargs['env']
                        self.assertFalse(launcher.keys() & child.keys())
                        self.assertEqual(child['TXPLANE_CONFIG'], 'config')
                        self.assertEqual(child['TXPLANE_FAULT_INJECTION'], 'test')
                        self.assertEqual(child['RISCV_ITEXT'], '1')
                        e05_comp.command(argv, root, root, env={docs: 'explicit'})
                        self.assertEqual(invoke.call_args.kwargs['env'][docs], 'explicit')
                e05_comp.command(['producer', 'request.json'], root, root)
                self.assertEqual(invoke.call_args.kwargs['env'][python], 'launcher-python')
                self.assertEqual(invoke.call_args.kwargs['env'][docs], 'launcher-design')

    def test_symbol_tool_is_pinned_and_requires_an_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            tool=root/'lib/rustlib/test-host/bin/llvm-nm'
            tool.parent.mkdir(parents=True)
            tool.write_bytes(b'pinned tool fixture')
            report=dict(toolchains=dict(kernel=dict(sysroot=str(root),rustc=dict(host='test-host'))))
            with self.assertRaisesRegex(ValueError,'pinned llvm-nm missing'):
                e05_comp.symbol_tool(report)
            tool.chmod(0o755)
            self.assertEqual(e05_comp.symbol_tool(report),dict(path=str(tool),sha256=file_digest(tool)))

    def test_prepare_rejects_an_unregistered_toolchain_before_building(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / 'output'
            with patch.dict(os.environ, {'RISCV_TOOLCHAIN': str(root / 'unregistered')}, clear=True):
                with self.assertRaisesRegex(ValueError, 'RISCV_TOOLCHAIN must select an installed absolute'):
                    e05_comp.prepare(root, destination)
            self.assertFalse(destination.exists())

    def test_cache_rejects_changed_missing_or_linked_products(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            names=['producer','kernel.elf']+[b+'.bpa' for b in
                (*e05_comp.BINDINGS,'reverse-order','invalid-return')]+[
                'security-modules/'+n+'.txar' for n in
                ('no_reentry','callback_topology_guard','grant_shape_guard','effect_commitment_guard','fault_probe')]
            for name in names:
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(name)
            report=dict(status='PASS',toolchains={},linker={'e05-llvm-nm':dict(path='/frozen/llvm-nm',sha256='a'*64)})
            tools=tool_identity(report)
            e05_comp.write(root/'toolchains.json',report)
            e05_comp.write(root/'commands.json',[dict(exit_code=0,outcome='finished')])
            manifest=dict(recipe=e05_comp.RECIPE,inputs={},layout={},tools=tools,options=e05_comp.BUILD_OPTIONS,
                key=cache_key(e05_comp.RECIPE,{},tools,e05_comp.BUILD_OPTIONS,{}))
            e05_comp.write(root/'manifest.json',manifest)
            def inventory():
                e05_comp.write(root/'artifacts.json',{p.relative_to(root).as_posix():file_digest(p)
                    for p in root.rglob('*') if p.is_file() and p.name!='artifacts.json'})
            inventory()
            self.assertEqual(e05_comp.check_build(root),manifest)
            @contextmanager
            def wrong_cache(*args, **kwargs):
                yield root,True
            def preflight(argv,**kwargs):
                e05_comp.write(Path(argv[-1]),report)
            destination=root.parent/(root.name+'-copied')
            # This fixture supplies a synthetic, registered toolchain report.
            # Keep the caller's installed toolchain out of its cache-key test.
            with patch.dict(os.environ, {}, clear=True), \
                    patch('build_storage.artifact_cache',wrong_cache), \
                    patch('build_storage.source_identity',return_value={'changed.rs':'changed'}), \
                    patch('build_storage.source_layout',return_value={'changed.rs':dict(mode='100644',target=None)}), \
                    patch('configured_build.options',return_value=e05_comp.BUILD_OPTIONS), \
                    patch.object(e05_comp,'symbol_tool',return_value=report['linker']['e05-llvm-nm']), \
                    patch.object(e05_comp.subprocess,'run',preflight):
                with self.assertRaisesRegex(ValueError,'cached build does not match'):
                    e05_comp.prepare(root,destination)
                self.assertFalse(destination.exists())
            (root/'kernel.elf').write_text('changed')
            with self.assertRaisesRegex(ValueError,'artifacts changed'): e05_comp.check_build(root)
            (root/'kernel.elf').unlink();inventory()
            with self.assertRaisesRegex(ValueError,'products'): e05_comp.check_build(root)
            (root/'kernel.elf').symlink_to('producer');inventory()
            with self.assertRaisesRegex(ValueError,'symlink'): e05_comp.check_build(root)

class CompositionOracle(unittest.TestCase):
    def setUp(self):
        self.names={'lending_market':{'id':0,'domain':0},'lending_market_peer':{'id':1,'domain':0},
                    'liquidation_adapter':{'id':2,'domain':1}}
        self.context=dict(frame=2,domain=0,source=1,caller=2,contract=0,entry=1,
            ancestors=[[1,1,2,0],[0,0,0,0]],grants=[[1,7,0,0,3,1,0,0],[1,8,1,1,1,1,0,0]])

    def test_registered_prestate_rejects_aliasing_missing_and_duplicate_objects(self):
        # This literal independent fixture is neither copied from producer raw
        # nor derived from execution output. Equal bytes cannot hide type aliasing.
        for scenario in ('callback', 'wrong-caller-domain', 'wrong-ancestor', 'forged-context'):
            for seed in (0, 19):
                rows=[]
                for oid, ty, values in (
                    (59001, 0x80000000, [100, 0]),
                    (59002, 0x80000001, [25+seed]),
                    (59003, 0x80000001, [25+seed]),
                    (59004, 0x80000004, [25+seed]),
                    (59005, 0x80000000, [100, 0]),
                    (59006, 0x80000001, [7]),
                    (59007, 0x80000002, [25+seed]),
                    (59008, 0x80000003, [9]),
                    (59015, 0x80000001, [25+seed]),
                ):
                    value=dict(type=ty, bytes=list(struct.pack('<'+'I'*len(values), *values)))
                    if oid==59005 and scenario not in ('wrong-ancestor','forged-context'): value=None
                    rows.append(dict(id=oid, value=value))
                with self.subTest(scenario=scenario,seed=seed):
                    self.assertEqual(len(frozen_prestate(rows,scenario,seed)), 9)
                    for oid, bad_type in ((59004,0x80000001),(59007,0x80000001),
                                          (59008,0x80000001),(59015,0x80000004)):
                        bad=copy.deepcopy(rows)
                        next(row for row in bad if row['id']==oid)['value']['type']=bad_type
                        with self.assertRaisesRegex(ValueError,'defining-member'):
                            frozen_prestate(bad,scenario,seed)
                    for missing in (59004,59005,59015):
                        with self.assertRaisesRegex(ValueError,'incomplete'):
                            frozen_prestate([r for r in rows if r['id']!=missing],scenario,seed)
                    with self.assertRaisesRegex(ValueError,'duplicate'):
                        frozen_prestate(rows+[rows[-1]],scenario,seed)
                    bad=copy.deepcopy(rows);bad[-1]['value']['bytes'][0]^=1
                    with self.assertRaisesRegex(ValueError,'unfrozen'):
                        frozen_prestate(bad,scenario,seed)

    def test_frozen_wire_and_fail_closed_spans(self):
        h=[1,0,2,0xffffffff,44,56,0,0,0,196,0]
        p=[1,0,2,0,1,0,0,0,0,0,100,2,132,2]
        data=struct.pack('<49I',*(h+p+sum(self.context['ancestors'],[])+sum(self.context['grants'],[])))
        self.assertEqual(call_context(data),self.context)
        with self.assertRaises(ValueError): call_context(data[:140])
        with self.assertRaises(ValueError): words(data,200,1)

    def test_large_call_facts_keep_logical_length_and_candidate_limits(self):
        # The current ABI permits 64 candidates; the old 1 KiB observer lost
        # rows after the first 28. The wire layout itself has not changed.
        length = 100 + 64 * 32
        h = [1,0,0,0xffffffff,44,56,0,0,0,length,0]
        p = [0]*12 + [100,64]
        data = struct.pack('<25I', *(h+p)) + bytes(64 * 32)
        self.assertEqual(len(call_context(data)['grants']), 64)
        with self.assertRaisesRegex(ValueError, 'header'):
            call_context(data[:-1])
        with self.assertRaisesRegex(ValueError, 'counts'):
            call_context(data, max_grants=63)

    def test_effect_history_uses_current_frame_and_grant_budgets(self):
        material = struct.pack('<12I', 48,48,48,0,0,0,0,0,48,0,0,0)
        total = 76 + len(material) + 65*20 + 49*32
        h = [3,0,0,0,44,32,0,0,0,total,0]
        p = [76,48,124,65,124+65*20,49,0,0]
        data = struct.pack('<19I', *(h+p)) + material + bytes(65*20 + 49*32)
        result = effect_context(data)
        self.assertEqual((len(result['frames']),len(result['grants'])), (65,49))
        with self.assertRaisesRegex(ValueError, 'header'):
            effect_context(data[:-4])
        with self.assertRaisesRegex(ValueError, 'counts'):
            effect_context(data, max_grants=48)

    def test_observation_budget_comes_from_sealed_build_abi(self):
        projection = {'formats':dict(suite_id=7,hook=8,ledger=11),
            'protocol.execution.max_active_slots':31,
            'protocol.execution.max_frame_history_rows':65,
            'protocol.materials.max_call_facts_bytes':32768,
            'protocol.materials.max_effect_facts_bytes':65536,
            'protocol.objects.grant_history_rows':256,
            'protocol.objects.max_typed_candidate_grants':64,
            'protocol.objects.max_pending_grants':64,
            'protocol.execution.max_loaded_members':64}
        self.assertEqual(observation_limits(projection)['grants'], 256)
        for field,value in [('protocol.objects.grant_history_rows',48),
                            ('protocol.materials.max_effect_facts_bytes',True)]:
            with self.assertRaisesRegex(ValueError, 'budget'):
                observation_limits(dict(projection, **{field:value}))
        projection['formats']['ledger'] = 10
        with self.assertRaisesRegex(ValueError, 'ABI'):
            observation_limits(projection)

    def test_native_candidate_uses_current_slots_and_staged_authority(self):
        limits=dict(slots=3,frames=5,grants=8,candidates=4,pending=4,members=3)
        tables={2:bytearray(b'\xff'*16),6:bytearray(52*8+4),10:bytearray(80),
                11:bytearray(16+24*3),12:bytearray(48*4+4),13:bytearray(4)}
        def put(tag,offset,*values):
            struct.pack_into('<'+'I'*len(values),tables[tag],offset,*values)
        put(2,4,0,1)
        put(10,0,0x31564553,1,80);put(10,64,0,0,0)
        put(11,0,int.from_bytes(b'CTT0','little'),1,2,0)
        put(11,16,0,0,0,0,0,0);put(11,40,2,0,0,1,0,1)
        put(6,0,0xffffffff,7,2,0,0,0,3,1,0,0xffffffff,0,0,3)
        put(6,52*8,1)
        root=native_call_context(tables,limits,{},(14,0,0),None)
        self.assertEqual(root['grants'],[[2,0,0xffffffff,7,3,2,0,0xffffffff]])
        put(10,64,1,2,0)
        put(12,0,0,7,0,0xffffffff,0,0,0,1,0,1,1,0xffffffff)
        put(12,48*4,1)
        child=native_call_context(tables,limits,{0:root},(9,1,2),0)
        self.assertEqual(child['ancestors'],[[0,0,0,0]])
        self.assertEqual(child['grants'],[[3,1,0,7,1,1,1,0xffffffff]])
        put(12,28,7)
        with self.assertRaisesRegex(ValueError,'widened rights'):
            native_call_context(tables,limits,{0:root},(9,1,2),0)
        put(12,28,1);put(13,0,2)
        with self.assertRaisesRegex(ValueError,'pinned caller'):
            native_call_context(tables,limits,{0:root},(9,1,2),0)
        put(13,0,0);put(2,8,2)
        with self.assertRaisesRegex(ValueError,'slot/frame'):
            native_call_context(tables,limits,{0:root},(9,1,2),0)

    def test_transaction_wire_keeps_exact_current_header_and_dependencies(self):
        raw=dict(sample=dict(mode=0,limit=5000000))
        names={'lending_market':{'artifact':100},'lending_market_peer':{'artifact':102},
               'liquidation_adapter':{'artifact':101}}
        self.assertEqual(transaction_wire(raw,names),bytes.fromhex(
            '5458504c0008' '000000000000267a' '000000000000002a' '00000000004c4b40'
            '01' '000000000000005a' '00000001' '0000000000000000'
            '01' '0000000000000064' '00000002' '0000000000000065' '0000000000000066'
            '0000001d' '6c656e64696e675f6d61726b6574006c69717569646174650000000000'
            '00000000'))

    def test_profile_denominator_cannot_drop_paper_seeds(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)
            (p/'request.json').write_text(json.dumps(dict(profile='paper',seeds=[0])))
            with self.assertRaisesRegex(ValueError,'seed denominator'): verify(p)

    def test_policy_counterexamples_and_order(self):
        c=self.context;n=self.names
        self.assertEqual(selected('all-bound',c,n),[92,93])
        self.assertEqual(selected('reverse-order',c,n),[93,92])
        self.assertTrue(policy(92,c,'callback',n));self.assertTrue(policy(93,c,'grant',n))
        for key,value in [('caller',1),('source',0),('ancestors',[[1,1,2,0]])]:
            altered=copy.deepcopy(c);altered[key]=value
            self.assertFalse(policy(92,altered,'callback',n))
        altered=copy.deepcopy(c);altered['grants'][1][4]=3
        self.assertFalse(policy(93,altered,'grant',n))
        self.assertTrue(policy(91,c,'reentry-entry',n))
        self.assertFalse(policy(91,c,'reentry-contract',n))
        self.assertFalse(policy(91,c,'reentry-domain',n))

    def test_effect_error_precedence_and_root_scope(self):
        context=dict(frame=0,scope=0,events=[],objects=[[0,2,0]])
        self.assertEqual(effect_error(context),0)
        context['objects']=[[3,2,0]]
        self.assertEqual(effect_error(context),83)
        context['events']=[[0,0,1]]*4
        self.assertEqual(effect_error(context),82)
        context['scope']=1
        with self.assertRaisesRegex(ValueError,'root scope'): effect_error(context)

    def test_typed_root_return_is_a_frozen_business_result(self):
        prefix='txplane-suite4-result-v1;returned='
        raw=dict(sample=dict(scenario='callback'),receipt=dict(status='Committed',trace=[prefix+'00a20000']))
        self.assertEqual(business_return(raw),[0,162,0,0])
        for value in ('ffffffff','00a200','00a2000000','-'):
            raw['receipt']['trace']=[prefix+value]
            with self.assertRaisesRegex(ValueError,'frozen scenario'): business_return(raw)
        for traces in ([],[prefix+'00a20000']*2):
            raw['receipt']['trace']=traces
            with self.assertRaisesRegex(ValueError,'missing/duplicate'): business_return(raw)
        raw['receipt'].update(status='Rejected',trace=[prefix+'00a20000'])
        with self.assertRaisesRegex(ValueError,'successful root result'): business_return(raw)
        raw['receipt']['trace']=[prefix+'-']
        self.assertIsNone(business_return(raw))

if __name__=='__main__': unittest.main()
