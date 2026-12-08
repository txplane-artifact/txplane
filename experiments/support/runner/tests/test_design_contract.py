"""New-contract negative controls; these are NOT real adapter mutation evidence."""
import contextlib
import copy
import importlib.util
import io
import json
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import re

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "experiments/support/runner"))
import real_evidence as e
import real_build
import real_batch
from result_layout import batch_directory


class DesignContractTests(unittest.TestCase):
    def test_e01_no_longer_depends_on_e02_bound_entry(self):
        p=ROOT/"experiments/workloads/w-transaction-v2/modules/exp_root/Cargo.toml"
        manifest=tomllib.loads(p.read_text())["package"]["metadata"]["txplane"]["contract_manifest"]
        self.assertFalse(manifest.get("bound_objects"))
        self.assertEqual([e["name"] for e in manifest["entries"]],["write", "write_owned"])
        self.assertTrue(all(slot["source"]=="sender_provided" for e in manifest["entries"] for slot in e["object_slots"]))

    def test_e01_reset_sources_follow_moved_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "paper"
            child = dict(case_id="E01-SUCCESS", contract="test", suite_id=7, seed=1,
                         iteration=2, kernel_sha256="k", bpa_sha256="b", plan_sha256="p")
            relative = "move-e01-success/raw/seed-1/result.json"
            sample = profile / relative
            sample.parent.mkdir(parents=True)
            sample.write_text(json.dumps(child))
            source = dict(case=child["case_id"], result=relative, sha256=e.file_digest(sample))
            raw = dict(child, case_id="E01-RESET", dependencies=[child], sources=[source], path_base="profile")
            moved = profile.rename(Path(directory) / "retrieved")
            with patch.dict("os.environ", {"TXPLANE_RUN_DIR":str(moved / "move-e01-reset")}):
                self.assertEqual(e.dependencies(raw, [child["case_id"]]), [child])
                (moved / "external").symlink_to(moved.parent)
                for reference in (str(sample), "../paper/result.json", "external/result.json"):
                    with self.subTest(reference=reference), self.assertRaises(ValueError):
                        e.profile_path(reference, raw)
                (moved / relative).write_text("{}")
                with self.assertRaisesRegex(ValueError, "dependency changed"):
                    e.dependencies(raw, [child["case_id"]])

    def test_saved_batch_preserves_dependency_order(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as fixtures:
            root=Path(directory)
            # This synthetic lifecycle owns temporary locks, including the
            # legacy checkout lock. Keep real acquisition/lease validation;
            # a paper coordinator may legitimately hold the host's locks.
            fixtures.enter_context(patch("performance_host.lock_paths", return_value=(
                root / "activity.lock", root / "legacy.lock")))
            cases=["E01-SUCCESS","E01-RESET"]
            batch=root/"E01/quick/batches/order"
            batch.mkdir(parents=True)
            index={"contract":"design-20260921","profile":"quick","experiment":"E01",
                   "selected_cases":cases,"required_cases":cases,"runs":{c:str(root/c) for c in cases},
                   "source":{},"real":{}}
            (batch/"batch.json").write_text(json.dumps(index,sort_keys=True))
            visited=[]
            def execute(run):
                if run.name=="E01-RESET":
                    self.assertEqual(visited,["E01-SUCCESS"])
                visited.append(run.name)
                return True
            def read(path):
                return json.loads(path.read_text()) if path.name=="batch.json" else {"state":"executed" if path.parent.name in visited else "prepared"}
            m=SimpleNamespace(require=e.require,ID=re.compile(r"[a-z]+"),RESULTS=root,
                              batch_path=lambda eid,profile,bid:batch_directory(root,eid,profile,bid),
                              registries=lambda:[{"id":"E01","case_configs":[{"id":c} for c in cases]}],
                              read=read,source_identity=lambda:{},locked=lambda _:contextlib.nullcontext(),execute=execute)
            args=SimpleNamespace(resume=False,skip_existing=False,run_id=None,target="E01",profile="quick",batch_id="order",action="run")
            with patch.object(real_batch,"check_artifacts"),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(real_batch.lifecycle(args,[],m),0)
            self.assertEqual(visited,cases)
            visited.clear()
            def interrupted(run):
                visited.append(run.name)
                return False
            m.execute=interrupted
            with patch.object(real_batch,"check_artifacts"),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(real_batch.lifecycle(args,[],m),2)
            self.assertEqual(visited,['E01-SUCCESS'])

    def test_build_reuse_never_ignores_production_or_workload_changes(self):
        files={"kernel/src/main.rs":"a","experiments/workloads/w-transaction-v2/guest.rs":"b",
               "experiments/support/transaction-driver/src/main.rs":"c","experiments/support/runner/real_build.py":"d",
               "experiments/e01-functional/oracle.py":"e","experiments/support/runner/build_storage.py":"f"}
        expected=real_build.compilation_inputs(files)
        self.assertEqual(set(expected), {'kernel/src/main.rs', 'experiments/workloads/w-transaction-v2/guest.rs',
                                         'experiments/support/transaction-driver/src/main.rs'})
        for name in expected:
            self.assertNotEqual(expected,real_build.compilation_inputs({**files,name:"changed"}))
        for name in files.keys() - expected.keys():
            self.assertEqual(expected,real_build.compilation_inputs({**files,name:"changed"}))

    def test_batch_cannot_pass_empty_truncated_or_duplicate_judgments(self):
        with tempfile.TemporaryDirectory() as directory:
            run=Path(directory);(run/'derived').mkdir();(run/'config').mkdir()
            def write(path,value):path.write_text(json.dumps(value))
            def read(path):return json.loads(path.read_text())
            def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
            write(run/'status.json',dict(state='verified'))
            write(run/'config/effective.json',dict(profile=dict(seeds=[0,1],warmup=0,repetitions=1)))
            write(run/'checksums.json',{})
            write(run/'batch.json',{})
            write(run/'derived/samples.json',dict(samples=[dict(seed=s,iteration=0,sample=str(s)) for s in (0,1)]))
            report=dict(raw_checksums_sha256=digest(run/'checksums.json'),samples_sha256=digest(run/'derived/samples.json'),
                        sample_inventory_complete=True,expected_samples=2,recorded_samples=2,
                        verdicts=[dict(sample=str(s),status='pass',requirements=[dict(id='checked',status='pass')]) for s in (0,1)])
            m=SimpleNamespace(integrity=lambda _:None,read=read,write=write,require=e.require,digest=digest)
            index=dict(required_cases=['E01-SUCCESS'],runs={'E01-SUCCESS':str(run)},batch_id='test',experiment='E01',profile='quick')
            def summarize(value):
                write(run/'derived/verification.json',value)
                with contextlib.redirect_stdout(io.StringIO()):return real_batch.summarize(run,index,m)
            self.assertTrue(summarize(report))
            for judgments in ([],report['verdicts'][:1],report['verdicts'][:1]*2,
                              [dict(v,requirements=[]) for v in report['verdicts']],
                              [dict(v,status='semantic-fail') for v in report['verdicts']]):
                with self.subTest(judgments=judgments):self.assertFalse(summarize(dict(report,verdicts=judgments)))

    def test_public_protocol_freezes_without_private_git_and_detects_changes(self):
        import shutil
        lock = e.read(ROOT/"experiments/manifests/design-source.json")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)/"public"
            for relative in ("experiments/manifests/design-source.json", *lock["inputs"].values()):
                (root/relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT/relative, root/relative)
            with patch.object(real_build.subprocess, "check_output", side_effect=AssertionError("unexpected subprocess")):
                dest = root.parent/"retained"
                self.assertEqual(real_build.design(root, dest), lock)
                self.assertEqual(e.read(dest/"source.json"), lock)
                name, relative = next(iter(lock["inputs"].items()))
                (root/relative).write_text("changed")
                self.assertEqual(e.file_digest(dest/name), lock["documents"][name])
                with self.assertRaisesRegex(ValueError, "public protocol input changed"):
                    real_build.design(root, root.parent/"second")
                self.assertFalse((root.parent/"second").exists())

    def test_all_nine_terminal_cases_present(self):
        plan=e.read(ROOT/"experiments/e01-functional/config/plan.json")
        self.assertEqual({v["case"] for v in plan["variants"]}, {"E01-"+s for s in ("SUCCESS","PANIC","HCALL-STATUS","USER-TRAP","OOG","KERNEL-FAULT","HOST-FAULT","HOST-RESOURCE")})
        self.assertEqual(len({v["id"] for v in plan["variants"]}),len(plan["variants"]))

    def test_zero_and_missing_cases_rejected(self):
        with self.assertRaises(ValueError):
            e.inventory({"variants":[]},{"case_id":"E01-SUCCESS","runs":[]})
        with self.assertRaises(ValueError):
            e.inventory({"variants":[{"id":"s","case":"E01-SUCCESS"}]},{"case_id":"E01-SUCCESS","runs":[]})

    def test_duplicate_inventory_rejected(self):
        with self.assertRaises(ValueError):
            e.inventory({"variants":[{"id":"s","case":"x"}]*2},{"case_id":"x","runs":[]})

    def test_gas_owner_version_and_error_differences_retained(self):
        for field,other in (("gas",2),("owner","contract:2"),("version",2),("error",2)):
            a={"gas":1,"owner":"account:1","version":1,"error":1}
            b={**a,field:other}
            self.assertEqual(e.differences(a,b)[0]["field"],"/"+field)
            self.assertNotEqual(e.digest(a),e.digest(b))

    def test_missing_requirement_is_failure(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result=e.report([{"id":"mutation","status":"not-run"}])
        self.assertEqual(result,1)
        self.assertEqual(json.loads(out.getvalue())["status"],"semantic-fail")

    def test_streamed_json_has_unchanged_canonical_bytes(self):
        spec=importlib.util.spec_from_file_location("runner_main",ROOT/"experiments/support/runner/main.py")
        m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"result.json"; value={"café":[3,{"x":True}],"a":None}
            m.write(path,value)
            self.assertEqual(path.read_bytes(),m.encoded(value))

    def test_global_case_selection_keeps_e08_batch_outcome(self):
        import e08_batch
        spec=importlib.util.spec_from_file_location("selected_e08_runner",ROOT/"experiments/support/runner/main.py")
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        with patch.dict(sys.modules,{spec.name:m}),contextlib.redirect_stdout(io.StringIO()):
            for code in (0,1):
                with patch.object(e08_batch,"lifecycle",return_value=code) as lifecycle, \
                     patch("storage.maintenance_lock",return_value=contextlib.nullcontext()):
                    self.assertEqual(m.cli(['--profile','quick','--case','E08-A','all','all']),code)
                    self.assertEqual(lifecycle.call_args.args[0].target,'E08')

    def test_fake_reset_is_rejected(self):
        x={"observations":{"vm":[{"kind":"Reclaimed","reset":{},"ids":[],"bits":[]}],"host":[]}}
        with self.assertRaises(ValueError):
            e.cleanup(x)
        x["observations"]["vm"][0]["reset"]={k:0 for k in e.RESET_FIELDS}
        x["observations"]["vm"][0]["reset"]["views"]=1
        with self.assertRaises(ValueError):
            e.cleanup(x)

    def test_reserved_failure_padding_rejected(self):
        x={"observations":{"failure_materials":[list(struct.pack("<8I",1,2,0,0,0,0,0,1))]}}
        with self.assertRaises(ValueError):
            e.failure(x)

    def test_wrong_fixed_failure_size_rejected(self):
        with self.assertRaises(ValueError):
            e.failure({"observations":{"failure_materials":[[0]*288]}})

    def test_no_partial_event_commit_on_failure(self):
        x={"before":{"objects":[],"bindings":[]},"after":{"objects":[],"bindings":[]},
           "receipt":{"changed":[],"created":[],"deleted":[],"events":[1]},"observations":{"effects":[]}}
        with self.assertRaises(ValueError):
            e.no_business_commit(x)

    def test_missing_terminal_not_normalized(self):
        with self.assertRaises(ValueError):
            e.terminal({"observations":{"termination":[]}})

    def test_missing_profile_control_rejected(self):
        with self.assertRaises(ValueError):
            e.execution_controls({"observations":{"input":{"suite":7}},"before":{}})

    def test_duplicate_replay_dependency_rejected(self):
        with self.assertRaises(ValueError):
            e.dependencies({"dependencies":[{"case_id":"E01-SUCCESS"}]*2}, {"E01-SUCCESS","E01-PANIC"})

    def test_root_result_observation_required_and_not_fabricated(self):
        x={"receipt":{"status":"Committed","trace":[]}}
        with self.assertRaises(ValueError):
            e.returned(x)
        x["receipt"]["trace"]=["txplane-suite4-result-v1;returned=2a000000"]
        self.assertEqual(e.returned(x),[42,0,0,0])
        x["receipt"]["status"]="Rejected(VmExecutionFailed)"
        with self.assertRaises(ValueError):
            e.returned(x)

    def test_not_comparable_is_never_a_pass(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(e.report([{"id":"controls","status":"not-comparable"}]),1)

    def test_fault_meter_does_not_create_business_fee(self):
        x={"limit":100,"observations":{
            "termination":[{"class":"HostFault","gas_left":90,"transaction":1}],
            "meters":[{"transaction":1,"instructions":[10,0,0],"hcalls":[]}],"vm":[]},
            "receipt":{"transaction":1,"status":"Rejected(VmExecutionFailed)","gas":0,"fee":None},
            "before":{"gas":{"balance":100}},"after":{"gas":{"balance":100}}}
        self.assertEqual(e.meter(x)["actual_gas"],10)
        x["receipt"]["gas"]=10
        with self.assertRaises(ValueError):
            e.meter(x)
        x["receipt"]["gas"]=0
        x["after"]["gas"]["balance"]=90
        with self.assertRaises(ValueError):
            e.meter(x)

    def test_user_failure_receipt_mapping_keeps_traps_metered(self):
        # 10 instructions + ABORT 256 + failure header 1, no message.
        spent=267
        x=dict(limit=1000,before=dict(gas=dict(id=90,owner=42,balance=1000,version=0)),
               after=dict(gas=dict(id=90,owner=42,balance=1000-spent,version=1)),
               receipt=dict(transaction=1,status='Rejected(InvalidEffect)',gas=spent,
                            fee=dict(object=90,gas=spent,amount=spent),failure=dict(kind=1,message=[])),
               observations=dict(termination=[dict(transaction=1,**{'class':'UserError'},gas_left=1000-spent)],
                                 meters=[dict(transaction=1,instructions=[10,0,0],hcalls=[[0x84000002,0,0,True]])],
                                 vm=[dict(kind='HcallCharge',call=0x84000002,a0=0,a1=0,status=1,gas_left=990)]))
        for kind,status in ((1,'InvalidEffect'),(2,'VmExecutionFailed'),(3,'InvalidEffect')):
            x['receipt'].update(status=f'Rejected({status})',failure=dict(kind=kind,message=[]))
            with self.subTest(kind=kind):self.assertEqual(e.meter(x)['actual_gas'],spent)
            x['receipt']['status']='Rejected(ResourceExhausted)'
            with self.assertRaisesRegex(ValueError,'terminal/receipt'):e.meter(x)

    def test_completed_stage_prices_actual_object_material_bytes(self):
        spent=10+256+1+4+32+4
        before_objects=[dict(id=i+101,value=dict(bytes=[0]*16)) for i in range(2)]
        x=dict(limit=1000,before=dict(gas=dict(id=90,owner=42,balance=1000,version=0),objects=before_objects),
               after=dict(gas=dict(id=90,owner=42,balance=1000-spent,version=1)),
               receipt=dict(transaction=1,status='Committed',gas=spent,
                            fee=dict(object=90,gas=spent,amount=spent),
                            events=[dict(topics=[],payload=[1,2,3,4])]),
               observations=dict(termination=[dict(transaction=1,**{'class':'Completed'},gas_left=1000-spent)],
                                 meters=[dict(transaction=1,instructions=[10,0,0],hcalls=[[0x84000001,0,0,True]])],
                                 vm=[dict(kind='HcallCharge',call=0x84000001,a0=0,a1=0,status=1,gas_left=990),
                                     dict(kind='EffectStageWrites',ids=[0,1],bits=[True,False])],
                                 input=dict(objects=[dict(id=i+101,length=16) for i in range(2)]),
                                 effects=[dict(objects=[dict(id=0,length=16,data=[0]*16)])]))
        self.assertEqual(e.meter(x)['actual_gas'],spent)
        missing=copy.deepcopy(x)
        missing['observations']['vm']=missing['observations']['vm'][:1]
        with self.assertRaisesRegex(ValueError,'object bitmap'):
            e.meter(missing)
        empty=copy.deepcopy(missing)
        empty_spent=spent-32
        empty['before']['objects']=[]
        empty['after']['gas']['balance']=1000-empty_spent
        empty['receipt']['gas']=empty_spent
        empty['receipt']['fee'].update(gas=empty_spent,amount=empty_spent)
        empty['observations']['termination'][0]['gas_left']=1000-empty_spent
        empty['observations']['input']['objects']=[]
        empty['observations']['effects'][0]['objects']=[]
        self.assertEqual(e.meter(empty)['actual_gas'],empty_spent)
        for unexpected in ('bitmap','material'):
            bad=copy.deepcopy(empty)
            if unexpected=='bitmap':
                bad['observations']['vm'].append(dict(kind='EffectStageWrites',ids=[],bits=[]))
            else:
                bad['observations']['effects'][0]['objects']=[dict(id=0,length=0,data=[])]
            with self.subTest(unexpected=unexpected),self.assertRaisesRegex(ValueError,'zero-object STAGE'):
                e.meter(bad)
        x['observations']['effects'][0]['objects'][0]['length']=15
        with self.assertRaisesRegex(ValueError,'copy length'):
            e.meter(x)


class E01OracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec=importlib.util.spec_from_file_location("e01_reviewed_oracle",ROOT/"experiments/e01-functional/oracle.py")
        cls.oracle=importlib.util.module_from_spec(spec);spec.loader.exec_module(cls.oracle)

    def success_record(self):
        before=dict(objects=[dict(id=101,value=dict(owner="account:42",version=0,type=0x80000000,bytes=[7]+[0]*15))],bindings=[],gas={})
        after=copy.deepcopy(before);after['objects'][0]['value'].update(version=1,bytes=[34]+[0]*15)
        events=[dict(type=t,payload=[v,0,0,0],topics=list(b'experiment-v2'),frame=f,contract=f)
                for t,v,f in ((1,7,0),(1,17,1),(2,0,1),(3,0,0))]
        return dict(before=before,after=after,receipt=dict(transaction=10,status='Committed',changed=[101],created=[],deleted=[],failure=None,
                    events=events,trace=['txplane-suite4-result-v1;returned=00000000'],gas=1,fee={}),
                    observations=dict(input=dict(contracts=[dict(artifact=100)]),termination=[dict(transaction=10,**{'class':'Completed'})],
                        effects=[dict(trace_level=1,objects=[dict(id=0,operation='Update',type=0x80000000,length=16,data=[34]+[0]*15,ownership=None,writes=[])])],
                        security=[[0]*80],vm=[dict(kind='EffectStageWrites',bits=[True]),
                            dict(kind='KernelCheckpoint',call=106,sequence=1,mode='Kernel',pc=0x100,transaction=10),
                            dict(kind='KernelCheckpoint',call=107,sequence=2,mode='Kernel',pc=0x200,transaction=10),
                            dict(kind='HcallCharge',call=0x84000001,sequence=3,status=1)],
                        host=[dict(kind=k,sequence=i+4) for i,k in enumerate(('LedgerStage','CleanupBegin','LedgerReclaimFinish','CleanupFinish','ChainCommitBegin','ChainCommitFinish'))]))

    def test_clean_kernel_check_stage_order_rejects_missing_duplicate_and_reordered_evidence(self):
        sample=self.success_record();self.oracle.success(sample)
        for mutation in ('missing-check','missing-success','duplicate-check','wrong-mode',
                         'failed-stage','duplicate-stage','check-after-success','stage-before-check','publish-before-stage'):
            broken=copy.deepcopy(sample);vm=broken['observations']['vm']
            if mutation=='missing-check':del vm[1]
            elif mutation=='missing-success':del vm[2]
            elif mutation=='duplicate-check':vm.append(copy.deepcopy(vm[1]))
            elif mutation=='wrong-mode':vm[1]['mode']='User'
            elif mutation=='failed-stage':vm[3]['status']=0
            elif mutation=='duplicate-stage':vm.append(copy.deepcopy(vm[3]))
            elif mutation=='check-after-success':vm[1]['sequence']=2
            elif mutation=='stage-before-check':vm[3]['sequence']=1
            else:broken['observations']['host'][0]['sequence']=3
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):self.oracle.success(broken)

    def test_check_checkpoint_identity_comes_from_frozen_elf_symbols(self):
        symbols=('00000100 00000010 t minikernel::hook::dispatch_tx_effect_seal\n'
                 '00000200 00000020 t minikernel::grant::stamp_authority_to_metadata_page\n')
        expected=e.effect_checkpoints(symbols)
        row=dict(deployment=dict(checkpoints=expected),execution=self.success_record())
        e.bind_effect_checkpoints(row,expected)
        for field,value in (('pc',0x104),('mode','User'),('transaction',11)):
            broken=copy.deepcopy(row);broken['execution']['observations']['vm'][1][field]=value
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'frozen Kernel'):
                e.bind_effect_checkpoints(broken,expected)
        broken=copy.deepcopy(row);broken['deployment']['checkpoints'][0]['address']+=4
        with self.assertRaisesRegex(ValueError,'source identity'):e.bind_effect_checkpoints(broken,expected)
        for invalid in ('',symbols+symbols.splitlines()[0],symbols.replace('00000010','00000000')):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):e.effect_checkpoints(invalid)

    def test_same_layout_canonical_preserves_write_provenance(self):
        sample=self.success_record()
        sample['observations']['effects'][0]['objects'][0]['writes']=[dict(grant=0,frame=0),dict(grant=1,frame=1)]
        baseline=e.canonical(sample)
        self.assertEqual(baseline,e.canonical(copy.deepcopy(sample)))
        for mutation in ('grant','frame','remove','reorder'):
            broken=copy.deepcopy(sample);writes=broken['observations']['effects'][0]['objects'][0]['writes']
            if mutation in ('grant','frame'):writes[0][mutation]=99
            elif mutation=='remove':writes.pop()
            else:writes.reverse()
            changed=e.canonical(broken)
            with self.subTest(mutation=mutation):
                self.assertNotEqual(baseline,changed)
                self.assertNotEqual(e.digest(baseline),e.digest(changed))
                self.assertTrue(any('/writes' in d['field'] for d in e.differences(baseline,changed)))

    def test_success_checks_receipt_and_complete_staged_effects(self):
        sample=self.success_record();self.oracle.success(sample)
        for key,value in (('changed',[]),('created',[102]),('deleted',[101]),('failure',{'code':1})):
            broken=copy.deepcopy(sample);broken['receipt'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.oracle.success(broken)
        for key,value in (('id',1),('type',9),('ownership',{'recipient':42}),('length',17),('operation','Create')):
            broken=copy.deepcopy(sample);broken['observations']['effects'][0]['objects'][0][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.oracle.success(broken)
        broken=copy.deepcopy(sample);broken['observations']['effects'][0]['objects'].append(dict(id=2,operation='Delete'))
        with self.assertRaises(ValueError):self.oracle.success(broken)
        broken=copy.deepcopy(sample);broken['after']['objects'].append(dict(id=102,value=None))
        with self.assertRaises(ValueError):self.oracle.success(broken)

    def test_instruction_oog_cannot_substitute_hcall_oog_or_a_different_budget(self):
        row=dict(variant=dict(entry='write',op=8,budget='fixed',terminal='OutOfGas'),calibration=None,
                 execution=dict(entry='write',op=8,limit=8000000,observations=dict(meters=[dict(instruction_failed=True,failed_instruction=19,hcalls=[])])))
        self.oracle.trigger(row)
        broken=copy.deepcopy(row);broken['execution']['limit']=1
        with self.assertRaises(ValueError):self.oracle.trigger(broken)
        broken=copy.deepcopy(row);broken['execution']['observations']['meters'][0].update(instruction_failed=False,failed_instruction=None,hcalls=[[0x82000001,0,1,False]])
        with self.assertRaises(ValueError):self.oracle.trigger(broken)

    def test_panic_verification_checks_kind_source_and_absent_return(self):
        before=dict(objects=[dict(id=101,value=dict(owner='account:42',version=0,type=0x80000000,bytes=[7]+[0]*15))],
                    bindings=[],gas=dict(id=90,owner=42,balance=1000000000,version=0))
        failure=dict(kind=1,code=101,frame=0,contract=0,message=list(b'experiment-v2'))
        execution=dict(before=before,after=before,
            receipt=dict(transaction=10,status='Rejected(InvalidEffect)',failure=failure,trace=[],changed=[],created=[],deleted=[],events=[]),
            observations=dict(termination=[dict(transaction=10,**{'class':'UserError'})],effects=[]))
        row=dict(variant=dict(terminal='UserError',case='E01-PANIC',op=1,length=16),execution=execution,
                 deployment=dict(input_type_binding=dict(defining_contract=100,local_type_id=61447,deployed_type_id=0x80000000)),
                 followup=dict(before=before,observations=dict(host=[dict(kind='EngineReused')])),
                 cold=dict(before=before,observations=dict(host=[])))
        with contextlib.ExitStack() as stack:
            for name in ('trigger','meter','cleanup','success','canonical'):
                stack.enter_context(patch.object(self.oracle,name,return_value={}))
            stack.enter_context(patch.object(self.oracle,'failure',return_value=failure))
            self.oracle.verify_row(row)
            for field,value in (('kind',2),('frame',1),('contract',1)):
                previous=failure[field];failure[field]=value
                with self.subTest(field=field),self.assertRaisesRegex(ValueError,'panic kind/source'):
                    self.oracle.verify_row(row)
                failure[field]=previous
            execution['receipt']['trace']=['txplane-suite4-result-v1;returned=00000000']
            with self.assertRaisesRegex(ValueError,'failure retained'):self.oracle.verify_row(row)

    def test_upstream_e08_compatibility_inputs_survive_e01_rebuild(self):
        for path in (ROOT/'experiments/e08-consistency/cases').glob('*/case.toml'):
            config=tomllib.loads(path.read_text())
            for name in config.get('inputs',[]):self.assertTrue((ROOT/name).is_file(),name)
        self.assertTrue((ROOT/'experiments/support/runner/e01_oracle.py').is_file())
        self.assertTrue((ROOT/'experiments/workloads/w-smoke-v1/guest.rs').is_file())


if __name__=="__main__":
    unittest.main()
