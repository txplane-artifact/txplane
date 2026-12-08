"""Unresolved targets must survive graph construction; ambiguity is not uniqueness."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from control_path import build_mir, callgraph, check_compilation, checked_mir_units, compiler_graph, dynamic_boundary, mir_artifact, mir_call_target, parse_mir, reviewed_dispatch, UNITS


class ImplementationGraphTests(unittest.TestCase):
    def test_reviewed_dispatch_binds_sources_implementations_and_rejects_other_calls(self):
        vm = 'vm/riscv32_vm/src/core/workload_stage.rs'
        host = 'chain/txplane-chain/src/chain/host_backend.rs'
        stages = 'chain/txplane-chain/src/workload_stages.rs'
        parallel = 'chain/txplane-chain/src/chain/parallel_ledger.rs'
        definitions = [(vm,'ExecutionPhase','emit',''), (vm,'ExecutionPhase as Drop','drop',''),
                       (vm,'','span','::{closure#0}'), (vm,'Guard as Drop','drop',''),
                       (stages,'Session','with_capacity','')]
        definitions += [(stages,'',name,'') for name in ('enter','leave','execution_phase','execution_context')]
        definitions += [(host,"TransactionHost < '_ >",name,'') for name in ('get_artifact','get_object')]
        definitions += [(file,scope,name,'') for file,scope in
                        ((host,'MemoryLedger as LedgerRead'),
                         (parallel,'ExecutionReadView as super :: host_backend :: LedgerRead'))
                        for name in ('artifact','object')]
        ast, units = {}, {u:[] for u in UNITS}
        for index,(file,scope,name,suffix) in enumerate(definitions):
            line=index*10+10
            ast.setdefault(file,dict(file=file,functions=[]))['functions'].append(
                dict(scope=scope,name=name,line=line+1,end_line=line+3))
            identity=(Path(file).stem+f'::<impl at {file}:{line}:1: {line}:20>::'+name if scope
                      else Path(file).stem+'::'+name)+suffix
            units['vm' if file==vm else 'chain'].append(dict(name=identity,body_sha256='a'*64,calls=[]))
        ast=list(ast.values())
        reviewed=reviewed_dispatch(ast,units)
        for boundary, registration in reviewed.items():
            for row in registration['callers']:
                target=('copy _8' if boundary=='workload-observer-callback' else
                        '<dyn LedgerRead as LedgerRead>::'+row['name'][4:])
                self.assertEqual(dynamic_boundary(row['unit'],row['mir_function'],target,reviewed),boundary)
                self.assertIsNone(dynamic_boundary(row['unit'],row['mir_function']+'::unexpected',target,reviewed))
                self.assertIsNone(dynamic_boundary(row['unit'],row['mir_function'],target))
        caller=reviewed['package-authorized-ledger-read']['callers'][0]
        self.assertIsNone(dynamic_boundary('chain',caller['mir_function'],
                                          '<dyn LedgerRead as LedgerRead>::write',reviewed))
        wrong=deepcopy(ast)
        wrong[1]['functions'].append(dict(scope='OtherLedger as LedgerRead',name='object',line=999,end_line=1000))
        with self.assertRaisesRegex(ValueError,'unreviewed LedgerRead'):
            reviewed_dispatch(wrong,units)
        wrong=deepcopy(units)
        wrong['vm']=[row for row in wrong['vm'] if not row['name'].endswith('::emit')]
        with self.assertRaisesRegex(ValueError,'lacks exact MIR body'):
            reviewed_dispatch(ast,wrong)

    def test_dynamic_targets_macros_and_ambiguous_methods_are_retained(self):
        def function(name, line, calls=(), macros=(), scope=''):
            return dict(name=name,line=line,end_line=line+1,calls=list(calls),macros=list(macros),scope=scope)
        rows=[dict(file='gate.rs',item_macros=[],functions=[function('root',1,[
            dict(kind='method',target='stage',line=1,receiver='sink'),
            dict(kind='call',target='(handler)',line=1)],
            [dict(name='invoke',tokens='f()',line=1)])]),
            dict(file='ledger.rs',item_macros=[dict(name='include',tokens='"handlers.rs"',line=1)],functions=[
                function('stage',2,scope='Ledger'),function('stage',4,scope='OtherLedger')])]
        result=callgraph(rows,[('gate.rs','root')])
        self.assertEqual(len(result['nodes']),3)
        self.assertEqual(len(next(e for e in result['edges'] if e['site']['target']=='stage')['targets']),2)
        self.assertEqual(len(result['unresolved']),3)
        changed=deepcopy(rows)
        changed[0]['functions'][0]['calls'].append(dict(kind='call',target='new_native_entry',line=2))
        self.assertEqual(len(callgraph(changed,[('gate.rs','root')])['unresolved']),4)
        with self.assertRaisesRegex(ValueError,'missing implementation root'):
            callgraph(rows,[('gate.rs','missing')])

    def test_mir_direct_calls_are_compiler_resolved_and_indirect_calls_fail_closed(self):
        line = "        _0 = module::target::<fn(u32)>(move _1) -> [return: bb1, unwind continue];"
        self.assertEqual(mir_call_target(line), "module::target::<fn(u32)>")
        unit = parse_mir("""fn root(_1: u32) -> u32 {
    bb0: {
        _0 = module::target::<fn(u32)>(move _1) -> [return: bb1, unwind continue];
    }
}
""", "vm")
        units = {name:list(unit) for name in ("kernel", "vm", "chain", "abi")}
        graph = compiler_graph(units)
        self.assertEqual(graph["unresolved"], [])
        changed = {name:[dict(row) for row in rows] for name,rows in units.items()}
        changed["vm"][0] = dict(changed["vm"][0], calls=["copy _99"])
        self.assertEqual(compiler_graph(changed)["unresolved"][0]["target"], "copy _99")

    def test_sealed_mir_is_reparsed_even_when_record_hash_is_resealed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'mir').mkdir()
            record = {'mir_units': {}}
            for unit in UNITS:
                path = root/'mir'/(unit+'.mir')
                raw = b'fn root() -> () {\n    bb0: {\n    }\n}\n'
                path.write_bytes(raw)
                record['mir_units'][unit] = dict(path='mir/'+unit+'.mir',
                    sha256=hashlib.sha256(raw).hexdigest(),
                    functions=parse_mir(raw.decode(), unit))
            self.assertEqual(set(checked_mir_units(record, root)), set(UNITS))
            changed = root/'mir/vm.mir'
            raw = changed.read_bytes() + b'fn hidden() -> () {\n    bb0: {\n    }\n}\n'
            changed.write_bytes(raw)
            record['mir_units']['vm']['sha256'] = hashlib.sha256(raw).hexdigest()
            with self.assertRaisesRegex(ValueError, 'MIR function inventory differs'):
                checked_mir_units(record, root)

    def test_mir_selection_rejects_ambiguous_old_cache_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'riscv32_vm-old.mir').write_text('old')
            (root/'riscv32_vm-current.mir').write_text('current')
            with self.assertRaisesRegex(ValueError, 'missing or ambiguous MIR'):
                mir_artifact(root, 'riscv32_vm')

    def test_mir_build_seals_only_fresh_batch_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root/'source';source.mkdir()
            output = root/'batch';output.mkdir()
            old = root/'experiments/results/compiler-cache/e04-path-mir/vm'
            old.mkdir(parents=True)
            (old/'riscv32_vm-old.mir').write_text('stale larger MIR')

            def fake_build(command, cwd, environment, log):
                self.assertEqual(environment['TXPLANE_CONFIG_SOURCE_ROOT'], str(source.resolve()))
                if Path(cwd).name == 'kernel':
                    paths = command[command.index('--config')+1]
                    self.assertIn('/common/txplane_abi', paths)
                    self.assertIn('/common/txplane_coin', paths)
                if '--target-dir' in command:
                    target = Path(command[command.index('--target-dir')+1])
                elif 'CARGO_TARGET_DIR' in environment:
                    target = Path(environment['CARGO_TARGET_DIR'])
                else:
                    return
                stem = {'vm':'riscv32_vm','chain':'txplane_chain',
                        'abi':'txplane_abi','kernel':'minikernel'}[target.name]
                destination = target/'release/deps'/(stem+'-fresh.mir')
                destination.parent.mkdir(parents=True)
                destination.write_text('fresh '+stem)

            with patch('control_path.coordination_root', return_value=root), \
                 patch('control_path.run_logged', side_effect=fake_build):
                paths = build_mir(source, output)
            self.assertEqual(set(paths), set(UNITS))
            self.assertEqual(paths['vm'].read_text(), 'fresh riscv32_vm')
            self.assertTrue(all(path.is_relative_to(output/'mir') for path in paths.values()))
            compilation = json.loads((output/'compilation.json').read_text())
            self.assertIs(check_compilation(compilation), compilation)
            for unit in UNITS:
                changed = deepcopy(compilation)
                command = changed['commands'][unit]
                command[command.index('--features')+1] = 'stable-v1'
                with self.subTest(unit=unit), self.assertRaisesRegex(ValueError, 'MIR feature'):
                    check_compilation(changed)


if __name__=='__main__': unittest.main()
