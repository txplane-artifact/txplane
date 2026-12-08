"""Exercise formal scheduling and reference binding with native captures replaced by fixtures."""
from collections import Counter
from contextlib import ExitStack, nullcontext
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e06_paper_run as paper
import e06_r07_run as diagnostics
from e05_experiment import read, write


class DirectCohortTests(unittest.TestCase):
    def test_fresh_full_records_one_reference_and_one_profile_set_per_case(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp)
            build, out = root/'build', root/'full'
            write(build/'manifest.json', {})
            write(build/'source/source.json', {'base_commit':'fixture'})
            stack.enter_context(patch('e06_r07_build.check'))
            legacy_replay = stack.enter_context(patch.object(diagnostics, 'collect'))
            standalone = stack.enter_context(patch.object(diagnostics, 'capture_cell'))
            def capture_reference(build, directory, cell, cpu):
                write(directory/cell['id']/'request.json', {'case':cell['id']})
            captured = stack.enter_context(patch.object(diagnostics, 'capture_reference', side_effect=capture_reference))
            stack.enter_context(patch.object(diagnostics, 'verify_cell', return_value={'fixture':True}))
            stack.enter_context(patch.object(paper, 'seal_tools'))
            stack.enter_context(patch.object(paper, 'exclusive', return_value=nullcontext()))
            stack.enter_context(patch.object(paper, 'topology', return_value={}))
            stack.enter_context(patch.object(paper, 'snapshot', return_value={}))
            def inputs(build, directory, cell):
                return 'ordinary', 'fixture', read(directory/cell['id']/'request.json'), build/'symbols', build/'kernel'
            stack.enter_context(patch.object(paper, 'inputs', side_effect=inputs))
            stack.enter_context(patch.object(paper, 'build_map', return_value={}))
            profiles = stack.enter_context(patch.object(paper.profile, 'capture'))
            def capture_block(path, tools, proto, request, symbols, edges, cpu, mode):
                write(path/'clocks.json', [dict(tx=1, costs={}, service_ns=10, vm_interval_ns=[1,5])])
            blocks = stack.enter_context(patch.object(paper.profile, 'capture_mode', side_effect=capture_block))
            stack.enter_context(patch('intra_execution.measurement_plan', side_effect=lambda name, units, *a, **kw: units))
            stack.enter_context(patch('intra_execution.measure',
                side_effect=lambda units, callback, *a, **kw: [callback(i,u,2) for i,u in enumerate(units)]))
            with patch.object(paper, 'collect') as collect:
                paper.run(build, None, out, 2, 7)
                collect.assert_called_once_with(build, None, out)
            names = {c['id'] for c in paper.catalog()}
            self.assertEqual(len(names), 7)
            self.assertEqual([c.args[2]['id'] for c in captured.call_args_list], [c['id'] for c in paper.catalog()])
            self.assertEqual(Counter(c.args[0].parent.name for c in profiles.call_args_list), Counter({n:1 for n in names}))
            self.assertEqual(Counter((c.args[0].name,c.args[-1]) for c in blocks.call_args_list),
                             Counter({(n,'production'):7 for n in names}))
            legacy_replay.assert_not_called()
            standalone.assert_not_called()
            plan = read(out/'plan.json')
            self.assertEqual((plan['schema'],len(plan['captured'])), (paper.DIRECT_SCHEMA,7))
            write(out/'cases'/sorted(names)[0]/'verification.json', {'changed':True})
            with self.assertRaisesRegex(ValueError, 'reference inventory'):
                paper.collect(build, None, out)
            write(out/'plan.json', dict(plan, schema=paper.SCHEMA))
            with self.assertRaisesRegex(ValueError, 'requires its reference'):
                paper.collect(build, None, out)
