"""G2 evidence admission retains include dependencies and rejects mismatched witnesses."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from build_storage import source_layout
from compile_policy import metadata
from e07_g2_causal import sha
from e07_g2_isolated_build import input_names, legacy_input_names
from e08_g2_upstream import host_inputs


class CompilerClosure(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        content = {'chain/Cargo.toml': '[package]\nname="sample"\nversion="0.0.0"\n',
            'chain/lib.rs': 'include!("../experiments/extra.rs");\n',
            'experiments/extra.rs': 'const X: &str = include_str!("payload.md");\n',
            'experiments/payload.md': 'compiler data', 'README.md': 'unrelated'}
        for name, text in content.items():
            path = self.root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        files = {n:sha(self.root/n) for n in content}
        self.source = dict(files=files, layout=source_layout(self.root, files))
        self.inputs = {n:files[n] for n in input_names(files, root=self.root)}

    def test_original_empty_policy_recovers_exact_transitive_closure(self):
        record = dict(inputs=self.inputs, compiler_input_policy=metadata(self.inputs,self.inputs))
        self.assertEqual(host_inputs(self.source,record,root=self.root),self.inputs)
        self.assertIn('experiments/payload.md',self.inputs)
        self.assertNotIn('README.md',self.inputs)

    def test_future_metadata_records_external_population_dependencies(self):
        policy = metadata(self.inputs,{n:self.inputs[n] for n in legacy_input_names(self.inputs)})
        self.assertEqual(policy['included'],['experiments/extra.rs','experiments/payload.md'])
        self.assertEqual(host_inputs(self.source,dict(compiler_input_policy=policy),root=self.root),self.inputs)

    def test_modified_transitive_source_does_not_authorize_reuse(self):
        (self.root/'experiments/extra.rs').write_text('// removed dependency')
        with self.assertRaisesRegex(ValueError,'source witness differs'):
            host_inputs(self.source,dict(compiler_input_policy=metadata(self.inputs,self.inputs)),root=self.root)

    def test_missing_transitive_source_does_not_authorize_reuse(self):
        (self.root/'experiments/extra.rs').unlink()
        with self.assertRaisesRegex(ValueError,'source witness differs'):
            host_inputs(self.source,dict(compiler_input_policy=metadata(self.inputs,self.inputs)),root=self.root)

    def test_omitted_dependency_is_visible_in_expected_inputs(self):
        record = dict(inputs={n:h for n,h in self.inputs.items() if n!='experiments/extra.rs'},
                      compiler_input_policy=metadata(self.inputs,self.inputs))
        self.assertNotEqual(record['inputs'],host_inputs(self.source,record,root=self.root))


if __name__ == '__main__':
    unittest.main()
