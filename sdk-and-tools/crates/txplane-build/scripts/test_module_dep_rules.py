"""Build-order regression tests; no contract compilation."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('rules', Path(__file__).with_name('gen_module_dep_rules.py'))
rules = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rules)


class DependencyRulesTests(unittest.TestCase):
    def test_shared_rust_python_fixtures(self):
        fixture = Path(__file__).resolve().parents[1] / 'tests/dependency_metadata_cases.toml'
        cases = rules.tomllib.loads(fixture.read_text())['case']
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'Cargo.toml'
            for case in cases:
                with self.subTest(name=case['name']):
                    path.write_text(case['manifest'])
                    if case.get('invalid', False):
                        with self.assertRaises(ValueError):
                            rules.parse_dependency_table(path)
                    else:
                        parsed = rules.parse_dependency_table(path)
                        self.assertEqual({key for key, value in parsed.items() if value == 'self'},
                                         set(case['expected_self']))

    def parse(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'Cargo.toml'
            path.write_text('[package]\nname="fixture"\nversion="0.1.0"\n' + text)
            return rules.parse_dependency_table(path)

    def test_subtable_and_quoted_keys_keep_internal_edge(self):
        self.assertEqual(self.parse('''
[package.metadata.txplane.dependencies."provider"]
address = "self"
module = "provider_export"
'''), {'provider': 'self'})

    def test_self_flag_aliases_and_integer_addresses(self):
        self.assertEqual(self.parse('''
[package.metadata.txplane.dependencies]
provider = {self = true}
other = {package = "self"}
external = 1
external_table = {addr = 2, publish = true}
'''), {'provider': 'self', 'other': 'self', 'external': '0x1', 'external_table': '0x2'})

    def test_toml_escape_is_decoded_before_classifying(self):
        self.assertEqual(self.parse('[package.metadata.txplane.dependencies]\nprovider="se\\u006cf"'),
                         {'provider': 'self'})

    def test_reject_duplicate_and_legacy_inline_metadata(self):
        for text in ('[package.metadata]\naddress_map={provider="self"}',
                     '[package.metadata.txplane.dependencies]\nprovider="self"\nprovider="0x1"'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.parse(text)

    def test_graph_preserves_subtable_edge_and_rejects_cycle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, dep in [('consumer', 'provider'), ('provider', 'consumer')]:
                (root / name).mkdir()
                (root / name / 'Cargo.toml').write_text(
                    f'[package]\nname="{name}"\n[package.metadata.txplane.dependencies.{dep}]\nself=true\n')
            graph = rules.load_self_dependencies(root, ['consumer', 'provider'])
            self.assertEqual(graph, {'consumer': ['provider'], 'provider': ['consumer']})
            with self.assertRaisesRegex(ValueError, 'cycle'):
                rules.ensure_acyclic(graph)


if __name__ == '__main__':
    unittest.main()
