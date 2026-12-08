"""Standalone census regressions; not imported by any experiment runner."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('r13_production', TOOL.parent/'runner/r13_production.py')
r13 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(r13)


class ProductionSource(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix='r13-parser-tests-')
        cls.binary = Path(os.environ['R13_TEST_PARSER']) if 'R13_TEST_PARSER' in os.environ else r13.build_parser(TOOL, Path(cls.build.name))
        cls.parser = r13.Parser(cls.binary)

    @classmethod
    def tearDownClass(cls):
        cls.parser.close()
        cls.build.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='r13-source-test-')
        self.addCleanup(self.temporary.cleanup)
        self.tree = Path(self.temporary.name)

    def put(self, name, text):
        file = self.tree/name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        return file

    def profiles(self, features=()):
        return dict(targets={'host': ['target_os=linux']},
            contexts={'production': dict(target='host', roots=[dict(manifest='Cargo.toml', features=list(features))])},
            generated_includes={}, wide_rustfmt=r13.read_json(TOOL/'profiles.json')['wide_rustfmt'])

    def package(self, extra=''):
        self.put('Cargo.toml', '[package]\nname="fixture"\nversion="0.1.0"\n' + extra)

    def test_disabled_tests_and_features_never_require_their_modules(self):
        self.package('[features]\ndefault=[]\nobserve=[]\n')
        self.put('src/lib.rs', '#[cfg(test)] mod absent_tests;\n#[cfg(feature="observe")] mod absent_probe;\npub fn business() {}\n')
        masks, audit = r13.collect(self.tree, self.profiles(), self.parser)
        self.assertEqual(set(masks['production']), {'src/lib.rs'})
        self.assertNotIn(b'absent_tests', masks['production']['src/lib.rs'])
        self.assertEqual(len(audit['removed_ranges']), 2)

    def test_physical_sloc_measures_only_the_selected_rust(self):
        self.package('[lib]\npath="kernel/src/lib.rs"\n')
        self.put('kernel/src/lib.rs', '''//! module documentation
#[cfg(test)]
fn test_only() {
    unsafe { hidden() }
}
/* outer
   /* inner */
   still a comment */
pub const TEXT: &str = r#"
// literal
/* literal */

"#;
pub fn f() { unsafe { live() } } // comment
''')
        profiles = dict(self.profiles(), tables={'combined': ['production']})
        with tempfile.TemporaryDirectory() as work:
            result = r13.calculate(self.tree, profiles, self.parser, None, Path(work))
        self.assertEqual([(r['path'], r['source_code'], r['code'], r['unsafe']) for r in result['files']],
                         [('kernel/src/lib.rs', 5, 7, 1)])
        self.assertEqual(result['components'][0]['code'], 7)
        self.assertEqual(result['unsafe_sites'][0]['line'], 14)

    def test_wide_layout_uses_original_scope_and_ignores_committed_width(self):
        self.package('edition.workspace=true\n[workspace]\n[workspace.package]\nedition="2021"\n'
                     '[lib]\npath="kernel/src/lib.rs"\n')
        self.put('kernel/rustfmt.toml', 'max_width=35\n')
        prefix = '#[cfg(test)] mod missing_test;\n'
        # 'gen' as an identifier requires the crate's 2021 parsing edition.
        narrow = 'fn gen(\n    value: u32,\n) -> u32 {\n    value\n}\n'
        single = 'fn gen(value: u32) -> u32 { value }\n'
        files = []
        for layout in (narrow, single):
            source = self.put('kernel/src/lib.rs', prefix + layout)
            with tempfile.TemporaryDirectory() as work:
                profiles = dict(self.profiles(), tables={'combined': ['production']})
                result = r13.calculate(self.tree, profiles, self.parser, None, Path(work))
            self.assertEqual(source.read_text(), prefix + layout)
            self.assertEqual([row['path'] for row in result['files']], ['kernel/src/lib.rs'])
            files.append(result['files'][0])
        self.assertEqual([row['source_code'] for row in files], [5, 1])
        self.assertEqual([row['code'] for row in files], [3, 3])
        self.assertEqual(files[0]['wide_selected_sha256'], files[1]['wide_selected_sha256'])

    def test_cfg_attr_selects_off_implementation_and_nested_include(self):
        self.package('[features]\nobserve=[]\n')
        self.put('src/lib.rs', '#[cfg_attr(not(feature="observe"),path="off.rs")] mod observer;\nmod nested { include!("inline.rs"); }')
        self.put('src/off.rs', 'pub fn end() {}')
        self.put('src/observer.rs', 'unsafe fn diagnostic() {}')
        self.put('src/inline.rs', 'pub fn inline_business() {}')
        masks, _ = r13.collect(self.tree, self.profiles(), self.parser)
        self.assertEqual(set(masks['production']), {'src/lib.rs', 'src/off.rs', 'src/inline.rs'})

    def test_workspace_defaults_forwarding_and_dev_dependencies(self):
        self.put('Cargo.toml', '''[workspace]
members=["main","dep"]
[workspace.dependencies]
dep={path="dep",default-features=false}
''')
        self.put('main/Cargo.toml', '''[package]
name="main"
version="0.1.0"
[dependencies]
dep={workspace=true}
[dev-dependencies]
missing={path="missing"}
[build-dependencies]
also_missing={path="missing"}
[features]
prod=["dep/active"]
''')
        self.put('main/src/lib.rs', 'fn main() {}')
        self.put('dep/Cargo.toml', '''[package]
name="dep"
version="0.1.0"
[features]
default=["diagnostic"]
diagnostic=[]
active=[]
''')
        self.put('dep/src/lib.rs', 'fn dep() {}')
        resolver = r13.CargoSources(self.tree, self.parser, {'target_os=linux'})
        units, _ = resolver.resolve([dict(manifest='main/Cargo.toml', features=['prod'])])
        dep = next(u for u in units if u['package'] == 'dep')
        self.assertEqual(dep['features'], ['active'])
        self.assertEqual(len(units), 2)

    def test_weak_optional_feature_does_not_activate_dependency(self):
        self.package('''[dependencies]
missing={path="missing",optional=true}
[features]
weak=["missing?/child"]
''')
        self.put('src/lib.rs', 'fn f(){}')
        units, _ = r13.CargoSources(self.tree, self.parser, set()).resolve([dict(manifest='Cargo.toml', features=['weak'])])
        self.assertEqual(len(units), 1)

    def test_unknown_feature_and_unregistered_generated_include_fail(self):
        self.package()
        self.put('src/lib.rs', 'include!(concat!(env!("OUT_DIR"), "/unknown.rs"));')
        with self.assertRaisesRegex(ValueError, 'unknown Cargo feature'):
            r13.collect(self.tree, self.profiles(['typo']), self.parser)
        with self.assertRaisesRegex(ValueError, 'unregistered generated include'):
            r13.collect(self.tree, self.profiles(), self.parser)

    def test_canonical_alias_and_direct_module_count_once(self):
        self.package()
        self.put('src/lib.rs', 'mod original;\n#[path="alias.rs"] mod aliased;')
        self.put('src/original.rs', 'pub fn same() {}')
        (self.tree/'src/alias.rs').symlink_to('original.rs')
        masks, audit = r13.collect(self.tree, self.profiles(), self.parser)
        self.assertEqual(set(masks['production']), {'src/lib.rs', 'src/original.rs'})
        self.assertEqual(audit['aliases'][0]['canonical'], 'src/original.rs')

    def test_source_union_preserves_distinct_lines_and_same_line_code(self):
        source = b'#[cfg(feature="a")] fn a(){} #[cfg(not(feature="a"))] fn b(){}\nfn c() {}\nfn d() {}\n'
        versions = [r13.mask_bytes(source, self.parser.analyze(source.decode(), cfg)['removed'])
                    for cfg in (set(), {'feature=a'})]
        self.assertEqual(r13.merge_masks(source, versions), source)

    def test_unsafe_ignores_strings_comments_and_disabled_code(self):
        source = b'// unsafe { never() }\n#[cfg(test)] unsafe fn test() {}\nfn f(){ let x=r#"unsafe fn f(){}"#; unsafe { real() }; unsafe { real2() }; }\n#[unsafe(no_mangle)] fn exported() {}'
        filtered = r13.mask_bytes(source, self.parser.analyze(source.decode(), set())['removed'])
        sites = self.parser.analyze(filtered.decode(), set(), tokens_only=True)['unsafe_sites']
        self.assertEqual([kind for _, kind in sites], ['block', 'block', 'attribute'])

    def test_assembly_include_is_recorded(self):
        result = self.parser.analyze('core::arch::global_asm!(include_str!("boot.S"));', set())
        self.assertEqual(result['links'][0]['kind'], 'assembly')
        self.assertEqual(result['links'][0]['path'], 'boot.S')

    def test_cfg_field_initializers_and_separators_do_not_leave_fake_sloc(self):
        source = b'''struct A {
    #[cfg(test)]
    gone: u8 /* comment between field and comma */,
    kept: u8,
}
fn f() { let a = A {
    #[cfg(test)]
    gone: 1,
    kept: 2,
}; }
'''
        masked = r13.mask_bytes(source, self.parser.analyze(source.decode(), set())['removed'])
        self.assertNotIn(b'gone', masked)
        self.assertNotIn(b'\n    ,', masked)
        self.assertIn(b'kept: 2,', masked)

    def test_snapshot_reads_commit_not_dirty_worktree(self):
        self.package()
        self.put('common/one/src/lib.rs', 'fn committed() {}\n')
        subprocess.run(['git', 'init', '-q', str(self.tree)], check=True)
        subprocess.run(['git', 'add', '.'], cwd=self.tree, check=True)
        subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                        'commit', '-qm', 'fixture'], cwd=self.tree, check=True)
        self.put('common/one/src/lib.rs', 'fn uncommitted() {}\n')
        self.put('common/one/src/untracked.rs', 'fn untracked() {}\n')
        destination = self.tree/'snapshot'
        destination.mkdir()
        result = r13.snapshot(self.tree, 'HEAD', destination)
        self.assertEqual((destination/'common/one/src/lib.rs').read_text(), 'fn committed() {}\n')
        self.assertFalse((destination/'common/one/src/untracked.rs').exists())
        self.assertEqual(len(result['commit']), 40)


if __name__ == '__main__':
    unittest.main()
