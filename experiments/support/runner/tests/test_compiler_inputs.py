"""Compiler invocation and historical-artifact regressions, never paper data."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from build_storage import artifact_cache, cache_key
import compile_policy as policy
import configured_build
import real_build
import e01_build
import domain_build
import control_build
import e05_build
import e05_comp
import e07_build
import e08_crossover_build
import e09_executor
import e09_timing


class CompilerInputs(unittest.TestCase):
    def test_e08_summary_fixture_declares_all_configuration_sources(self):
        from configured_build import cargo_source_files
        from e09_cases import toml
        root = Path(__file__).resolve().parents[4]
        case = toml(root / 'experiments/e08-consistency/cases/summary-policy/case.toml')
        required = {p.relative_to(root).as_posix() for p in cargo_source_files(root)}
        self.assertEqual(required - set(case['inputs']), set())

    def test_configured_crate_tracks_transitive_generator_sources(self):
        from txplane_build_cache.components import crate_inputs
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inputs = {
                'Cargo.toml': '[workspace]\nmembers=["host","abi","plain"]',
                'host/Cargo.toml': '[package]\nname="host"\n[dependencies]\nabi={path="../abi"}',
                'plain/Cargo.toml': '[package]\nname="plain"',
                'abi/Cargo.toml': '[package]\nname="abi"\nbuild="../gen/setup.rs"',
                'gen/setup.rs': '#[path = "../scripts/txplane_config/build.rs"]\nmod config;',
            }
            declared = {'scripts/configure.py', 'scripts/txplane-build.py', 'scripts/txplane_config/build.rs',
                        'scripts/txplane_config/__init__.py', 'scripts/txplane_config/schema.py',
                        'scripts/txplane_config/integration.py', 'common/txplane_abi/src/protocol/stable_v1/mod.rs'}
            for name, content in (inputs | dict.fromkeys(declared, '')).items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            files = {p.relative_to(root).as_posix(): policy.sha(p) for p in root.rglob('*') if p.is_file()}
            def identity(manifest, inventory):
                return crate_inputs(root, manifest + '/Cargo.toml', inventory)
            before = identity('host', files)
            historical = ModuleType('txplane_config')
            with patch.dict(sys.modules, {'txplane_config': historical}):
                self.assertEqual(identity('host', files), before)
                self.assertIs(sys.modules['txplane_config'], historical)
            self.assertIn('gen/setup.rs', before)
            self.assertEqual({name: before[name] for name in declared}, {name: files[name] for name in declared})
            self.assertTrue(declared.isdisjoint(identity('plain', files)))
            for name in declared:
                with self.subTest(name=name):
                    self.assertNotEqual(before, identity('host', files | {name: 'changed'}))
                    with self.assertRaisesRegex(ValueError, 'missing from source inventory') as raised:
                        identity('host', {p: value for p, value in files.items() if p != name})
                    self.assertIn(name, str(raised.exception))
            added = 'scripts/txplane_config/test_defaults.py'
            (root / added).write_text('new generator')
            files[added] = policy.sha(root / added)
            self.assertEqual(identity('host', files)[added], files[added])
            self.assertIn(added, policy.select(identity('host', files)))
            self.assertNotIn(added, identity('plain', files))
            (root / 'scripts/txplane_config/schema.py').unlink()
            del files['scripts/txplane_config/schema.py']
            with self.assertRaisesRegex(ValueError, 'scripts/txplane_config/schema.py'):
                identity('host', files)

    def test_legacy_selectors_are_retained_but_current_keys_ignore_maintenance(self):
        adapters = [real_build.compilation_inputs, domain_build.compilation_inputs,
                    control_build.compilation_inputs, e05_build.compilation_inputs,
                    lambda f:e01_build.compilation_inputs(f,dict(experiment='e02-authorization',workload='w-smoke-v1')),
                    lambda f:e01_build.compilation_inputs(f,dict(experiment='e09-application',workload='e09-application/contracts')),
                    lambda f:e07_build._inputs(f,'host'), lambda f:e07_build._inputs(f,'guest')]
        files = {'README.md':'docs', 'docs/manual.txt':'manual',
                 'scripts/tests/test_build_vm.py':'test', 'scripts/acceptance/check-public-docs.py':'verifier',
                 'scripts/made_script/run-all-test.sh':'test launcher',
                 'experiments/support/runner/build_storage.py':'adapter',
                 'common/txplane_abi/src/lib.rs':'code', 'Cargo.lock':'lock'}
        self.assertIn('README.md',real_build.legacy_compilation_inputs(files))
        for select in adapters:
            with self.subTest(select=select):
                key=lambda f:cache_key('test',select(f),{},dict(features=['software-mmu']))
                baseline=key(files)
                for name in ('README.md','docs/manual.txt','scripts/tests/test_build_vm.py',
                             'scripts/acceptance/check-public-docs.py','scripts/made_script/run-all-test.sh',
                             'experiments/support/runner/build_storage.py'):
                    self.assertEqual(baseline,key(files|{name:'maintenance changed'}),name)
                for name in ('common/txplane_abi/src/lib.rs','Cargo.lock'):
                    self.assertNotEqual(baseline,key(files|{name:'compile dependency changed'}),name)

    def test_literal_documents_and_generated_sources_remain_dependencies(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'chain/src').mkdir(parents=True)
            (root/'chain/src/lib.rs').write_text('include!("generated.rs");\n')
            (root/'chain/src/generated.rs').write_text('const D:&str=include_str!("../README.md");\n')
            (root/'chain/build.rs').write_text('fn main() { std::fs::read_to_string("BUILD.md").unwrap(); }')
            (root/'chain/README.md').write_text('compiled')
            (root/'chain/BUILD.md').write_text('build script input')
            files={p.relative_to(root).as_posix():policy.sha(p) for p in root.rglob('*') if p.is_file()}
            first=real_build.compilation_inputs(files,root=root)
            self.assertIn('chain/README.md',first)
            self.assertIn('chain/BUILD.md',first)
            saved=policy.metadata(first,real_build.legacy_compilation_inputs(files))
            self.assertEqual(first,real_build.compilation_inputs(files,included=policy.included({'compiler_input_policy':saved})))
            self.assertNotEqual(first,real_build.compilation_inputs(files|{'chain/README.md':'changed'},root=root))
            self.assertEqual(first,real_build.compilation_inputs(files|{'chain/NOTES.md':'unrelated'},root=root))

    def test_crossover_binds_workspace_configuration_but_not_test_scripts(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            files={'Cargo.toml':'workspace','Cargo.lock':'lock','.cargo/config.toml':'flags',
                   'scripts/tests/test_build_vm.py':'test','README.md':'docs','chain/src/lib.rs':'code'}
            base=e08_crossover_build.inputs(root,files)
            for name in ('Cargo.toml','Cargo.lock','.cargo/config.toml'):
                self.assertNotEqual(base,e08_crossover_build.inputs(root,files|{name:'changed'}))
            for name in ('scripts/tests/test_build_vm.py','README.md'):
                self.assertEqual(base,e08_crossover_build.inputs(root,files|{name:'maintenance'}))

    def test_raw_and_manifest_relative_compiler_includes_are_bound(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'chain/unit/src').mkdir(parents=True)
            (root/'chain/unit/Cargo.toml').write_text('[package]\nname="unit"\nversion="0.1.0"\n')
            (root/'chain/unit/src/lib.rs').write_text(
                'const A: &str = include_str!(r#"../README.md"#);\n'
                'const B: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR", "missing crate"), /* data */ "/BUILD",\n'
                '// supported by Rust\n ".md",));\n'
                'include!(concat!(env!("OUT_DIR"), "/generated.rs"));\n')
            for name in ('README.md','BUILD.md','UNUSED.md'):
                (root/'chain/unit'/name).write_text(name)
            files={p.relative_to(root).as_posix():policy.sha(p) for p in root.rglob('*') if p.is_file()}
            before=real_build.compilation_inputs(files,root=root)
            for name in ('chain/unit/README.md','chain/unit/BUILD.md'):
                self.assertIn(name,before)
                self.assertNotEqual(before,real_build.compilation_inputs(files|{name:'changed'},root=root))
            self.assertNotIn('chain/unit/UNUSED.md',before)

    def test_literal_include_retains_its_source_link_even_if_target_is_not_in_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'chain/src').mkdir(parents=True);(root/'generated').mkdir()
            (root/'chain/src/lib.rs').write_text('const D:&str=include_str!("../README.md");')
            (root/'generated/data.md').write_text('actual compiler input')
            (root/'chain/README.md').symlink_to('../generated/data.md')
            files={name:policy.sha(root/name) for name in ('chain/src/lib.rs','chain/README.md')}
            before=real_build.compilation_inputs(files,root=root)
            self.assertIn('chain/README.md',before)
            self.assertNotEqual(before,real_build.compilation_inputs(files|{'chain/README.md':'changed'},root=root))


class LegacyCache(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.cache=self.root/'cache';self.cache.mkdir()
        self.env=patch.dict(os.environ,TXPLANE_TIMING_LOG=str(self.root/'timing.md'))
        self.env.start();self.addCleanup(self.env.stop)
        self.files={'README.md':'old docs','scripts/tests/test_build_vm.py':'old test',
                    'common/txplane_abi/src/lib.rs':'code'}
        self.layout={n:dict(mode='100644',target=None) for n in self.files}
        self.tools={'toolchains':{},'linker':{}}
        self.old_options=real_build.OPTIONS|{'configuration':{'adapter_sha256':'old helper','projections':{}}}
        self.old_key=cache_key(real_build.RECIPE,self.files,self.tools,self.old_options,self.layout)
        self.original=self.cache/self.old_key;self.original.mkdir()
        for name in real_build.PRODUCTS|{'build-0.log'}:
            (self.original/name).write_text('synthetic '+name)
        (self.original/'driver').chmod(0o755)
        self.old=dict(recipe=real_build.RECIPE,key=self.old_key,inputs=self.files,layout=self.layout,
                      tools=self.tools,options=self.old_options,
                      commands=[dict(exit_code=0,outcome='finished')],
                      files={p.name:policy.sha(p) for p in self.original.iterdir()})
        (self.original/'manifest.json').write_text(json.dumps(self.old))
        self.original_digest=policy.sha(self.original/'manifest.json')
        self.producer_calls=0

    def acquire(self, *, source=None, tools=None, choices=None):
        source=self.files if source is None else source
        inputs=real_build.compilation_inputs(source)
        layout={n:self.layout[n] for n in inputs}
        options=policy.effective_options(self.old_options) if choices is None else choices
        tools=self.tools if tools is None else tools
        key=cache_key(real_build.RECIPE,inputs,tools,options,layout)
        destination=self.cache/key
        plan=policy.metadata(inputs,real_build.legacy_compilation_inputs(source))
        reuse=policy.importer(destination,real_build.check_cache,inputs,layout,tools,options,plan)
        # A producer here is a tripwire. A passing reuse must never call it.
        with artifact_cache(destination,real_build.check_cache,reuse=reuse) as (products,hit):
            if not hit:
                self.producer_calls+=1
                raise RuntimeError('compiler would execute')
            record=real_build.check_cache(products)
            self.assertEqual(record['key'],key)
        return destination

    def test_native_legacy_verification_and_promotion_do_not_invoke_producer(self):
        real_build.check_cache(self.original)
        current=self.files|{'README.md':'new docs','scripts/tests/test_build_vm.py':'new assertions'}
        result=self.acquire(source=current)
        self.acquire(source=current|{'README.md':'another report revision'})
        self.assertEqual(self.producer_calls,0)
        self.assertEqual(policy.sha(self.original/'manifest.json'),self.original_digest)
        self.assertNotEqual(result,self.original)
        self.assertEqual((result/'driver').read_bytes(),(self.original/'driver').read_bytes())
        self.assertIn('compiler_reuse_origin',json.loads((result/'manifest.json').read_text()))

    def test_actual_source_tool_or_flags_change_requires_producer(self):
        for change in (dict(source=self.files|{'common/txplane_abi/src/lib.rs':'changed code'}),
                       dict(tools={'toolchains':{'rustc':'changed'},'linker':{}}),
                       dict(choices=policy.effective_options(self.old_options)|{'kernel_features':'changed'})):
            with self.subTest(change=change),self.assertRaisesRegex(RuntimeError,'compiler would execute'):
                self.acquire(**change)
        self.assertEqual(self.producer_calls,3)

    def test_corrupt_original_is_rejected_without_compilation_or_overwrite(self):
        (self.original/'driver').write_text('corrupt')
        with self.assertRaisesRegex(ValueError,'corrupted'):
            self.acquire()
        self.assertEqual(self.producer_calls,0)
        self.assertEqual(policy.sha(self.original/'manifest.json'),self.original_digest)

    def test_reuse_only_can_import_a_matching_original(self):
        with patch.dict(os.environ,TXPLANE_ARTIFACT_POLICY='reuse-only'):
            self.acquire()
        self.assertEqual(self.producer_calls,0)

    def test_promoted_original_proof_is_required_and_immutable(self):
        result=self.acquire()
        record=json.loads((result/'manifest.json').read_text())
        proof=result/record['compiler_reuse_origin']['path']
        proof.write_text('{}')
        with self.assertRaisesRegex(ValueError,'corrupted|origin changed'):
            real_build.check_cache(result)


class CompositionCache(unittest.TestCase):
    def test_external_inventory_migration_keeps_products_and_native_verification(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);old=root/'old';old.mkdir()
            files={'README.md':'old docs','kernel/src/main.rs':'unchanged'}
            layout={n:dict(mode='100644',target=None) for n in files}
            report=dict(status='PASS',toolchains={},linker={'e05-llvm-nm':{'sha256':'pinned'}})
            from build_storage import tool_identity
            tools=tool_identity(report)
            options=e05_comp.BUILD_OPTIONS|{'configuration':{'adapter_sha256':'old','projections':{}}}
            names=['producer','kernel.elf']+[b+'.bpa' for b in
                (*e05_comp.BINDINGS,'reverse-order','invalid-return')]+[
                'security-modules/'+n+'.txar' for n in
                ('no_reentry','callback_topology_guard','grant_shape_guard','effect_commitment_guard','fault_probe')]
            for name in names:
                p=old/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(name)
            e05_comp.write(old/'toolchains.json',report)
            e05_comp.write(old/'commands.json',[dict(exit_code=0,outcome='finished')])
            e05_comp.write(old/'manifest.json',dict(recipe=e05_comp.RECIPE,inputs=files,layout=layout,
                tools=tools,options=options,key=cache_key(e05_comp.RECIPE,files,tools,options,layout)))
            def inventory(directory):
                return {p.relative_to(directory).as_posix():policy.sha(p) for p in directory.rglob('*')
                        if p.is_file() and p.name!='artifacts.json'}
            def seal(directory):
                e05_comp.write(directory/'artifacts.json',inventory(directory))
            seal(old);original=policy.sha(old/'artifacts.json')
            inputs=e05_build.compilation_inputs(files);selected_layout={n:layout[n] for n in inputs}
            choices=policy.effective_options(options)
            key=cache_key(e05_comp.RECIPE,inputs,tools,choices,selected_layout)
            reuse=policy.importer(root/key,e05_comp.check_build,inputs,selected_layout,tools,choices,
                policy.metadata(inputs,files),
                read_inventory=lambda d,r:{n:h for n,h in inventory(d).items() if n!='manifest.json'},
                inventory_exclusions=('artifacts.json',),finalize=seal)
            with artifact_cache(root/key,e05_comp.check_build,reuse=reuse) as (products,hit):
                self.assertTrue(hit,'migration must not invoke a producer')
                self.assertEqual(e05_comp.check_build(products)['key'],key)
                self.assertEqual((products/'producer').read_bytes(),(old/'producer').read_bytes())
            self.assertEqual(original,policy.sha(old/'artifacts.json'))
            (root/key/'kernel.elf').write_text('changed')
            seal(root/key)
            with self.assertRaisesRegex(ValueError,'reused product inventory changed'):
                e05_comp.check_build(root/key)


class E09Scope(unittest.TestCase):
    def test_training_and_timing_bind_the_configuration_entrypoints(self):
        from e09_timing_build import compilation_sources
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'repo'
            (root / 'scripts/txplane_config').mkdir(parents=True)
            wrappers = ('scripts/configure.py', 'scripts/txplane-build.py')
            for name in wrappers:
                (root / name).write_text('original')
            (root / 'README.md').write_text('old')
            subprocess.run(['git', 'init', '-q'], cwd=root, check=True)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.org',
                            'commit', '-qm', 'training'], cwd=root, check=True)
            folder = Path(temporary) / 'training'
            e09_executor.write(folder / 'summary.json', dict(status='PASS', memory_backend='software-mmu',
                source_commit='HEAD', source_changed_during_measurement=False, vm_pgo={'enabled': False}, cases=[]))
            def freeze():
                return e09_executor.freeze_inputs(root, folder, 'software-mmu', folder, {'cases': []}, {}, None)
            (root / 'README.md').write_text('maintenance')
            self.assertEqual(freeze(), {})
            original = compilation_sources(root)
            for name in wrappers:
                with self.subTest(name=name):
                    (root / name).write_text('changed')
                    self.assertNotEqual(compilation_sources(root)[name], original[name])
                    with self.assertRaisesRegex(ValueError, 'different sources'):
                        freeze()
                    (root / name).write_text('original')
            (root / 'scripts/txplane_config/extra.py').write_text('new untracked generator')
            with self.assertRaisesRegex(ValueError, 'different sources'):
                freeze()

    def test_scoped_transitive_inputs_survive_offline_build_verification(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            sources = {
                'experiments/e09-application/adapter/src/main.rs':
                    '#[path = "../../../../contract-examples/txplane_t9_serial_callback/contracts/defs.rs"] mod defs;',
                'contract-examples/txplane_t9_serial_callback/contracts/defs.rs':
                    'include!("../fixture_codes.rs");',
                'contract-examples/txplane_t9_serial_callback/fixture_codes.rs':
                    'pub const CODE: u32 = 7;',
                'contract-examples/unrelated/fixture_codes.rs':
                    'pub const CODE: u32 = 99;',
            }
            for name, text in sources.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            files = {name: policy.sha(root / name) for name in sources}
            options = dict(experiment='e09-application', workload='e09-application/contracts')
            compiled = e01_build.compilation_inputs(files, options, root=root)
            record = {'compiler_input_policy': e01_build.compilation_policy(files, options, compiled)}
            dependency = 'contract-examples/txplane_t9_serial_callback/fixture_codes.rs'
            self.assertIn(dependency, policy.included(record))
            self.assertEqual(compiled, e01_build.compilation_inputs(files, options, included=policy.included(record)))
            self.assertNotEqual(compiled, e01_build.compilation_inputs(
                files | {dependency: 'changed actual input'}, options, included=policy.included(record)))
            self.assertEqual(compiled, e01_build.compilation_inputs(
                files | {'contract-examples/unrelated/fixture_codes.rs': 'maintenance'},
                options, included=policy.included(record)))

    def test_executor_reuse_rejects_changed_compiler_file_mode_before_training_checks(self):
        from build_storage import source_layout
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'repo';(root/'kernel/src').mkdir(parents=True)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            source=root/'kernel/src/lib.rs';source.write_text('fn kernel() {}')
            files={'kernel/src/lib.rs':policy.sha(source)}
            frozen=Path(d)/'executor';(frozen/'source').mkdir(parents=True)
            (frozen/'source/source.patch').write_bytes(b'')
            (frozen/'source/source.json').write_text(json.dumps(dict(schema='txplane.source-provenance.v1',
                files=files,layout=source_layout(root,files),patch_sha256=policy.sha(frozen/'source/source.patch'))))
            (frozen/'executor.json').write_text(json.dumps(dict(schema='txplane.e09.executor.v1',
                hashes={'source/source.json':policy.sha(frozen/'source/source.json')})))
            source.chmod(0o755)
            with patch.object(e09_executor,'source_identity',return_value=files),\
                    self.assertRaisesRegex(ValueError,'source layout differs'):
                e09_executor.open_executor(root,frozen,[])

    def test_guest_reuse_binds_modes_and_links_only_for_compiler_inputs(self):
        from build_storage import source_layout
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'kernel/src').mkdir(parents=True)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            (root/'kernel/src/lib.rs').write_text('fn kernel() {}')
            (root/'README.md').write_text('report')
            files={n:policy.sha(root/n) for n in ('kernel/src/lib.rs','README.md')}
            frozen_layout=source_layout(root,files)
            options=dict(workload='e09-application/contracts',members=['app_counter'])
            manifest=dict(options=options,source_files=files)
            with patch.object(configured_build,'options',return_value=options):
                (root/'README.md').chmod(0o755)
                e09_timing.validate_artifact_sources(root,manifest,current_sources=files,frozen_layout=frozen_layout)
                source=root/'kernel/src/lib.rs';source.chmod(0o755)
                with self.assertRaisesRegex(ValueError,'source layout differs'):
                    e09_timing.validate_artifact_sources(root,manifest,current_sources=files,frozen_layout=frozen_layout)
                source.chmod(0o644)
                (root/'data').mkdir();(root/'data/source.txt').write_bytes(source.read_bytes())
                source.unlink();source.symlink_to('../../data/source.txt')
                self.assertEqual(policy.sha(source),files['kernel/src/lib.rs'])
                with self.assertRaisesRegex(ValueError,'source layout differs'):
                    e09_timing.validate_artifact_sources(root,manifest,current_sources=files,frozen_layout=frozen_layout)

    def test_guest_accepts_adapter_and_unrelated_contract_maintenance(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);guest='experiments/e09-application/contracts'
            content={
                'Cargo.toml':'[workspace]\nmembers=[]\n',
                guest+'/Cargo.toml':'[workspace]\nmembers=["modules/app_counter","modules/shared"]\n',
                guest+'/modules/app_counter/Cargo.toml':'[package]\nname="app_counter"\nversion="0.1.0"\n[dependencies]\nshared={path="../shared"}\n',
                guest+'/modules/shared/Cargo.toml':'[package]\nname="shared"\nversion="0.1.0"\n',
                guest+'/modules/app_counter/src/lib.rs':'pub fn counter() {}\n',
                guest+'/modules/shared/src/lib.rs':'pub fn shared() {}\n',
                guest+'/modules/unselected/src/lib.rs':'not a dependency',
                'kernel/src/lib.rs':'kernel', 'contract-examples/txplane_control_security/business.rs':'E04',
                'experiments/support/runner/build_workspace.py':'Guest source generator',
                'README.md':'docs', 'scripts/tests/test_build_vm.py':'test'}
            for name,text in content.items():
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(text)
            sources={n:policy.sha(root/n) for n in content}
            choices=dict(experiment='e09-application',workload='e09-application/contracts',members=['app_counter'],
                         configuration=dict(adapter_sha256='old',projections={'abi':{'size':4}}))
            frozen=dict(options=choices,source_files=sources)
            new_choices=copy.deepcopy(choices);new_choices['configuration']['adapter_sha256']='maintenance'
            with patch.object(configured_build,'options',return_value=new_choices):
                for name in ('README.md','scripts/tests/test_build_vm.py',
                             'contract-examples/txplane_control_security/business.rs',
                             guest+'/modules/unselected/src/lib.rs'):
                    e09_timing.validate_artifact_sources(root,frozen,current_sources=sources|{name:'changed'})
                for name in ('kernel/src/lib.rs',guest+'/modules/app_counter/src/lib.rs',
                             'experiments/support/runner/build_workspace.py',
                             guest+'/modules/shared/src/lib.rs',guest+'/modules/app_counter/Cargo.toml'):
                    with self.subTest(name=name),self.assertRaisesRegex(ValueError,'compilation sources differ'):
                        e09_timing.validate_artifact_sources(root,frozen,current_sources=sources|{name:'changed'})
            new_choices['configuration']['projections']['abi']['size']=8
            with patch.object(configured_build,'options',return_value=new_choices),self.assertRaisesRegex(ValueError,'configuration differs'):
                e09_timing.validate_artifact_sources(root,frozen,current_sources=sources)

    def test_host_excludes_standalone_tests_but_retains_compiled_documents(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);adapter='experiments/e09-application/adapter'
            content={'Cargo.toml':'[workspace]\nmembers=["chain/prod"]\n',
                adapter+'/Cargo.toml':'[package]\nname="adapter"\nversion="0.1.0"\n[workspace]\n[dependencies]\nprod={path="../../../chain/prod"}\n',
                adapter+'/src/main.rs':'fn main() {}',
                'chain/prod/Cargo.toml':'[package]\nname="prod"\nversion="0.1.0"\n',
                'chain/prod/src/lib.rs':'pub const D:&str=include_str!("../README.md");',
                'chain/prod/README.md':'compiled', 'chain/prod/tests/smoke.rs':'test only',
                'scripts/configure.py':'generator', 'scripts/txplane-build.py':'entry'}
            for name,text in content.items():
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
            sources={n:policy.sha(root/n) for n in content}
            before=e09_executor.host_inputs(sources,root=root)
            for name in ('scripts/configure.py', 'scripts/txplane-build.py'):
                self.assertEqual(before[name],sources[name])
                self.assertNotEqual(before,e09_executor.host_inputs(sources|{name:'changed'},root=root))
            self.assertNotIn('chain/prod/tests/smoke.rs',before)
            self.assertEqual(before,e09_executor.host_inputs(sources|{'chain/prod/tests/smoke.rs':'changed'},root=root))
            self.assertIn('chain/prod/README.md',before)
            self.assertNotEqual(before,e09_executor.host_inputs(sources|{'chain/prod/README.md':'changed'},root=root))


if __name__=='__main__':
    unittest.main()
