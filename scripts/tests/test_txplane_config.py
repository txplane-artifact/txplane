"""Independent default goldens, rejection boundaries and generator isolation."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

import script_test_paths

from txplane_config import ConfigError, FIELDS, ROOT, generate, resolve, tomllib


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.text = (ROOT / "txplane.toml").read_text().replace(
            'manifest = "scripts/build-toolchains.json"',
            f'manifest = "{ROOT / "scripts/build-toolchains.json"}"')
        self.config = self.folder / "txplane.toml"
        self.config.write_text(self.text)

    def result(self, **options):
        return resolve(self.config, env={}, cpus=[0, 2, 4, 6], **options)

    def change(self, old, new):
        self.assertIn(old, self.text)
        self.config.write_text(self.text.replace(old, new, 1))

    def test_default_goldens_are_independent(self):
        result = self.result()
        self.assertEqual(len(FIELDS), 78)
        self.assertEqual(result["derived"]["kernel_base"], 0xFC000000)
        self.assertEqual(result["derived"]["object_base"], 0xF8000000)
        self.assertEqual(result["derived"]["kernel_end_exclusive"], 4294967296)
        self.assertEqual(result["derived"]["geometry_slots"], 248)
        self.assertEqual(result["derived"]["active_slots"], 31)
        self.assertEqual(result["derived"]["frame_history_rows"], 65)
        self.assertEqual(result["derived"]["grant_usable_rows"], 255)
        self.assertEqual(result["values"]["protocol"]["objects"]["max_active_projections"], 128)
        self.assertEqual(result["effective"]["build"]["parallelism"]["build_jobs"], 4)
        self.assertEqual(result["warnings"], [])

    def test_member_event_catalog_is_a_frozen_protocol_budget(self):
        result = self.result()
        field = "protocol.events.max_member_declarations"
        self.assertEqual(result["values"]["protocol"]["events"]["max_member_declarations"], 64)
        self.assertEqual(result["projections"]["abi"][field], 64)
        self.assertEqual(result["registry"][field]["identity"], "execution")
        self.assertEqual(result["capabilities"]["function_request_hook_max_bytes"], 16384)
        for value in (63, 65):
            self.change("max_member_declarations = 64", f"max_member_declarations = {value}")
            with self.assertRaisesRegex(ConfigError, "max_member_declarations"):
                self.result()
        self.config.write_text(self.text)
        with self.assertRaisesRegex(ConfigError, "forbidden"):
            self.result(overrides={field: 64})

    def test_coin_default_matches_cargo_and_explicit_builtin(self):
        default = self.result()
        explicit = self.result(recipes=["coin-builtin"])
        self.assertEqual(default["values"]["kernel"]["function_location"], "kernel-builtin")
        self.assertEqual(default["projections"], explicit["projections"])
        manifest = tomllib.loads((ROOT / "kernel/Cargo.toml").read_text())
        self.assertEqual(manifest["features"]["default"], ["stable-v1", "coin-builtin"])

    def test_coin_reference_and_module_remain_explicit_build_recipes(self):
        default = self.result()
        for recipe, location in [("coin-host", "host-reference"), ("coin-module", "kernel-module")]:
            with self.subTest(recipe=recipe):
                selected = self.result(recipes=[recipe])
                self.assertEqual(selected["values"]["kernel"]["function_location"], location)
                self.assertEqual(default["projections"]["abi"], selected["projections"]["abi"])
                self.assertNotEqual(default["projections"]["kernel"], selected["projections"]["kernel"])

    def test_unknown_missing_duplicate_and_empty_unknown_table(self):
        for text, expected in [
            (self.text + '\n[unknown]\n', "unknown configuration table"),
            (self.text.replace("schema_version = 1", "missing = 1"), "missing required"),
            (self.text.replace("schema_version = 1", "schema_version = 1\nschema_version = 1"), "overwrite"),
            (self.text.replace("schema_version = 1", "unknown = 1\nschema_version = 1"), "unknown field"),
        ]:
            with self.subTest(expected=expected):
                self.config.write_text(text)
                with self.assertRaisesRegex(ConfigError, expected): self.result()

    def test_invalid_scalar_types(self):
        for value in ("-1", "0", "1.0", '"16M"', "true", '"${WORKERS}"'):
            with self.subTest(value=value):
                self.change("workers = 1", "workers = " + value)
                with self.assertRaisesRegex(ConfigError, "chain.scheduler.workers"): self.result()

    def test_bad_enum(self):
        self.change('backend_build = "software-only"', 'backend_build = "automatic"')
        with self.assertRaisesRegex(ConfigError, "vm.backend_build"): self.result()

    def test_kernel_32_mib_reports_real_abi_extent(self):
        self.change("kernel_reserve_mib = 64", "kernel_reserve_mib = 32")
        with self.assertRaisesRegex(ConfigError, "16 MiB.*19 MiB"): self.result()

    def test_address_overflow_and_alignment(self):
        for old, new, expected in [("object_arena_mib = 64", "object_arena_mib = 4095", "4 GiB"),
                                  ("slot_span_mib = 16", "slot_span_mib = 3", "power-of-two"),
                                  ("slot_span_mib = 16", "slot_span_mib = 8", "versioned representation")]:
            self.change(old, new)
            with self.assertRaisesRegex(ConfigError, expected): self.result()

    def test_current_pid_capability_and_frame_history_are_independent(self):
        for old, new in [("max_active_slots = 31", "max_active_slots = 32"),
                         ("max_active_slots = 31", "max_active_slots = 64"),
                         ("max_frame_history_rows = 65", "max_frame_history_rows = 64")]:
            self.change(old, new)
            with self.assertRaises(ConfigError): self.result()

    def test_local_is_explicit_and_cli_wins(self):
        local = self.folder / "txplane.local.toml"
        local.write_text("[chain.scheduler]\nworkers = 2\n")
        self.assertEqual(self.result()["values"]["chain"]["scheduler"]["workers"], 1)
        result = self.result(local=local, overrides={"chain.scheduler.workers": 3})
        self.assertEqual(result["values"]["chain"]["scheduler"]["workers"], 3)
        self.assertEqual([row["value"] for row in result["sources"]["chain.scheduler.workers"]], [1, 2, 3])

    def test_local_and_cli_cannot_change_protocol_or_build(self):
        for name, value in [("protocol.events.max_events_per_tx", 4), ("build.diagnostics", True),
                            ("vm.backend_build", "host-only"), ("kernel.function_location", "kernel-builtin")]:
            with self.subTest(name=name), self.assertRaisesRegex(ConfigError, "forbidden"):
                self.result(overrides={name: value})

    def test_cpu_zero_is_present_and_duplicates_are_rejected(self):
        result = self.result(overrides={"chain.scheduler.control_cpu": 0})
        self.assertEqual(result["values"]["chain"]["scheduler"]["control_cpu"], 0)
        for overrides in ({"chain.scheduler.cpu_set": [0, 0]}, {"chain.scheduler.control_cpu": 1},
                          {"chain.scheduler.cpu_set": [0], "chain.scheduler.control_cpu": 0}):
            with self.assertRaises(ConfigError): self.result(overrides=overrides)

    def test_jobs_use_allowed_cpu_count(self):
        result = resolve(self.config, env={}, cpus=[0, 1])
        self.assertEqual(result["effective"]["build"]["parallelism"]["test_jobs"], 2)
        for value in (0, 5, False, "4"):
            with self.assertRaises(ConfigError): self.result(overrides={"build.parallelism.test_jobs": value})

    def test_legacy_conflict_is_not_a_fallback(self):
        with self.assertRaisesRegex(ConfigError, "legacy FUNCTION_LOCATION"):
            resolve(self.config, env={"FUNCTION_LOCATION": "host-reference"})

    def test_registered_recipes_are_closed_and_conflicts_fail(self):
        self.assertEqual(self.result(recipes=["host"])["values"]["vm"]["backend_build"], "host-only")
        self.assertEqual(self.result(recipes=["format-only"])["values"]["toolchain"]["target_profile"], "format-only")
        for recipes in (["host", "software"], ["whatever"]):
            with self.assertRaises(ConfigError): self.result(recipes=recipes)

    def test_protocol_change_changes_identity_but_runtime_change_does_not(self):
        initial = self.result()
        local = self.result(overrides={"chain.cache.object_backing_mib": 0, "chain.scheduler.workers": 2})
        self.assertEqual(initial["execution_identity"], local["execution_identity"])
        self.change("max_events_per_tx = 64", "max_events_per_tx = 4")
        self.assertNotEqual(initial["execution_identity"], self.result()["execution_identity"])

    def test_comment_edit_has_identical_component_generation(self):
        out = self.folder / "generated"
        first = generate(self.result(), output=out, component="abi")
        file = Path(first) / "abi_config.rs"
        mtime = file.stat().st_mtime_ns
        self.config.write_text(self.text + "\n# harmless comment\n")
        second = generate(self.result(), output=out, component="abi")
        self.assertEqual(first, second)
        self.assertEqual(file.stat().st_mtime_ns, mtime)

    def test_runtime_and_vm_projection_do_not_relocate_guest_constants(self):
        out = self.folder / "generated"
        initial = self.result()
        for result in (self.result(overrides={"chain.scheduler.workers": 2}), self.result(recipes=["host"])):
            for component in ("abi", "sdk", "kernel"):
                self.assertEqual(generate(initial, output=out, component=component), generate(result, output=out, component=component))
        self.assertNotEqual(generate(initial, output=out, component="vm"), generate(self.result(recipes=["host"]), output=out, component="vm"))

    def test_generated_symbols_have_default_goldens(self):
        path = Path(generate(self.result(), output=self.folder / "out", component="abi"))
        text = (path / "abi_config.rs").read_text()
        for line in ("pub const ACTIVE_SLOTS: u32 = 31;", "pub const FRAME_HISTORY_ROWS: u32 = 65;",
                     "pub const COPIED_BYTES_PER_TX: u32 = 1048576;",
                     "pub const MEMBER_EVENT_DECLARATIONS: u32 = 64;"):
            self.assertIn(line, text)
        self.assertIn("POOL_KERNEL_BASE = 4227858432;", (path / "kernel_layout.ld").read_text())
        gkostd = (path / "gkostd_config.rs").read_text().splitlines()
        limits = {"KERNEL_BASE", "KERNEL_STACK_BYTES", "EXECUTION_INPUT_BYTES", "PROFILE_BYTES"}
        self.assertEqual(set(gkostd[1:]), {line for line in text.splitlines()
                         if line.startswith("pub const ") and line.split()[2].rstrip(":") in limits})

    def test_corrupt_generation_is_rejected_not_reused(self):
        result = self.result(); out = self.folder / "out"
        path = Path(generate(result, output=out, component="abi"))
        (path / "abi_config.rs").write_text("corrupt")
        with self.assertRaisesRegex(ConfigError, "corrupt"): generate(result, output=out, component="abi")

    def test_concurrent_generation_publishes_one_complete_result(self):
        result = self.result(); out = self.folder / "out"
        with ThreadPoolExecutor(max_workers=4) as workers:
            paths = list(workers.map(lambda _: generate(result, output=out, component="abi"), range(8)))
        self.assertEqual(len(set(paths)), 1)
        self.assertEqual({p.name for p in Path(paths[0]).iterdir()}, {"abi_config.rs", "gkostd_config.rs", "kernel_layout.ld", "inputs.json"})

    def test_killed_generation_never_publishes_partial_component(self):
        out = self.folder / 'interrupted'
        program = '''
import os, signal, sys
from pathlib import Path
from txplane_config import generate, resolve
original = Path.write_bytes
def interrupted(path, data):
    result = original(path, data)
    os.kill(os.getpid(), signal.SIGKILL)
    return result
Path.write_bytes = interrupted
generate(resolve(sys.argv[1], env={}), output=Path(sys.argv[2]), component='abi')
'''
        result = subprocess.run([sys.executable, '-B', '-c', program, str(self.config), str(out)],
                                env=dict(os.environ, PYTHONPATH=str(ROOT/'scripts')))
        self.assertEqual(result.returncode, -9)
        components = out/'components/abi'
        self.assertFalse(any(p.is_dir() and not p.name.startswith('.') for p in components.iterdir()))
        path = Path(generate(self.result(), output=out, component='abi'))
        self.assertEqual({p.name for p in path.iterdir()}, {'abi_config.rs', 'gkostd_config.rs', 'kernel_layout.ld', 'inputs.json'})
        self.assertEqual(path, Path(generate(self.result(), output=out, component='abi')))

    def test_cli_check_does_not_create_generation(self):
        out = self.folder / "must-not-exist"
        process = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/configure.py"), "check",
                                  "--config", str(self.config), "--out-dir", str(out)], capture_output=True, text=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertFalse(out.exists())

    def test_wrapper_translates_absolute_cargo_and_jobs_before_execution(self):
        cargo = self.folder/'cargo'
        cargo.write_text('#!' + sys.executable + '\nimport json,os\n'
                         'print(json.dumps({"jobs":os.environ["CARGO_BUILD_JOBS"],'
                         '"recipes":os.environ["TXPLANE_CONFIG_RECIPES"]}))\n')
        cargo.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if not k.startswith(('TXPLANE_', 'CARGO_BUILD_'))}
        for feature, recipes in [('host-mmu-only', 'host'),
                                 ('host-mmu-only-flow-profile', 'host diagnostic')]:
            with self.subTest(feature=feature):
                result = subprocess.run([sys.executable, '-B', str(ROOT/'scripts/txplane-build.py'),
                    '--config', str(self.config), 'run', str(cargo), 'check', '--features', feature, '-j2'],
                    env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {'jobs': '2', 'recipes': recipes})

    def test_nested_wrappers_and_stable_value_queries_keep_explicit_overrides(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith(('TXPLANE_', 'CARGO_BUILD_'))}
        wrapper = [sys.executable, '-B', str(ROOT/'scripts/txplane-build.py')]
        choices = {'chain.scheduler.workers': 2, 'chain.cache.object_backing_mib': 0,
                   'build.parallelism.test_jobs': 1, 'build.parallelism.component_jobs': 2,
                   'build.parallelism.build_jobs': 2}
        outer = wrapper + ['--config', str(self.config)]
        for key, value in choices.items(): outer += ['--set', key + '=' + str(value)]
        # The same query is used by Stable's actual component/test scheduling.
        for field, expected in choices.items():
            command = outer + ['run'] + wrapper + ['run', sys.executable, '-B',
                str(ROOT/'scripts/configure.py'), 'value', '--field', field]
            p = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(int(p.stdout), expected)
        p = subprocess.run(outer + ['run'] + wrapper + ['--set', 'build.parallelism.build_jobs=1',
            'run', sys.executable, '-B', str(ROOT/'scripts/configure.py'), 'value',
            '--field', 'build.parallelism.build_jobs'], env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), '1')
        # Exported environments must also preserve explicit requests.
        p = subprocess.run(outer + ['env'], env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('export TXPLANE_CONFIG_CLI=', p.stdout)
        # Inherited values are revalidated, including forbidden fields and legacy conflicts.
        for raw in ('[]', '{bad', '{"protocol.events.max_events_per_tx":4}',
                    '{"chain.scheduler.workers":true}'):
            with self.assertRaises(ConfigError): resolve(self.config, env={'TXPLANE_CONFIG_CLI': raw})
        with self.assertRaisesRegex(ConfigError, 'legacy CARGO_BUILD_JOBS'):
            resolve(self.config, env={'TXPLANE_CONFIG_CLI': '{"build.parallelism.build_jobs":2}',
                                     'CARGO_BUILD_JOBS': '1'})
        # An inherited request never bypasses validation of changed project input.
        self.change('max_active_slots = 31', 'max_active_slots = 32')
        with self.assertRaises(ConfigError):
            resolve(self.config, env={'TXPLANE_CONFIG_CLI': '{"chain.scheduler.workers":2}'})

    def test_borrowed_audit_requires_diagnostic_bridge_and_projection(self):
        from txplane_config.integration import build_environment, prepare_environment
        import importlib.util
        spec = importlib.util.spec_from_file_location('configure_entry', ROOT/'scripts/configure.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        env = {k: v for k, v in os.environ.items() if not k.startswith(('TXPLANE_', 'CARGO_FEATURE_', 'CARGO_BUILD_'))}
        env['TXPLANE_CONFIG'] = str(self.config)
        clean = prepare_environment(env)
        from txplane_config.schema import KERNEL_DIAGNOSTIC_FEATURES
        command = [sys.executable, '-B', str(ROOT/'scripts/configure.py'), 'cargo',
                   '--component', 'kernel', '--out-dir', str(self.folder/'cargo-output')]
        # Keep the Cargo bridge, Make recipe and loadable ELF marker in sync.
        make = (ROOT/'kernel/Makefile').read_text().split('ifneq ($(filter ', 1)[1].split(',$(REQUESTED_FEATURES)', 1)[0]
        marker = (ROOT/'kernel/src/abi_suite.rs').read_text().split('// Correctness observers', 1)[1].split('static KERNEL_DIAGNOSTIC_NOTE', 1)[0]
        import re
        self.assertEqual(set(make.split()), KERNEL_DIAGNOSTIC_FEATURES)
        self.assertEqual(set(re.findall(r'feature = "([^"]+)"', marker)), KERNEL_DIAGNOSTIC_FEATURES)
        for feature in sorted(KERNEL_DIAGNOSTIC_FEATURES):
            with self.subTest(feature=feature):
                audit = prepare_environment(build_environment(['cargo', '--features', feature], env))
                self.assertIn('diagnostic', audit['TXPLANE_CONFIG_RECIPES'])
                self.assertNotEqual(clean['TXPLANE_PREPARED_KERNEL'], audit['TXPLANE_PREPARED_KERNEL'])
                self.assertEqual(clean['TXPLANE_PREPARED_ABI'], audit['TXPLANE_PREPARED_ABI'])
                features = {'CARGO_FEATURE_'+feature.upper().replace('-', '_'):'1', 'CARGO_FEATURE_COIN_BUILTIN':'1'}
                p = subprocess.run(command, env=clean | features, capture_output=True, text=True)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn('build.diagnostics differs', p.stderr)
                p = subprocess.run(command, env=audit | features, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
        from txplane_config.integration import require_clean_kernel
        kernel = self.folder/'audit.elf'
        kernel.write_bytes(b'ELF fixture TXPLANE_KERNEL_DIAGNOSTIC_V1')
        with self.assertRaisesRegex(ConfigError, 'formal measurement rejects'):
            require_clean_kernel(kernel)

    def test_ingress_driver_recipe_matches_compiled_features(self):
        from txplane_config.integration import build_environment, component_features
        manifest = ROOT / 'experiments/e02-authorization/driver/Cargo.toml'
        declared = tomllib.loads(manifest.read_text())['features']['registered-ingress']
        features = {feature.removeprefix('txplane-chain/') for feature in declared}
        self.assertEqual(component_features(['registered-ingress']), features | {'registered-ingress'})
        env = build_environment(['cargo', '--features', 'registered-ingress'], {}, script_recipe=True)
        self.assertEqual(env['TXPLANE_CONFIG_RECIPES'].split(), ['software', 'diagnostic'])

    def test_g3_driver_aliases_match_actual_cargo_components_and_keep_off_distinct(self):
        from txplane_config.integration import build_environment, prepare_environment, component_features
        manifests = {name: tomllib.loads((ROOT/path).read_text())['features'] for name, path in (
            ('driver', 'experiments/support/transaction-driver/Cargo.toml'),
            ('chain', 'chain/txplane-chain/Cargo.toml'), ('vm', 'vm/riscv32_vm/Cargo.toml'))}
        aliases = {'txplane-chain': 'chain', 'riscv32_vm': 'vm'}
        def closure(feature):
            pending, selected = [('driver', feature)], set()
            while pending:
                package, name = pending.pop()
                if (package, name) in selected:
                    continue
                selected.add((package, name))
                for dependency in manifests[package].get(name, []):
                    if dependency.startswith('dep:'):
                        continue
                    if '/' in dependency:
                        target, child = dependency.split('/', 1)
                        if target in aliases:
                            pending.append((aliases[target], child))
                    else:
                        pending.append((package, dependency))
            return selected
        env = {k: v for k, v in os.environ.items() if not k.startswith(('TXPLANE_', 'CARGO_FEATURE_', 'CARGO_BUILD_'))}
        env['TXPLANE_CONFIG'] = str(self.config)
        clean = prepare_environment(env)
        command = [sys.executable, '-B', str(ROOT/'scripts/configure.py'), 'cargo',
                   '--component', 'vm', '--out-dir', str(self.folder/'g3-cargo-output')]
        from txplane_config.schema import DIAGNOSTIC_FEATURES
        for prefix, backend, probe in ((prefix, backend, probe)
                for prefix, backend in (('e07', 'software'), ('e08', 'host'))
                for probe in ('off', 'count', 'trace')):
            feature = prefix + '-sec-' + probe
            selected = closure(feature)
            vm_features = {name for package, name in selected if package == 'vm'}
            registered = component_features([feature])
            with self.subTest(feature=feature):
                self.assertIn(('vm', 'workload-measurement'), selected)
                self.assertIn(('vm', backend + '-mmu-only'), selected)
                self.assertEqual(('chain', 'g3-probe-off') in selected, probe == 'off')
                self.assertEqual(('vm', 'e07-security-attribution') in selected, probe == 'trace')
                self.assertEqual(registered & DIAGNOSTIC_FEATURES, vm_features & DIAGNOSTIC_FEATURES)
                measured = prepare_environment(build_environment(['cargo','--features',feature], env))
                self.assertIn('diagnostic', measured['TXPLANE_CONFIG_RECIPES'])
                self.assertIn(backend, measured['TXPLANE_CONFIG_RECIPES'])
                self.assertNotEqual(clean['TXPLANE_PREPARED_VM'], measured['TXPLANE_PREPARED_VM'])
                self.assertEqual(clean['TXPLANE_PREPARED_ABI'], measured['TXPLANE_PREPARED_ABI'])
                cargo_env = {'CARGO_FEATURE_'+name.upper().replace('-', '_'): '1' for name in vm_features}
                rejected = subprocess.run(command, env=clean | cargo_env, capture_output=True, text=True)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn('build.diagnostics differs', rejected.stderr)
                accepted = subprocess.run(command, env=measured | cargo_env, capture_output=True, text=True)
                self.assertEqual(accepted.returncode, 0, accepted.stderr)
                # The inverse lie is also rejected: a diagnostic projection
                # cannot label a VM without compiled measurement features.
                rejected = subprocess.run(command, env=measured | {'CARGO_FEATURE_SOFTWARE_MMU_ONLY': '1'}, capture_output=True, text=True)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn('build.diagnostics differs', rejected.stderr)
        for feature in ('e07-mixed-builtin', 'e07-mixed-module', 'e07-mixed-host', 'e07-mixed-static', 'g3-probe-off'):
            with self.subTest(clean_feature=feature):
                selected = build_environment(['make','FEATURES='+feature], env, script_recipe=True)
                self.assertNotIn('diagnostic', selected['TXPLANE_CONFIG_RECIPES'])


if __name__ == "__main__":
    unittest.main()
