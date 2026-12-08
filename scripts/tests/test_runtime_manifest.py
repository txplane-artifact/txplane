"""Frozen runtime inputs stay separate from transaction and guest identities."""
from copy import deepcopy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'experiments/support/runner')]
from execution_protocol import capabilities, execution_environment, validate_capabilities
from runtime_manifest import (SCHEMA, bind_manifest, select_runtime, runtime_environment,
                              validate_runtime, verify_manifest, require_equivalent_runtime,
                              process_record, prepare_comparison_runtime)
from txplane_config import resolve, digest
from process_timing import ProcessResult


class RuntimeManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.resolved = resolve(root=ROOT, env={})

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.path = self.folder/'resolved.json'
        self.save(deepcopy(self.resolved))

    def save(self, value):
        self.path.write_text(json.dumps(value))
        return self.path

    def selected(self):
        return select_runtime(bind_manifest(self.path), {'runtime_configuration_schema': SCHEMA})

    def test_bound_bytes_and_actual_runtime_attestation(self):
        binding = self.selected()
        self.assertEqual(binding['manifest_sha256'], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertIsNone(binding['runtime_configuration']['chain']['scheduler']['control_cpu'])
        with patch.dict(os.environ, {'TXPLANE_CONFIG': 'ignored.toml', 'TXPLANE_RUNTIME_MANIFEST': 'untrusted',
                                     'TXPLANE_CONFIG_PYTHON': 'wrong-python'}):
            env = runtime_environment(binding)
        self.assertEqual({k for k in env if k.startswith('TXPLANE_')},
                         {'TXPLANE_RUNTIME_MANIFEST', 'TXPLANE_RUNTIME_MANIFEST_SHA256'})
        self.assertEqual(env['TXPLANE_RUNTIME_MANIFEST'], str(self.path))
        validate_runtime({'runtime_configuration': binding['runtime_configuration']}, binding)
        for field in ('manifest_sha256', 'execution_identity', 'chain'):
            value = deepcopy(binding['runtime_configuration']); value[field] = 'changed'
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_runtime({'runtime_configuration': value}, binding)
        with self.assertRaises(ValueError): validate_runtime({}, binding)
        self.path.write_text(self.path.read_text() + ' ')
        with self.assertRaises(ValueError): verify_manifest(binding)

    def test_no_fallback_after_missing_or_unknown_capability(self):
        binding = bind_manifest(self.path)
        with self.assertRaises(ValueError): select_runtime(binding, {})
        with self.assertRaises(ValueError): select_runtime(binding, {'runtime_configuration_schema': 'v2'}, allow_legacy=True)
        legacy = select_runtime(binding, {}, allow_legacy=True)
        self.assertEqual(legacy['mode'], 'legacy-project-resolver')
        self.assertNotIn('TXPLANE_RUNTIME_MANIFEST', runtime_environment(legacy))
        validate_runtime({}, legacy)
        with self.assertRaises(ValueError): validate_runtime({'runtime_configuration': binding['runtime_configuration']}, legacy)

    def test_rejects_invalid_schema_identity_projection_and_chain_types(self):
        for version in (True, False, None, 2, '1'):
            changed = deepcopy(self.resolved); changed['schema_version'] = version; self.save(changed)
            with self.subTest(version=version), self.assertRaises(ValueError): bind_manifest(self.path)
        for mutate in (lambda v: v.update(execution_identity='0'*64),
                       lambda v: v['effective']['chain']['scheduler'].update(workers=True),
                       lambda v: v['effective']['chain']['scheduler'].update(unknown=1),
                       lambda v: v['effective']['chain']['cache'].pop('coin_config_memo_bytes'),
                       lambda v: v['projections']['runtime'].update({'chain.scheduler.workers': 2})):
            changed = deepcopy(self.resolved); mutate(changed); self.save(changed)
            with self.assertRaises((ValueError, KeyError)): bind_manifest(self.path)
        self.path.write_text('{"schema_version":1,"schema_version":1}')
        with self.assertRaisesRegex(ValueError, 'duplicate'): bind_manifest(self.path)

    def test_equivalence_uses_semantics_not_manifest_paths_or_formatting(self):
        left = self.selected()
        self.path.write_text(json.dumps(self.resolved, indent=3))
        right = self.selected()
        self.assertNotEqual(left['manifest_sha256'], right['manifest_sha256'])
        require_equivalent_runtime(left, right)
        right['runtime_configuration']['chain']['cache']['object_backing_mib'] = 0
        with self.assertRaisesRegex(ValueError, 'paired runtime'): require_equivalent_runtime(left, right)

    def test_runtime_cpu_zero_and_parent_affinity(self):
        changed = deepcopy(self.resolved)
        changed['effective']['chain']['scheduler']['control_cpu'] = 0
        changed['projections']['runtime']['chain.scheduler.control_cpu'] = 0
        self.save(changed)
        with patch('runtime_manifest.os.sched_getaffinity', return_value={0, 1}):
            self.assertEqual(bind_manifest(self.path)['runtime_configuration']['chain']['scheduler']['control_cpu'], 0)
        with patch('runtime_manifest.os.sched_getaffinity', return_value={1}), self.assertRaisesRegex(ValueError, 'affinity'):
            bind_manifest(self.path)

    def test_environment_requires_complete_pair_and_drops_inherited_controls(self):
        with self.assertRaises(ValueError): execution_environment(runtime_manifest='/work/input')
        with self.assertRaises(ValueError): execution_environment(runtime_manifest='/work/input', runtime_manifest_sha256='X'*64)
        env = execution_environment(environment={'PATH':'x', 'TXPLANE_RUNTIME_MANIFEST':'inherited'})
        self.assertEqual(env, {'PATH':'x'})

    def test_capability_extension_does_not_relax_original_profile(self):
        old = capabilities('workload', instrumented=False)
        new = dict(old, runtime_configuration_schema=SCHEMA)
        validate_capabilities(old, 'workload', instrumented=False)
        validate_capabilities(new, 'workload', instrumented=False)
        new['configuration']['engine']['memory_backend'] = 'host-mmu'
        with self.assertRaises(ValueError): validate_capabilities(new, 'workload', instrumented=False)

    def test_comparison_preserves_legacy_inputs_and_checks_semantics(self):
        old = capabilities('workload', instrumented=False)
        new = dict(old, runtime_configuration_schema=SCHEMA)
        sources = {label:self.folder/label for label in 'AB'}
        reports = {}; binaries = {label:self.folder/('driver-'+label) for label in 'AB'}
        for label, folder in sources.items():
            folder.mkdir(); (folder/'config.json').write_bytes(self.path.read_bytes())
            reports[label] = dict(configuration_manifest='config.json', execution_config_identity=self.resolved['execution_identity'])
        def probe(binary, mode, **kwargs):
            value = capabilities(mode, instrumented=False)
            if str(binary).endswith('B'): value['runtime_configuration_schema'] = SCHEMA
            return value
        output = self.folder/'pair'; output.mkdir()
        with patch('execution_protocol.probe_capabilities', side_effect=probe):
            bindings, prep = prepare_comparison_runtime(reports, sources, binaries, output, backend='software-mmu')
        self.assertEqual(bindings['A']['mode'], 'legacy-project-resolver')
        self.assertTrue(bindings['A']['legacy_configuration_inputs'])
        self.assertEqual(bindings['B']['mode'], 'frozen-manifest')
        require_equivalent_runtime(bindings['A'], bindings['B'])
        fake = self.folder/'changed-input'; fake.write_text('new')
        bindings['A']['legacy_configuration_inputs'] = {str(fake):'0'*64}
        with self.assertRaisesRegex(ValueError, 'legacy resolver'): verify_manifest(bindings['A'])

    def test_only_both_legacy_ordinary_comparisons_may_remain_unattested(self):
        reports = {'A': {}, 'B': {}}
        binaries = {k:self.folder/('driver-'+k) for k in reports}
        def old_probe(binary, mode, **kwargs): return capabilities(mode, instrumented=False)
        with patch('execution_protocol.probe_capabilities', side_effect=old_probe):
            with self.assertRaisesRegex(ValueError, 'requires archived runtime manifests'):
                prepare_comparison_runtime(reports, {}, binaries, self.folder, backend='software-mmu')
            bindings, _ = prepare_comparison_runtime(reports, {}, binaries, self.folder,
                backend='software-mmu', allow_unbound_legacy=True)
        self.assertEqual(bindings['A']['mode'], 'historical-unbound-legacy')
        self.assertIsNone(bindings['B']['runtime_configuration'])
        require_equivalent_runtime(bindings['A'], bindings['B'])
        validate_runtime({}, bindings['A']); verify_manifest(bindings['A'])
        self.assertFalse(any(k.startswith('TXPLANE_') for k in runtime_environment(bindings['A'])))
        def new_probe(binary, mode, **kwargs):
            value = old_probe(binary, mode)
            if str(binary).endswith('B'): value['runtime_configuration_schema'] = SCHEMA
            return value
        with patch('execution_protocol.probe_capabilities', side_effect=new_probe), \
             self.assertRaisesRegex(ValueError, 'manifest-capable'):
            prepare_comparison_runtime(reports, {}, binaries, self.folder,
                backend='software-mmu', allow_unbound_legacy=True)
        reports['B']['configuration_manifest'] = 'one-side-only.json'
        with self.assertRaises(ValueError):
            prepare_comparison_runtime(reports, {}, binaries, self.folder,
                backend='software-mmu', allow_unbound_legacy=True)

    def test_archived_capabilities_cannot_silently_downgrade(self):
        reports = {k:{'timing_build': {'capabilities': {
            mode:dict(capabilities(mode, instrumented=False), runtime_configuration_schema=SCHEMA)
            for mode in ('t6', 'workload')}}} for k in 'AB'}
        def old_probe(binary, mode, **kwargs): return capabilities(mode, instrumented=False)
        with patch('execution_protocol.probe_capabilities', side_effect=old_probe), \
             self.assertRaisesRegex(ValueError, 'capabilities differ'):
            prepare_comparison_runtime(reports, {}, {'A':'A','B':'B'}, self.folder,
                backend='software-mmu', allow_unbound_legacy=True)

    def test_uniform_wrapper_keeps_only_declared_native_inputs(self):
        spec = importlib.util.spec_from_file_location('build_wrapper_test', ROOT/'scripts/txplane-build.py')
        wrapper = importlib.util.module_from_spec(spec); spec.loader.exec_module(wrapper)
        environment = {'PATH': '/bin', 'TXPLANE_RUNTIME_MANIFEST': str(self.path),
            'TXPLANE_RUNTIME_MANIFEST_SHA256': hashlib.sha256(self.path.read_bytes()).hexdigest(),
            'TXPLANE_CONFIG': 'source.toml', 'TXPLANE_PREPARED_ABI': '/work/abi',
            'TXPLANE_MEMORY_BACKEND': 'host-mmu'}
        with patch.object(sys, 'argv', ['txplane-build.py', 'run', 'driver', '--workload-sequence', 'request', 'output']), \
             patch.object(wrapper, 'prepare_environment', return_value=environment), \
             patch.object(wrapper.os, 'execvpe') as execute:
            wrapper.main()
        actual = execute.call_args.args[2]
        self.assertEqual({key for key in actual if key.startswith('TXPLANE_')},
            {'TXPLANE_RUNTIME_MANIFEST', 'TXPLANE_RUNTIME_MANIFEST_SHA256', 'TXPLANE_MEMORY_BACKEND'})
        self.assertEqual(actual['TXPLANE_MEMORY_BACKEND'], 'host-mmu')
        with patch.object(sys, 'argv', ['txplane-build.py', 'cargo', 'check']), \
             patch.object(wrapper, 'prepare_environment', return_value=environment), \
             patch.object(wrapper.os, 'execvpe') as execute:
            wrapper.main()
        from build_tools.native_build_policy import HOST_RUSTFLAGS, FLAGS, supported_host
        expected = dict(environment)
        if supported_host(): expected[HOST_RUSTFLAGS] = ' '.join(FLAGS)
        self.assertEqual(execute.call_args.args[2], expected)

    def test_process_record_separates_preparation_and_child(self):
        result = ProcessResult(0, 50, 'pidfd', 100, 150)
        evidence = process_record(result, preparation_started_ns=20)
        self.assertEqual(evidence['preparation_elapsed_ns'], 80)
        self.assertEqual(evidence['process_elapsed_ns'], 50)
        self.assertEqual(evidence['preparation_and_process_ns'], 130)


if __name__ == '__main__': unittest.main()
