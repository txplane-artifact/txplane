"""Synthetic tamper fixtures for the strict group and declaration readers.

No fixture here is production evidence or grants real experiment coverage.
"""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import control_cover as cover
from test_control_cover import function_txar, sample


def group_log():
    binding = '0@7@1@0@' + '@'.join(['a' * 64] * 4)
    plan = ('txplane-suite4-observation-v1;frame_count=1;root_slot=0;domain_load_handle=1;'
            'domain_members=0,1,2;loaded_members=0,1;member_bases=0@0,1@4096,2@8192;'
            'member_stacks=0@4096,1@8192,2@12288;member_heaps=0@2048,1@6144;'
            'link_bindings=6;domain_span=12288;returned=- '
            'txplane-suite4-entry-bindings-v1;entries=' + binding)
    event = repr('t6_group_call caller=group_caller callee=group_callee '
                 'argument=7 result=8 cross_member_pointer_supported=1\n')
    return ('package_hash=abc package_member_count=3 dependency_count=1\n'
            'deploy: status=Committed tx=1\n'
            'invoke: status=Committed tx=2 kcalls=2 cross_domain_calls=0 native_instructions=20 ' + plan + '\n'
            'invoke: event_text=' + event + '\n'
            'invoke_repeat_2: status=Committed tx=3 kcalls=2 cross_domain_calls=0 native_instructions=15 ' + plan + '\n'
            'invoke_repeat_2: event_text=' + event + '\n'
            'TXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 fallback_count=0 invocation_count=2\n').encode()


def raw_fixture(root):
    """Isolate group raw verification; the existing strict tests cover its parent gate."""
    child = root / 't6-t8-results/runs/stable-final'
    child.mkdir(parents=True)
    bpa, kernel = b'synthetic group BPA', b'synthetic kernel'
    (child / 'txplane_trust_group.bpa').write_bytes(bpa)
    (child / 'kernel-stable-v1.elf').write_bytes(kernel)
    item = lambda name, data: dict(path='/old/location/' + name, size=len(data), sha256=cover.sha(data))
    manifest = dict(build=dict(trust_group='PASS', kernel='PASS'), build_profile='release',
                    contracts=dict(trust_group=dict(bpa=item('txplane_trust_group.bpa', bpa))),
                    kernels=[dict(item('kernel-stable-v1.elf', kernel), role='v1', profile='release-lto')])
    (child / 'artifact-manifest.json').write_text(json.dumps(manifest))
    log = group_log()
    for subrun in ('a', 'b'):
        (child / f'run-generated-trust-group-{subrun}.log').write_bytes(log)
    common = dict(schema='txplane.host.raw-event.v1', run_id='stable-final', source_commit='a'*40,
                  producer='vm-host', backend='TxPlaneRv32', build_profile='release',
                  kernel_profile='release-lto', configured_backend_count=1, fallback_count=0,
                  transaction_id=2, artifact_sha256=cover.sha(bpa), kernel_sha256=cover.sha(kernel))
    parsed = cover.group_run(log)
    events = []
    for subrun in ('a', 'b'):
        event = dict(common, case='T6GeneratedGroupCallLowering', scenario_id='suite4-generated-group-call-lowering',
                     receipt_status='Committed', caller='group_caller', callee='group_callee', argument=7,
                     first_result=8, repeat_result=8, callee_invocations=2, first_path='group-link',
                     repeat_path='group-link', caller_heap_base=6144, callee_heap_base=2048,
                     cross_member_pointer_supported=1, independent_runs=2, native_instructions=70,
                     receipt_digest=cover.text_digest(*(parsed['receipt_rows'] * 2)),
                     subrun_id=subrun, subrun_log_sha256=cover.sha(log))
        event.update({f'run_{subrun}_{key}': parsed[key] for key in
                      ('layout_digest', 'pointer_digest', 'result_digest')})
        event.update({f'run_{subrun}_{kind}_invocations': 1 for kind in ('cold', 'warm')})
        events.append(event)
    minimal = dict(common, case='T6MinimalSameDomainLoadSet', scenario_id='suite4-minimal-same-domain-load-set',
                   domain_load_handle=1, domain_member_indices='0,1,2', loaded_members='0,1',
                   unmapped_members=2, member_2_same_domain=1, same_domain_hole=1,
                   layout_digest=parsed['layout_digest'])
    reseal(child, [events, [minimal]])
    return child


def reseal(child, groups):
    records = []
    for events, (case, (suffix, scenario, count)) in zip(groups, cover.GROUP_CASES.items()):
        raw_name = 'host-observer-t6-' + suffix + '.raw.jsonl'
        raw = b''.join((json.dumps(event, sort_keys=True) + '\n').encode() for event in events)
        (child / raw_name).write_bytes(raw)
        record = dict(schema='txplane.acceptance.observer.v1', case=case, run_id='stable-final',
                      source_commit='a'*40, source='host-observer', scenario_id=scenario,
                      raw_evidence_file=raw_name, raw_evidence_sha256=cover.sha(raw), raw_event_count=count)
        for event in events:
            record.update({key: value for key, value in event.items() if key not in
                           {'schema', 'case', 'run_id', 'source_commit', 'scenario_id', 'producer',
                            'subrun_id', 'subrun_log_sha256'}})
            if 'subrun_id' in event:
                record['run_' + event['subrun_id'] + '_log_sha256'] = event['subrun_log_sha256']
        record['evidence_digest'] = cover.sha(''.join(f'{key}={record[key]}\n' for key in sorted(record)).encode())
        records.append('TXPLANE_ACCEPTANCE_OBSERVATION ' + ' '.join(f'{key}={record[key]}' for key in sorted(record)))
    (child / 't6-host-observer.records').write_text('\n'.join(records) + '\n')


class GroupRawReaderTests(unittest.TestCase):
    def test_real_member_transfer_required_not_ordinary_local_jump(self):
        original = group_log()
        cover.group_run(original)
        cover.group_run(original.replace(b'0@7@1@0@', b'0@0@1@0@'))
        for old, new in ((b'link_bindings=6', b'link_bindings=0'),
                         (b'loaded_members=0,1', b'loaded_members=1'),
                         (b'cross_domain_calls=0', b'cross_domain_calls=1'),
                         (b'caller=group_caller callee=group_callee', b'caller=group_caller callee=group_caller'),
                         (b'0@2048,1@6144', b'0@2048,1@2048'),
                         (b'1@4096,2@8192', b'1@0,2@8192')):
            with self.subTest(old=old), self.assertRaises(ValueError):
                cover.group_run(original.replace(old, new))

    def test_raw_claims_are_recomputed_even_when_resealed(self):
        with tempfile.TemporaryDirectory() as tmp, patch('control_strict.verify_t6') as parent:
            root = Path(tmp)
            child = raw_fixture(root)
            verdict = dict(status='PASS', t10_cases=46, source_commit='a'*40)
            self.assertEqual(cover.group_coverage(root, verdict), cover.GROUP_TARGETS)
            parent.assert_called_with(root, 'a'*40)
            files = ['generated-group-call', 'minimal-load-set']
            groups = [[json.loads(line) for line in (child / ('host-observer-t6-'+name+'.raw.jsonl')).read_text().splitlines()]
                      for name in files]
            groups[0][0]['first_result'] = 9
            reseal(child, groups)
            with self.assertRaisesRegex(ValueError, 'actual runner observations'):
                cover.group_coverage(root, verdict)

    def test_group_artifact_and_log_cannot_be_borrowed(self):
        with tempfile.TemporaryDirectory() as tmp, patch('control_strict.verify_t6'):
            root = Path(tmp)
            child = raw_fixture(root)
            verdict = dict(status='PASS', t10_cases=46, source_commit='a'*40)
            path = child / 'run-generated-trust-group-b.log'
            path.write_bytes(path.read_bytes().replace(b'native_instructions=15', b'native_instructions=16'))
            with self.assertRaisesRegex(ValueError, 'actual runner observations|raw runner log'):
                cover.group_coverage(root, verdict)
            (child / 'txplane_trust_group.bpa').write_bytes(b'different package')
            with self.assertRaisesRegex(ValueError, 'source-built artifact changed'):
                cover.group_coverage(root, verdict)
            with self.assertRaisesRegex(ValueError, 'incomplete strict run'):
                cover.group_coverage(root, dict(verdict, status='INCOMPLETE'))


class DeclarationRawReaderTests(unittest.TestCase):
    def test_scheduled_rejections_require_distinct_wire_artifacts_and_raw_activations(self):
        with tempfile.TemporaryDirectory() as tmp:
            child = Path(tmp)
            positive = function_txar()
            (child / 'direct_output_success.txar').write_bytes(positive)
            refs = []
            for label, abi in (('missing-declaration', None), ('wrong-hcall-abi', 1)):
                artifact = bytearray(function_txar((cover.SHA256_HCALL, abi or cover.STABLE_HCALL_ABI)))
                if abi is None:
                    struct.pack_into('<3I', artifact, 40 + 80, 0, 0, 0)
                prefix = 'direct_output_success.' + label
                raw = dict(schema='txplane.t10.direct-hcall-activation-rejection.v2', hcall_abi=abi,
                           stage='set_block_height',
                           function_artifact_sha256=cover.sha(artifact), transaction_id=None,
                           status='Rejected(InvalidAbi)', error_code='InvalidAbi',
                           error_message='Suite 4 FUNCTION 800 reachable HCALL lacks a Stable V1 artifact requirement: 0x83000001',
                           config_version_before=1, config_version_after=2,
                           scheduled_updates_before=0, scheduled_updates_after=1,
                           active_height_retained=True,
                           execution_errors=[], vm_events=[], executions=0, object_id=1000,
                           object_version=0, object_bytes='07000000')
                data = json.dumps(raw).encode()
                (child / (prefix + '.txar')).write_bytes(artifact)
                (child / (prefix + '.json')).write_bytes(data)
                refs.append(dict(hcall_abi=abi, function_artifact_sha256=cover.sha(artifact),
                                 artifact_file=prefix+'.txar', activation_file=prefix+'.json', activation_sha256=cover.sha(data)))
            proof = dict(observations=[dict(declaration_rejections=refs, function_artifact_sha256=cover.sha(positive))])
            self.assertEqual(cover.declaration_rejections(child, proof), cover.MODULE_ABI_TARGETS)
            raw['status'] = 'Committed'
            data = json.dumps(raw).encode()
            (child / refs[1]['activation_file']).write_bytes(data)
            refs[1]['activation_sha256'] = cover.sha(data)
            with self.assertRaisesRegex(ValueError, 'before execution/effects'):
                cover.declaration_rejections(child, proof)
            raw['status'] = 'Rejected(InvalidAbi)'
            raw['config_version_after'] = 3
            data = json.dumps(raw).encode()
            (child / refs[1]['activation_file']).write_bytes(data)
            refs[1]['activation_sha256'] = cover.sha(data)
            with self.assertRaisesRegex(ValueError, 'before execution/effects'):
                cover.declaration_rejections(child, proof)


if __name__ == '__main__':
    unittest.main()
