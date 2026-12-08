"""R04 gate/fee mutation tests. Synthetic records are not VM evidence."""
from copy import deepcopy
import json
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_g3_r04_admission as admission
from e07_g3_matrix import PLACEMENTS, r04_matrix
from e07_g3_mixed_trace import HOST_ID, attribution_fields, packet_size, reprice
from e07_security import sha
from e07_g3_mixed import compute, data_objects, digest_value, root_payload, verify as verify_mixed


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))


def input_fixture(root):
    roles, identities = {}, {}
    settings = dict(memory_backend='software-mmu', interpreter_loop='reference-with-step-quiet',
                    toolchain={'fixture': 'unit-only'}, optimization={'opt': '3'},
                    resource_budgets={'protocol.objects.grant_history_rows': 256})
    for role in ('nr', 'gs', 'mixed'):
        build = root / role
        write(build / 'build-options.json', dict(configuration=dict(projections=dict(abi=settings['resource_budgets']))))
        write(build / 'compile-profile.json', dict(environment=settings['optimization']))
        write(build / 'toolchains.json', dict(toolchains=settings['toolchain']))
        write(build / 'resolved.json', dict(schema='txplane.e07.g3-mixed-build.v5' if role == 'mixed' else 'unit-fixture',
            source={'unit.rs': 'same-frozen-unit-source'}, compiled_probe='off',
            files={path.name: sha(path) for path in build.iterdir()}))
        roles[role] = str(build)
        identities[str(build)] = sha(build / 'resolved.json')
    config = dict(protocol_version=4, mode='four-positions', builds=roles)
    return dict(schema=admission.INPUT_SCHEMA, config=config, builds=identities,
                common_settings=settings, evidence={})


def statistics_fixture(version=4):
    scenarios = r04_matrix(version)
    cells = len(scenarios) * 48
    return dict(schema=f'txplane.e07.g3-x5-statistics.v{version}', status='PASS', mode='four-positions',
        scenario_count=len(scenarios), cell_count=cells, steady_sample_count=100*cells, cold_sample_count=cells,
        warmup_sample_count=2*cells, results=[dict(scenario={'id': scenario.id},
            block_steady_ms={placement: [2.0] * 12 for placement in PLACEMENTS},
            block_cold_ms={placement: [3.0] * 12 for placement in PLACEMENTS}) for scenario in scenarios])


def admission_fixture(version=4):
    return dict(schema='txplane.e07.g3-r04-admission.v2' if version == 4 else 'txplane.e07.g3-r04-admission.v1', protocol_version=version,
                gates={name: 'PASS' for name in admission.SEMANTIC_GATES + admission.DELIVERY_GATES})


def fee_fixture(rounds=4096):
    s, limit, transaction = 1024, 1000000, 1000
    data = [bytes(256)] * 4 + [bytes([10, 0, 0, 0])]
    request = dict(vectors=[dict(family='e07-g3-mixed-v4')], genesis=dict(objects=[
        dict(id=101 + i, data_hex=body.hex()) for i, body in enumerate(data)]))
    host_gas = 1 + packet_size(s) + 8 * rounds
    # 100*1 + 5*3 + 2*4 instruction gas, public STAGE 256 and
    # 1+4-byte return+4-byte declared counter material. No body scan fee
    # inferred from S: scan instructions are counted by the actual meter.
    spent = 123 + 256 + 9 + host_gas
    hcalls = [[HOST_ID, packet_size(s), 0, True], [0x84000001, 0, 0, True]]
    execution = dict(limit=limit,
        before=dict(objects=[dict(id=101 + i, value=dict(byte_len=len(body), prefix_hex=body[:4].hex()))
                             for i, body in enumerate(data)]),
        receipt=dict(transaction=transaction, status='Committed', gas=spent,
                     fee=dict(object=90, gas=spent, amount=spent), events=[]),
        observations=dict(input=dict(objects=[dict(id=101 + i, length=len(body)) for i, body in enumerate(data)]),
            termination=[dict(transaction=transaction, **{'class': 'Completed'}, gas_left=limit - spent)],
            meters=[dict(transaction=transaction, instructions=[100, 5, 2], hcalls=hcalls)],
            vm=[dict(kind='HcallCharge', call=row[0], a0=row[1], a1=row[2], status=1, gas_left=limit - 123)
                for row in hcalls] + [dict(kind='EffectStageWrites', ids=[4], bits=[True])],
            effects=[dict(objects=[dict(id=4, operation='Update', length=4, data=[12, 0, 0, 0], ownership=None)])]))
    return execution, request


def mixed_fixture(directory, mutation=None):
    """A tiny sealed parser fixture, never registered as actual measurement."""
    data = data_objects(1024, 0)
    words = list(struct.unpack('<68I', bytes.fromhex(root_payload(data, 8, 4, 0))))
    base = sum(value for body in data for value, in struct.iter_unpack('<I', body)) & 0xffffffff
    if mutation in ('omit-object', 'omit-last-word', 'omit-rounds'):
        if mutation == 'omit-object':
            base -= sum(value for value, in struct.iter_unpack('<I', data[-1]))
        elif mutation == 'omit-last-word':
            base -= struct.unpack('<I', data[-1][-4:])[0]
        rounds = 1 if mutation == 'omit-rounds' else 8
        words[4:8] = [compute((base & 0xffffffff) ^ (words[3] + i), rounds) for i in range(4)]
    payload = struct.pack('<68I', *words).hex()
    bodies = [*data, bytearray(struct.pack('<I', 10))]
    genesis = [dict(id=101 + i, type_id=61449 if i == 4 else 61450, data_hex=body.hex())
               for i, body in enumerate(bodies)]
    from domain_oracle import member_artifacts
    digest = '01' * 32
    artifacts = member_artifacts(digest, ('e07_a','e07_b1'))
    types = {61449: 0x80000000, 61450: 0x80000001}
    deployment = dict(bpa_sha256=digest, modules=[
        dict(name='e07_a', artifact_id=artifacts['e07_a'], declared_domain_id=1, type_bindings=[], create_set=[]),
        dict(name='e07_b1', artifact_id=artifacts['e07_b1'], declared_domain_id=2,
             type_bindings=list(types.items()), create_set=list(types.values()))])
    before = [dict(id=obj['id'], value=digest_value(body, 1, types[obj['type_id']]))
              for obj, body in zip(genesis, bodies)]
    # A deliberately omitted child call can still produce a self-consistent
    # receipt, checksum and ledger state; the registered N oracle must reject it.
    final_counter = 16 if mutation == 'omit-call' else 18
    after = deepcopy(before)
    after[-1]['value'] = digest_value(struct.pack('<I', final_counter), 2, types[61449])
    spec = dict(role='sample', payload_hex=payload, transaction_id=1000)
    request = dict(genesis=dict(objects=genesis), vectors=[dict(id='MIX-1024-8-4', family='e07-g3-mixed-v5', probe='off',
        recipe=dict(parameters=dict(S=1024, R=8, N=4), steps=[spec]))])
    write(directory / 'request.json', request)
    receipt = dict(transaction=1000, status='Committed', changed=[105], created=[], deleted=[], events=[],
        cross_domain_calls=8, gas=9, fee={'amount': 9}, trace=['txplane-suite4-result-v1;returned=' + struct.pack('<I', final_counter).hex()])
    execution = dict(receipt=receipt, observations={},
        before=dict(objects=before, bindings=[], gas=dict(version=1, balance=100)),
        after=dict(objects=after, bindings=[], gas=dict(version=2, balance=91)))
    rows = [dict(record_type='header', seed_deployment=deployment, memory_backend='software-mmu', interpreter_loop='reference-with-step-quiet',
                 capabilities=dict(compiled_g3_probe='off'), request=request, request_sha256=sha(directory / 'request.json'),
                 abi_suite_id=7, backend='production-txplane-rv32'),
            dict(vector_id='MIX-1024-8-4', executions=[dict(role='sample', execution=execution,
                                                         e07_service_ns=100, g3_thread_cpu_ns=90)])]
    raw = b''.join((json.dumps(row) + '\n').encode() for row in rows)
    footer = dict(record_type='footer', completed=True, vector_count=1, transcript_sha256=hashlib.sha256(raw).hexdigest())
    (directory / 'raw.jsonl').write_bytes(raw + (json.dumps(footer) + '\n').encode())


class R04AdmissionTests(unittest.TestCase):
    def test_full_diagnostics_reuse_only_matching_capacity_processes(self):
        from e07_g3_defined_capacity import POLICY
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for place in PLACEMENTS:
                for point in ('MIX-1048576-1-1', 'MIX-1024-4096-1'):
                    write(root/'capacity'/point/place/'source.json', [point, place, 'off'])
                for probe in ('off','trace'):
                    write(root/'capacity/boundary/N64'/place/probe/'source.json', ['MIX-1024-1-64', place, probe])
            with patch.object(admission, 'cell') as launch, patch('e07_g3_capacity.run_cell') as boundary, \
                 patch('e07_g3_capacity.verify_rejection'), patch.object(admission,'analyze'), \
                 patch.object(admission,'semantic_fingerprint', return_value={}), patch.object(admission,'write'):
                rows = admission.run_diagnostics(root/'off', root/'trace', root/'diagnostics', 2,
                                                 capacity_policy=POLICY, share_capacity=True)
            self.assertEqual(len(rows), 24)
            self.assertEqual(launch.call_count, 32)
            boundary.assert_not_called()
            shared = list((root/'diagnostics').rglob('source.json'))
            self.assertEqual(len(shared), 16)
            for copied in shared:
                self.assertEqual(json.loads(copied.read_bytes()), list(copied.relative_to(root/'diagnostics').parts[:-1]))

    def test_context_fault_labels_cannot_reuse_code_or_retimed_execution(self):
        from e07_g3_context_faults import distinct_fault, executable_digest, fault_trace_digest
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            binary=bytearray(136);binary[:6]=b'\x7fELF\x01\x01'
            struct.pack_into('<I',binary,32,52);struct.pack_into('<HH',binary,46,40,2)
            struct.pack_into('<10I',binary,92,0,1,4,0xf8000000,132,4,0,0,4,0)
            binary[132:]=bytes.fromhex('13000000')
            (root/'a.elf').write_bytes(binary)
            (root/'b.elf').write_bytes(binary+b'changed non-executable metadata')
            self.assertEqual(executable_digest(root/'a.elf'),executable_digest(root/'b.elf'))
            obs=dict(vm=[{'kind':'EcallEnter','call':0x708}],termination=[{'class':'UserError'}],
                     meters=[dict(instructions=[1,0,0],hcalls=[],traps=[],g3_pc_counts=[[1,0,4096,1]])])
            rows=[{'run_id':'missing'},dict(executions=[dict(e07_service_ns=1,execution={'observations':obs})])]
            changed=deepcopy(rows);changed[0]['run_id']='corrupt';changed[1]['executions'][0]['e07_service_ns']=99
            self.assertEqual(fault_trace_digest(rows),fault_trace_digest(changed))
            proof=dict(executable_sha256=executable_digest(root/'a.elf'),execution_sha256=fault_trace_digest(rows))
            with self.assertRaisesRegex(ValueError,'same executable'):
                distinct_fault(dict(proof,fault='corrupt'),[dict(proof,fault='missing')])
            with self.assertRaisesRegex(ValueError,'same actual execution'):
                distinct_fault(dict(proof,executable_sha256='another-code'),[proof])

    def test_context_actual_compiler_features_and_source_must_match_fault(self):
        from e07_g3_context_faults import verify_build
        from e07_g3_build_profile import ENV
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);base=root/'base';context=root/'context';cell=context/'grant-shape-missing'
            cell.mkdir(parents=True);base.mkdir()
            (context/'e07_grant_shape.rs').write_text('// unit-only frozen source\n')
            source={'kernel/src/e07_grant_shape.rs':sha(context/'e07_grant_shape.rs')}
            write(context/'source.json',source);write(base/'resolved.json',{'source':source})
            write(context/'build-configuration.json',{'unit-only':True})
            write(base/'build-options.json',{'configuration':{'unit-only':True}})
            features='e07-gs-static,e07-context-missing,e07-stage-trace'
            write(cell/'identity.json',dict(kernel_feature=features,kernel={'path':str(cell/'kernel.elf')}))
            commands=[dict(argv=['make','-C',str(root/'kernel'),'FEATURES='+features,
                        'CARGO_TARGET_DIR='+str(root/'cache'),'KERNEL_ELF='+str(cell/'kernel.elf'),'all'],
                        cwd=str(root),environment=dict(ENV,CARGO_NET_OFFLINE='true'),exit_code=0,outcome='finished'),
                      dict(exit_code=0,outcome='finished'),dict(exit_code=0,outcome='finished')]
            commands[0]['argv'][3]='FEATURES=e07-gs-static,e07-context-corrupt,e07-stage-trace'
            write(cell/'commands.json',commands)
            with self.assertRaisesRegex(ValueError,'actual context compilation'):
                verify_build(cell,'grant-shape','missing',base)
            commands[0]['argv'][3]='FEATURES='+features;commands[0]['exit_code']=1
            write(cell/'commands.json',commands)
            with self.assertRaisesRegex(ValueError,'successful build'):
                verify_build(cell,'grant-shape','missing',base)
            (context/'e07_grant_shape.rs').write_text('// changed source\n')
            with self.assertRaisesRegex(ValueError,'adapter source differs'):
                verify_build(cell,'grant-shape','missing',base)

    def test_archive_raw_mirror_does_not_change_registered_sampling_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            timed = root / 'timed'
            expected = {}
            for name in ('request.json', 'raw.jsonl', 'host.json'):
                relative = 'MIX-1024-1-1/00/kernel-builtin/' + name
                write(timed / relative, {'unit-only': name})
                write(timed / 'raw' / relative, {'unit-only': name})
                expected[relative] = sha(timed / relative)
            evidence = {'files': admission.inventory(root)}
            self.assertEqual(admission.bound_raw_inventory(root, evidence, timed, expected), expected)
            # The mirror stays intact; corruption of the original still fails.
            original = timed / 'MIX-1024-1-1/00/kernel-builtin/raw.jsonl'
            original.write_text('changed original\n')
            with self.assertRaisesRegex(ValueError, 'sampled file changed'):
                admission.bound_raw_inventory(root, evidence, timed, expected)
            original.unlink()
            with self.assertRaises(FileNotFoundError):
                admission.bound_raw_inventory(root, evidence, timed, expected)

    def test_archive_sampling_inventory_cannot_escape_or_name_unsealed_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            timed = root / 'timed'
            write(timed / 'cell/raw.jsonl', {'unit-only': True})
            digest = sha(timed / 'cell/raw.jsonl')
            with self.assertRaisesRegex(ValueError, 'relative evidence path'):
                admission.bound_raw_inventory(root, {'files': {}}, timed, {'../raw.jsonl': digest})
            with self.assertRaisesRegex(ValueError, 'not sealed at its original path'):
                admission.bound_raw_inventory(root, {'files': {}}, timed, {'cell/raw.jsonl': digest})

    def test_context_gs_only_requires_no_synthetic_build_and_default_stays_both(self):
        from e07_g3_context_faults import selected_builds
        self.assertEqual(selected_builds(None, '/fixture/gs', ('grant-shape',)),
                         [('grant-shape', Path('/fixture/gs'))])
        self.assertEqual([rule for rule, _ in selected_builds('/fixture/synth', '/fixture/gs',
                         ('synthetic', 'grant-shape'))], ['synthetic', 'grant-shape'])
        with self.assertRaisesRegex(ValueError, 'missing selected context build'):
            selected_builds(None, '/fixture/gs', ('synthetic', 'grant-shape'))

    def test_real_scope_failure_preserves_completed_real_rules_and_never_launches_old_synthetic(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            spec = input_fixture(root)
            config = spec['config']
            current_source = {'unit.rs': 'same-frozen-unit-source'}
            configuration = json.loads((root / 'gs/build-options.json').read_text())['configuration']
            def nr(build, output, **kwargs):
                write(output / 'unit-producer-stub.json', {'unit-only': True})
            def gs(build, base_request, output, **kwargs):
                write(output / 'unit-producer-stub.json', {'unit-only': True})
            with patch('build_storage.source_identity', return_value=current_source), \
                 patch('configured_build.options', return_value={'configuration': configuration}), \
                 patch.object(admission, 'trace_build', side_effect=lambda item, off: Path(item['path']).parent), \
                 patch('e07_security_nr.run', side_effect=nr) as run_nr, \
                 patch('opt009_grant_shape.run', side_effect=gs) as run_gs, \
                 patch.object(admission, 'verify_real_rules', return_value={'unit-only': True}), \
                 patch('e07_g3_context_faults.run', side_effect=ValueError('unit scope failure')) as context, \
                 patch('e07_g3_gs_overwide.run') as overwide:
                with self.assertRaisesRegex(ValueError, 'unit scope failure'):
                    admission.real_evidence(config, {role: config['builds'][role] for role in ('nr', 'gs')}, root / 'gates', cpu=3)
            self.assertEqual([(call.kwargs['contracts'], call.kwargs['calls']) for call in run_nr.call_args_list],
                             [(2, 1), (2, 8), (5, 8)])
            self.assertEqual(run_gs.call_args.kwargs['points'], [(4, 1), (16, 1), (64, 1), (16, 8)])
            self.assertIsNone(context.call_args.args[1])
            self.assertEqual(context.call_args.kwargs['rules'], ('grant-shape',))
            overwide.assert_not_called()
            references = json.loads((root / 'gates/references.json').read_text())
            self.assertEqual(set(references), {'real-rules'})
            report = json.loads((root / 'gates/verification.json').read_text())
            self.assertEqual((report['status'], report['phase']), ('FAIL', 'real-scope'))
            self.assertFalse(report['formal_timing_eligible'])
            sealed = json.loads(Path(references['real-rules']['path']).read_text())
            self.assertEqual(sealed['builds'], spec['builds'])
            self.assertEqual(len(sealed['cells']), 16)

    def test_real_gate_construction_rejects_source_drift_before_producers_run(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            spec = input_fixture(root)
            configuration = json.loads((root / 'gs/build-options.json').read_text())['configuration']
            with patch('build_storage.source_identity', return_value={'unit.rs': 'changed-source'}), \
                 patch('configured_build.options', return_value={'configuration': configuration}), \
                 patch('e07_security_nr.run') as run_nr:
                with self.assertRaisesRegex(ValueError, 'source differs from frozen build'):
                    admission.real_evidence(spec['config'], {'nr': root / 'nr', 'gs': root / 'gs'}, root / 'gates')
            run_nr.assert_not_called()
            self.assertFalse((root / 'gates').exists())

    def test_omitting_object_last_word_rounds_or_real_call_fails_independent_oracle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            baseline = root / 'baseline'
            mixed_fixture(baseline)
            self.assertEqual(verify_mixed(baseline)['status'], 'PASS')
            for mutation in ('omit-object', 'omit-last-word', 'omit-rounds', 'omit-call'):
                directory = root / mutation
                mixed_fixture(directory, mutation)
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    verify_mixed(directory)

    def test_unprovided_gates_never_become_pass_from_a_label(self):
        with tempfile.TemporaryDirectory() as temp:
            spec = input_fixture(Path(temp))
            spec.update(status='PASS', sampling_eligible=True, formal_timing_eligible=True)
            report = admission.audit(spec)
            self.assertFalse(report['sampling_eligible'])
            self.assertFalse(report['formal_ready'])
            self.assertEqual(set(report['gates'].values()), {'MISSING'})
            self.assertEqual(set(report['gaps']), set(admission.SEMANTIC_GATES + admission.DELIVERY_GATES))

    def test_handwritten_evidence_pass_does_not_supply_any_raw(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            spec = input_fixture(root)
            proof = root / 'proof'
            write(proof / 'status.json', dict(status='PASS', samples=216000))
            spec['evidence']['mixed-capacity'] = admission.seal(proof, 'mixed-capacity', spec['builds'], cells=[])
            result = admission.audit(spec)
            self.assertEqual(result['gates']['mixed-capacity'], 'FAIL')
            self.assertFalse(result['sampling_eligible'])

    def test_common_configuration_is_verified_from_all_builds(self):
        with tempfile.TemporaryDirectory() as temp:
            spec = input_fixture(Path(temp))
            spec['common_settings']['resource_budgets']['protocol.objects.grant_history_rows'] = 512
            with self.assertRaisesRegex(ValueError, 'resource configuration'):
                admission.audit(spec)

    def test_mixed_build_must_be_current_configured_version(self):
        with tempfile.TemporaryDirectory() as temp:
            spec = input_fixture(Path(temp))
            build = Path(spec['config']['builds']['mixed'])
            manifest = json.loads((build / 'resolved.json').read_text())
            manifest['schema'] = 'txplane.e07.g3-mixed-build.v3'
            write(build / 'resolved.json', manifest)
            spec['builds'][str(build)] = sha(build / 'resolved.json')
            with self.assertRaisesRegex(ValueError, 'build v5'):
                admission.audit(spec)

    def test_rehashed_status_cannot_hide_changed_raw_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write(root / 'cell' / 'raw.jsonl', {'unit-only': 1})
            proof = admission.seal(root, 'mixed-capacity', {'build': 'sealed'}, cells=[])
            write(root / 'cell' / 'raw.jsonl', {'unit-only': 2})
            with self.assertRaisesRegex(ValueError, 'evidence bytes changed'):
                admission.load_evidence(proof, 'mixed-capacity', {'build': 'sealed'})

    def test_raw_cannot_escape_manifest_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ('../elsewhere', '/tmp/elsewhere'):
                with self.assertRaisesRegex(ValueError, 'relative evidence path'):
                    admission.raw_cell(root, {'files': {}}, name)
            (root / 'cell').mkdir()
            with self.assertRaisesRegex(ValueError, 'unsealed raw evidence'):
                admission.raw_cell(root, {'files': {}}, 'cell')

    def test_complete_statistics_do_not_replace_delivery(self):
        report = admission_fixture()
        report['gates']['clean-regression'] = 'MISSING'
        report['formal_ready'] = True
        acceptance = admission.finalize(report, statistics_fixture())
        self.assertTrue(acceptance['sampling_eligible'])
        self.assertFalse(acceptance['formal_timing_eligible'])
        self.assertEqual(acceptance['gaps'], ['clean-regression'])

    def test_reduced_revision_binds_admission_counts_and_keeps_all_gates(self):
        frozen = admission_fixture() | dict(sampling_revision=2)
        stats = statistics_fixture() | dict(sampling_revision=2)
        stats['steady_sample_count'] = stats['cell_count'] * 20
        result = admission.finalize(frozen, stats)
        self.assertTrue(result['formal_timing_eligible'])
        self.assertEqual(result['planned_successful_steady_transactions'], stats['steady_sample_count'])
        for bad in (statistics_fixture(), stats | dict(sampling_revision=1),
                    stats | dict(steady_sample_count=stats['steady_sample_count'] - 1)):
            self.assertFalse(admission.finalize(frozen, bad)['formal_timing_eligible'])
        self.assertFalse(admission.finalize(admission_fixture(), stats)['formal_timing_eligible'])
        frozen['gates']['clean-regression'] = 'MISSING'
        self.assertFalse(admission.finalize(frozen, stats)['formal_timing_eligible'])

    def test_admission_records_the_preregistered_sampling_revision(self):
        with tempfile.TemporaryDirectory() as temp:
            spec = input_fixture(Path(temp))
            spec['config']['sampling_revision'] = 2
            self.assertEqual(admission.audit(spec)['sampling_revision'], 2)
            with self.assertRaisesRegex(ValueError, 'sampling preregistration'):
                admission.audit(spec, spec['config'] | dict(sampling_revision=1))

    def test_every_sample_count_cold_and_finite_value_is_required(self):
        baseline = statistics_fixture()
        self.assertTrue(admission.finalize(admission_fixture(), baseline)['formal_timing_eligible'])
        for key in ('steady_sample_count', 'warmup_sample_count', 'cold_sample_count'):
            bad = deepcopy(baseline)
            bad[key] -= 1
            self.assertFalse(admission.finalize(admission_fixture(), bad)['formal_timing_eligible'])
        for field in ('block_cold_ms', 'block_steady_ms'):
            bad = deepcopy(baseline)
            bad['results'][0][field]['kernel-builtin'][0] = float('inf')
            self.assertFalse(admission.finalize(admission_fixture(), bad)['formal_timing_eligible'])

    def test_changed_gate_denominator_is_rejected(self):
        report = admission_fixture()
        del report['gates']['real-scope']
        with self.assertRaisesRegex(ValueError, 'denominator'):
            admission.finalize(report, statistics_fixture())

    def test_pre_sampling_archive_cannot_admit_a_future_batch(self):
        with self.assertRaisesRegex(ValueError, 'post-sampling batch binding'):
            admission.verify_archive(Path('/tmp'), {}, {})

    def test_delivery_cannot_relabel_another_sampled_batch_or_replace_semantics(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            spec = input_fixture(root)
            frozen = admission.audit(spec)
            binding = dict(schema='txplane.e07.g3-r04-batch-binding.v1', config=spec['config'],
                plan_sha256='current-plan', numerical_statistics_sha256='current-statistics',
                raw_inventory={}, raw_inventory_sha256=admission.canonical_digest({}))
            delivery = dict(schema='txplane.e07.g3-r04-delivery-input.v1', batch_binding=binding, evidence={})
            path = root / 'delivery.json'
            write(path, delivery)
            result = admission.verify_delivery(admission.reference(path), binding, frozen)
            self.assertFalse(result['formal_ready'])
            self.assertEqual(set(result['gates'].values()), {'MISSING'})
            wrong = deepcopy(binding)
            wrong['plan_sha256'] = 'another-batch'
            with self.assertRaisesRegex(ValueError, 'this sampled batch'):
                admission.verify_delivery(admission.reference(path), wrong, frozen)
            delivery['evidence'] = {'mixed-capacity': {'status': 'PASS'}}
            write(path, delivery)
            with self.assertRaisesRegex(ValueError, 'replace frozen semantic'):
                admission.verify_delivery(admission.reference(path), binding, frozen)

    def test_registered_diagnostics_include_every_large_axis_endpoint(self):
        self.assertEqual(len(set(admission.DIAGNOSTIC_POINTS)), 6)
        self.assertTrue(set(admission.CAPACITY_POINTS) <= set(admission.DIAGNOSTIC_POINTS))
        self.assertEqual(len(admission.WORD_CASES), 13)

    def test_host_fee_uses_actual_size_rounds_and_private_counter_stage(self):
        execution, request = fee_fixture()
        original = deepcopy(execution)
        value = reprice(execution, request, 1024, 4096, 1, 'host-reference')
        self.assertEqual(value['priced_gas'], execution['receipt']['gas'])
        self.assertEqual(value['mixed_host_gas'], 1 + 1341 + 8 * 4096)
        self.assertEqual(original, execution)

    def test_coordinated_round_undercharge_does_not_pass_receipt_self_consistency(self):
        execution, request = fee_fixture(rounds=1)
        # Receipt, remaining gas and fee agree, but the independently registered
        # workload performs 4096 rounds. This must not pass as a cheap R point.
        with self.assertRaisesRegex(ValueError, 'independent Gas mismatch'):
            reprice(execution, request, 1024, 4096, 1, 'host-reference')

    def test_omitted_actual_host_call_or_wrong_stage_candidate_is_rejected(self):
        execution, request = fee_fixture()
        with self.assertRaisesRegex(ValueError, 'charge/workload'):
            reprice(execution, request, 1024, 4096, 2, 'host-reference')
        execution['observations']['vm'][-1]['ids'] = [0]
        with self.assertRaisesRegex(ValueError, 'declared object bitmap'):
            reprice(execution, request, 1024, 4096, 1, 'host-reference')

    def test_unobserved_diagnostic_work_is_null_not_zero_or_host_subtraction(self):
        result = attribution_fields(dict(exclusive_ns={'optional_facts': 7, 'host_request': 11},
                                         unattributed_ns=19), 'host-reference')
        self.assertEqual(result['fact_preparation_ns'], 7)
        self.assertEqual(result['material_preparation_ns'], 11)
        self.assertIsNone(result['scan_compute_ns'])
        self.assertIsNone(result['transport_decode_ns'])
        self.assertFalse(result['additive'])


if __name__ == '__main__':
    unittest.main()
