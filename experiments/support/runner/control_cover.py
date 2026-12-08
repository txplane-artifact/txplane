"""E04 proofs from same-source strict Function HCALL and trust-group executions.

The T10 test creates a real Function TXAR, installs it through governance,
and invokes it in the production VM. This reader checks its sealed byte image
and measured call transitions; a declared HCALL alone never earns coverage.
"""
import ast
import hashlib
import json
from pathlib import Path
import struct
import re

from control_inventory import require


SHA256_HCALL = 0x83000001
STABLE_HCALL_ABI = 0x00010002
DIRECT_HCALL_TARGETS = {
    'path/module-direct-hcall',
    'check/module-direct-hcall/trusted-module',
    'check/module-direct-hcall/declared-requirements',
    'check/module-direct-hcall/allowlist',
    'check/module-direct-hcall/ABI',
    'check/module-direct-hcall/phase',
    'check/module-direct-hcall/precharge',
    'exit/module-direct-hcall/synchronous-return',
    'exit/module-direct-hcall/fail-stop',
}
CASES = {
    'direct_output_success': (0, SHA256_HCALL, 32, 2),
    'direct_output_service_error': (1, SHA256_HCALL, 0, 2),
    'direct_output_ledger_forbidden': (5, 0x82000001, 0, 2),
    'direct_output_object_forbidden': (6, 0x81000001, 0, 2),
    'direct_output_terminal_forbidden': (7, 0x84000001, 0, 2),
    'direct_output_oog': (None, SHA256_HCALL, 0, 3),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def protocol_layout(build_options):
    """Use the authenticated build projection, never capacities in a witness."""
    abi = build_options['configuration']['projections']['abi']
    formats = abi['formats']
    require(all(formats.get(key) == value for key, value in
                {'suite_id': 7, 'ledger': 11, 'entry_abi': 5, 'hook': 8,
                 'layout': 5, 'execution_config_note': 1}.items()),
            'unsupported strict proof protocol formats')
    fields = dict(grants='protocol.objects.grant_history_rows',
                  entries='protocol.execution.max_external_entries',
                  types='protocol.abi.max_positions_per_direction',
                  objects='protocol.abi.max_objects_per_direction',
                  metadata='protocol.materials.max_entry_metadata_bytes',
                  config='protocol.materials.max_module_config_bytes',
                  kernel_mib='protocol.address_space.kernel_reserve_mib')
    result = {name: abi[field] for name, field in fields.items()}
    require(all(type(value) is int and 0 < value < (1 << 32)
                for value in result.values()), 'invalid strict proof protocol capacities')
    base = (1 << 32) - (result['kernel_mib'] << 20)
    # Stable layout offsets are relative to the configured Kernel base.
    pool = base + 0x01000000 + 0x12000
    require(0 <= base < pool < pool + 0xe000 <= (1 << 32),
            'strict proof module pool is outside configured Kernel')
    result.update(kernel_base=base, module_pool=(pool, pool + 0xe000),
                  note=b'TXPLANE_EXEC_CONFIG_V1\0' + bytes.fromhex(sha(
                      (json.dumps(abi, sort_keys=True, separators=(',', ':'), ensure_ascii=True)+'\n').encode())))
    return result


def kernel_protocol(kernel, layout):
    """Bind configuration to the real ELF's unique read-only loaded note."""
    require(len(kernel) >= 52 and kernel[:7] == b'\x7fELF\x01\x01\x01',
            'strict configuration requires RV32 ELF')
    half = lambda at: struct.unpack_from('<H', kernel, at)[0]
    word = lambda at: struct.unpack_from('<I', kernel, at)[0]
    require((half(16), half(18), word(20), half(40), half(42)) == (2, 243, 1, 52, 32)
            and half(44) > 0 and word(28) >= 52
            and word(28) + 32 * half(44) <= len(kernel),
            'strict configuration ELF program headers are invalid')
    prefix = b'TXPLANE_EXEC_CONFIG_'
    at = kernel.find(prefix)
    note = layout['note']
    require(at >= 0 and kernel.count(prefix) == 1 and kernel[at:at + len(note)] == note,
            'strict Kernel configuration differs from frozen build')
    segments = [struct.unpack_from('<8I', kernel, word(28) + 32 * i)
                for i in range(half(44))]
    loads = [row for row in segments if row[0] == 1]
    require(loads and all(row[1] + row[4] <= len(kernel) and row[4] <= row[5]
                         and layout['kernel_base'] <= row[2] < row[2] + row[5] <= 1 << 32
                         for row in loads), 'strict Kernel load layout differs from configuration')
    carriers = [row for row in loads if row[1] < at + len(note) and at < row[1] + row[4]]
    require(len(carriers) == 1 and carriers[0][1] <= at
            and at + len(note) <= carriers[0][1] + carriers[0][4]
            and carriers[0][6] & 4 and not carriers[0][6] & 2,
            'strict configuration note is not in one read-only load segment')
    carrier = carriers[0]
    address = carrier[2] + at - carrier[1]
    require(all(row is carrier or not (row[2] < address + len(note)
                                      and address < row[2] + row[5]) for row in loads),
            'strict configuration note has aliased load memory')


def function_requirements(data, expected=((SHA256_HCALL, STABLE_HCALL_ABI),)):
    """Reparse the actual Function TXAR, independently of test declarations."""
    require(len(data) >= 176, 'direct Function TXAR is truncated')
    header = struct.unpack_from('<10I', data)
    require(header[0] == int.from_bytes(b'TXAR', 'little')
            and header[1:4] == (1, 1, 40) and header[4] == len(data)
            and header[9] == 0 and header[5] >= 40 and header[6] >= 136
            and header[5] + header[6] <= header[7]
            and header[7] + header[8] <= len(data),
            'direct Function TXAR header differs from Stable V1')
    metadata = struct.unpack_from('<34I', data, header[5])
    require(metadata[0:4] == (2, 800, 3, 0) and metadata[31:34] == (0, 0, 0),
            'direct Function module identity changed')
    offset, count, size = metadata[20:23]
    require((count == 0 and offset == 0 and size == 0)
            or (count > 0 and size == 8 and offset >= header[5] + 136
                and offset + count * size <= header[5] + header[6]),
            'direct Function HCALL table is malformed')
    rows = [struct.unpack_from('<II', data, offset + index * size) for index in range(count)]
    require(rows == list(expected),
            'actual Function HCALL requirement is not exactly Stable V1 SHA256')
    return rows


def trace(sample, mode, call_id, length, transaction, *, module_pool):
    facts = sample['observations'][0]
    if mode is None:
        require(facts['output_unchanged'] is True and facts['remaining_gas'] == 0
                and type(facts['measured_budget']) is int and type(facts['sha_charge']) is int
                and facts['measured_budget'] > facts['sha_charge'] > 0,
                'direct HCALL OOG did not measure the precharge boundary')
    else:
        require(facts['function_kcall'] == 100 and facts['mode'] == mode
                and facts['returned_length'] == length
                and facts['guest_canaries_verified'] is True,
                'direct Function input/output differs from the tested case')
    rows = facts['direct_hcall_trace']
    require(isinstance(rows, list) and rows
            and all(row['transaction'] == transaction and row['call'] == call_id
                    and type(row['sequence']) is int and row['sequence'] > 0 for row in rows)
            and len({row['sequence'] for row in rows}) == len(rows),
            'direct HCALL trace is missing, reordered or borrowed from another transaction')
    rows = sorted(rows, key=lambda row: row['sequence'])
    enter = [row for row in rows if row['kind'] == 'EcallEnter'
             and type(row.get('pc')) is int and module_pool[0] <= row['pc'] < module_pool[1]]
    require(len(enter) == 1, 'direct HCALL was not entered by the trusted Function module')
    rows = [row for row in rows if row['sequence'] >= enter[0]['sequence']]
    select = lambda kind: [row for row in rows if row['kind'] == kind]
    before, after = (select(kind) for kind in
                     ('UserOutputBeforeHcall', 'UserOutputAfterHcall'))
    require(len(before) == len(after) == 1
            and enter[0]['mode'] == 'Some(Kernel)'
            and enter[0]['sequence'] < before[0]['sequence'] < after[0]['sequence'],
            'direct HCALL was not entered by the trusted Function module')
    charges, returned = select('HcallCharge'), select('HcallReturned')
    if mode in (5, 6, 7):
        require(not any(row['status'] == 1 for row in charges) and not returned
                and before[0]['output'] == after[0]['output'],
                'forbidden direct HCALL reached a successful host handler')
    elif mode is None:
        require(len(charges) == 1 and charges[0]['status'] == 0
                and not returned and before[0]['output'] == after[0]['output']
                and type(charges[0]['gas_left']) is int
                and 0 < charges[0]['gas_left'] < facts['sha_charge']
                and after[0]['gas_left'] == 0,
                'direct HCALL OOG changed output or returned after failed precharge')
    else:
        require(len(charges) == len(returned) == 1
                and charges[0]['status'] == 1
                and enter[0]['sequence'] < charges[0]['sequence'] < returned[0]['sequence']
                and before[0]['sequence'] < charges[0]['sequence']
                < after[0]['sequence'] < returned[0]['sequence'],
                'allowed direct HCALL lacks a charged synchronous return')
        if mode == 0:
            require(before[0]['output'] != after[0]['output'],
                    'successful SHA256 did not produce a real output')
        else:
            require(before[0]['output'] == after[0]['output'],
                    'failed SHA256 changed the output buffer')


def coverage(strict_root, strict_verdict, *, build_options):
    """Return direct-HCALL and group targets only after complete strict raw proof."""
    require(strict_verdict['status'] == 'PASS' and strict_verdict['t10_cases'] == 46,
            'module-direct HCALL cannot borrow an incomplete strict run')
    strict_root = Path(strict_root).resolve()
    runs = list((strict_root / 't10-results').glob('run-*'))
    require(len(runs) == 1 and runs[0].is_dir(), 'strict T10 run is ambiguous')
    child = runs[0]
    from control_strict import within
    layout = protocol_layout(build_options)
    artifacts = json.loads(within(strict_root, child / 'artifacts/manifest.json').read_bytes())
    kernels = [row for row in artifacts['artifacts'] if row['role'] == 'kernel']
    require(len(kernels) == 1, 'strict direct HCALL Kernel is missing/ambiguous')
    kernel = within(child / 'artifacts', child / 'artifacts' / kernels[0]['path']).read_bytes()
    require(sha(kernel) == kernels[0]['sha256'], 'strict direct HCALL Kernel changed')
    kernel_protocol(kernel, layout)
    report = json.loads((child / 'summary.json').read_text())
    cases = {row['id']: row for row in report['cases']}
    require(set(CASES) <= cases.keys(), 'strict direct HCALL case inventory changed')
    artifact_digest = None
    for name, (mode, call_id, length, transaction) in CASES.items():
        row = cases[name]
        path = child / (name + '.json')
        sample_bytes = path.read_bytes()
        sample = json.loads(sample_bytes)
        require(row['status'] == 'PASS' and row['evidence_sha256'] == sha(sample_bytes)
                and sample['status'] == 'PASS' and sample['source_commit'] == strict_verdict['source_commit']
                and sample['execution_kind'] == 'real_vm' and sample['suite_id'] == 7,
                'strict direct HCALL sample is not sealed to this source: ' + name)
        txar = (child / (name + '.txar')).read_bytes()
        digest = sha(txar)
        require(sample['observations'][0]['function_artifact_sha256'] == digest,
                'executed Function TXAR differs from the strict case: ' + name)
        function_requirements(txar)
        require(artifact_digest is None or artifact_digest == digest,
                'direct Function artifact changed across strict cases')
        artifact_digest = digest
        require(sample['kernel_sha256'] == kernels[0]['sha256'],
                'strict direct HCALL sample borrowed another Kernel')
        trace(sample, mode, call_id, length, transaction, module_pool=layout['module_pool'])
    return DIRECT_HCALL_TARGETS | group_coverage(strict_root, strict_verdict)


GROUP_TARGETS = {
    'check/intra-domain-allowed/closed-group',
    'check/intra-domain-allowed/deployment-link-table',
}
GROUP_CASES = {
    'T6GeneratedGroupCallLowering': ('generated-group-call', 'suite4-generated-group-call-lowering', 2),
    'T6MinimalSameDomainLoadSet': ('minimal-load-set', 'suite4-minimal-same-domain-load-set', 1),
}
OBSERVATION = re.compile(
    r'txplane-suite4-observation-v1;frame_count=([0-9]+);root_slot=([0-9]+);'
    r'domain_load_handle=([0-9]+);domain_members=([0-9,]+);loaded_members=([0-9,]+);'
    r'member_bases=([0-9@,]+);member_stacks=([0-9@,]+);member_heaps=([0-9@,]+);'
    r'link_bindings=([0-9]+);domain_span=([0-9]+);returned=([0-9a-f-]+)')


def text_digest(*rows):
    return sha(('\n'.join(rows) + '\n').encode())


def group_run(data):
    """Derive the group proof from the actual runner output, not observer labels."""
    text = data.decode()
    def row(prefix):
        rows = [line for line in text.splitlines() if line.startswith(prefix)]
        require(len(rows) == 1, 'trust-group missing/duplicate runner row: ' + prefix)
        return rows[0]
    def field(line, key):
        values = re.findall(r'(?:^|\s)' + re.escape(key) + r'=([^\s]+)', line)
        require(len(values) == 1, 'trust-group missing/duplicate runner field: ' + key)
        return values[0]
    def number(line, key):
        value = field(line, key)
        require(value.isdigit(), 'trust-group noninteger field: ' + key)
        return int(value)
    package, deploy = row('package_hash='), row('deploy: ')
    receipts = [row(prefix + 'status=') for prefix in ('invoke: ', 'invoke_repeat_2: ')]
    result = row('TXPLANE_CONTRACT_RUN_RESULT ')
    require(number(package, 'package_member_count') == 3 and number(package, 'dependency_count') == 1
            and all(field(line, 'status') == 'Committed' for line in [deploy] + receipts)
            and field(result, 'status') == 'PASS' and field(result, 'backend') == 'TxPlaneRv32'
            and number(result, 'fallback_count') == 0 and number(result, 'invocation_count') == 2,
            'trust-group is not a complete real three-member cold/warm execution')
    events = [ast.literal_eval(row(prefix + 'event_text=').split('event_text=', 1)[1])
              for prefix in ('invoke: ', 'invoke_repeat_2: ')]
    require(events == ['t6_group_call caller=group_caller callee=group_callee '
                       'argument=7 result=8 cross_member_pointer_supported=1\n'] * 2,
            'trust-group did not execute the cross-member shared-pointer call')
    layouts, bindings = [], []
    for receipt in receipts:
        matches = OBSERVATION.findall(receipt)
        require(len(matches) == 1, 'trust-group missing/duplicate runtime plan')
        frame, slot, handle, members, loaded, bases, stacks, heaps, links, span, _ = matches[0]
        require((frame, slot, members, loaded, links) == ('1', '0', '0,1,2', '0,1', '6')
                and int(handle) > 0 and number(receipt, 'kcalls') == 2
                and number(receipt, 'cross_domain_calls') == 0
                and number(receipt, 'native_instructions') > 0,
                'trust-group runtime directory, minimal load set or link table changed')
        indexed = []
        for encoded, expected in ((bases, {0, 1, 2}), (stacks, {0, 1, 2}), (heaps, {0, 1})):
            rows = [tuple(map(int, item.split('@'))) for item in encoded.split(',')]
            require(all(len(item) == 2 for item in rows) and len(rows) == len(expected)
                    and {member for member, _ in rows} == expected,
                    'trust-group malformed or duplicate member layout')
            indexed.append(dict(rows))
        base, stack, heap = indexed
        require(all(base[m] < stack[m] <= int(span)
                    and (m == 0 or base[m] >= stack[m - 1]) for m in range(3))
                and heap[0] != heap[1], 'trust-group member layout overlaps or shares a heap')
        entries = re.findall(r'txplane-suite4-entry-bindings-v1;entries=([0-9a-f@,]+)', receipt)
        require(len(entries) == 1, 'trust-group entry binding proof absent/ambiguous')
        entry_rows = [encoded.split('@') for encoded in entries[0].split(',')]
        require(all(len(parts) == 8 and all(value.isdigit() for value in parts[:4])
                    and int(parts[2]) in {0, 1, 2}
                    and all(re.fullmatch('[0-9a-f]{64}', value) for value in parts[4:])
                    for parts in entry_rows)
                and len({(parts[2], parts[3]) for parts in entry_rows}) == len(entry_rows)
                and len({parts[1] for parts in entry_rows}) == 1,
                'trust-group entry identities do not form one closed domain')
        bindings.append(entries[0])
        layouts.append(dict(domain_load_handle=int(handle), domain_members=members,
                            loaded_members=loaded, member_bases=bases, member_stacks=stacks,
                            member_heaps=heaps, domain_span=int(span), caller_heap=heap[1],
                            callee_heap=heap[0], layout_digest=text_digest(
                                members, loaded, bases, stacks, heaps, links, span)))
    require(layouts[0] == layouts[1] and bindings[0] == bindings[1],
            'trust-group layout or entry binding changed between cold and warm execution')
    require(number(receipts[0], 'tx') > 0
            and number(receipts[1], 'tx') == number(receipts[0], 'tx') + 1,
            'trust-group cold/warm transaction identities changed')
    return dict(**layouts[0], entry_bindings=bindings[0], transaction_id=number(receipts[0], 'tx'),
                native_instructions=sum(number(r, 'native_instructions') for r in receipts),
                receipt_rows=[package, deploy, *receipts, result], log_sha256=sha(data),
                result_digest=text_digest('8', '8'), pointer_digest=text_digest(*events))


def group_coverage(strict_root, strict_verdict):
    """Validate strict T6 group raw evidence and artifacts after full T1–T10 PASS."""
    from control_strict import read, records, within, verify_t6
    root = Path(strict_root).resolve()
    require(strict_verdict['status'] == 'PASS' and strict_verdict['t10_cases'] == 46,
            'group coverage cannot borrow an incomplete strict run')
    commit = strict_verdict['source_commit']
    verify_t6(root, commit)
    child = root / 't6-t8-results' / 'runs' / 'stable-final'
    manifest = json.loads(read(root, child / 'artifact-manifest.json'))
    require(manifest['build']['trust_group'] == manifest['build']['kernel'] == 'PASS',
            'trust-group source-built artifacts are incomplete')
    artifacts = [manifest['contracts']['trust_group']['bpa']]
    kernels = [item for item in manifest['kernels'] if item.get('role') == 'v1']
    require(len(kernels) == 1, 'trust-group kernel artifact is ambiguous')
    artifacts += kernels
    for item, name in zip(artifacts, ('txplane_trust_group.bpa', 'kernel-stable-v1.elf')):
        path = within(root, child / name)
        require(Path(item['path']).name == name and item['size'] == path.stat().st_size
                and item['sha256'] == sha(path.read_bytes()),
                'trust-group source-built artifact changed: ' + name)
    logs = [group_run(within(root, child / f'run-generated-trust-group-{subrun}.log').read_bytes())
            for subrun in ('a', 'b')]
    for key in logs[0].keys() - {'receipt_rows', 'log_sha256', 'native_instructions'}:
        require(logs[0][key] == logs[1][key], 'independent trust-group runs disagree on ' + key)
    common = dict(schema='txplane.host.raw-event.v1', run_id='stable-final', source_commit=commit,
                  producer='vm-host', backend='TxPlaneRv32', build_profile=manifest['build_profile'],
                  kernel_profile=kernels[0]['profile'], configured_backend_count=1, fallback_count=0,
                  transaction_id=logs[0]['transaction_id'], artifact_sha256=artifacts[0]['sha256'],
                  kernel_sha256=artifacts[1]['sha256'])
    observer = records(root, child / 't6-host-observer.records', 'TXPLANE_ACCEPTANCE_OBSERVATION ')
    for case, (suffix, scenario, count) in GROUP_CASES.items():
        matches = [item for item in observer if item.get('case') == case]
        require(len(matches) == 1, 'trust-group observer case missing/duplicate: ' + case)
        record = matches[0]
        raw_name = 'host-observer-t6-' + suffix + '.raw.jsonl'
        raw = within(root, child / raw_name).read_bytes()
        require(record['raw_evidence_file'] == raw_name and record['raw_evidence_sha256'] == sha(raw)
                and record['raw_event_count'] == str(count)
                and record['evidence_digest'] == sha(''.join(
                    f'{key}={record[key]}\n' for key in sorted(record) if key != 'evidence_digest').encode()),
                'trust-group observer/raw seal changed')
        events = [json.loads(line) for line in raw.splitlines()]
        require(len(events) == count, 'trust-group raw event count changed')
        for index, event in enumerate(events):
            expected = dict(common, case=case, scenario_id=scenario)
            run = logs[index] if count == 2 else logs[0]
            if count == 2:
                subrun = ('a', 'b')[index]
                expected.update(receipt_status='Committed', caller='group_caller', callee='group_callee',
                    argument=7, first_result=8, repeat_result=8, callee_invocations=2,
                    first_path='group-link', repeat_path='group-link', caller_heap_base=run['caller_heap'],
                    callee_heap_base=run['callee_heap'], cross_member_pointer_supported=1, independent_runs=2,
                    native_instructions=sum(item['native_instructions'] for item in logs),
                    receipt_digest=text_digest(*(logs[0]['receipt_rows'] + logs[1]['receipt_rows'])),
                    subrun_id=subrun, subrun_log_sha256=run['log_sha256'])
                expected.update({f'run_{subrun}_{key}': run[key] for key in
                                 ('result_digest', 'layout_digest', 'pointer_digest')})
                expected.update({f'run_{subrun}_{name}_invocations': 1 for name in ('cold', 'warm')})
                require(record[f'run_{subrun}_log_sha256'] == run['log_sha256'],
                        'trust-group raw runner log differs from observer')
            else:
                expected.update(domain_load_handle=run['domain_load_handle'],
                    domain_member_indices=run['domain_members'], loaded_members=run['loaded_members'],
                    unmapped_members=2, member_2_same_domain=1, same_domain_hole=1,
                    layout_digest=run['layout_digest'])
            require(json.dumps(event, sort_keys=True) == json.dumps(expected, sort_keys=True), 'trust-group raw proof differs from actual runner observations: ' + case)
            for key, value in expected.items():
                if key not in {'schema', 'producer', 'subrun_id', 'subrun_log_sha256'}:
                    require(record.get(key) == str(value), 'trust-group observer claim differs from raw: ' + key)
    return GROUP_TARGETS.copy()


TARGETS = DIRECT_HCALL_TARGETS | GROUP_TARGETS


MODULE_ABI_TARGETS = {'attack/invalid-hcall/module-abi'}


def declaration_rejections(child, sample):
    """Check separately executed rejections sealed by the scheduled T10 case."""
    from control_strict import within
    child = Path(child).resolve()
    refs = sample['observations'][0]['declaration_rejections']
    require(isinstance(refs, list) and len(refs) == 2
            and [ref['hcall_abi'] for ref in refs] == [None, 1],
            'strict direct HCALL omitted a declaration rejection')
    valid = within(child, child / 'direct_output_success.txar').read_bytes()
    require(sha(valid) == sample['observations'][0]['function_artifact_sha256'],
            'direct HCALL positive artifact is not sealed by its executed case')
    function_requirements(valid)
    valid_header = struct.unpack_from('<10I', valid)
    image = valid[valid_header[7]:valid_header[7]+valid_header[8]]
    for ref, label, abi in zip(refs, ('missing-declaration', 'wrong-hcall-abi'), (None, 1)):
        prefix = 'direct_output_success.' + label
        require(ref['artifact_file'] == prefix + '.txar' and ref['activation_file'] == prefix + '.json',
                'direct HCALL rejection artifact/activation path changed')
        artifact = within(child, child / ref['artifact_file']).read_bytes()
        raw = within(child, child / ref['activation_file']).read_bytes()
        activation = json.loads(raw)
        require(sha(artifact) == ref['function_artifact_sha256'] == activation['function_artifact_sha256']
                and sha(raw) == ref['activation_sha256'], 'direct HCALL rejection seal changed')
        function_requirements(artifact, [] if abi is None else [(SHA256_HCALL, abi)])
        header = struct.unpack_from('<10I', artifact)
        require(artifact[header[7]:header[7]+header[8]] == image,
                'direct HCALL rejection executed a different Function ELF')
        require(activation['schema'] == 'txplane.t10.direct-hcall-activation-rejection.v2'
                and activation['stage'] == 'set_block_height'
                and activation['hcall_abi'] == abi and activation['transaction_id'] is None
                and activation['status'] == 'Rejected(InvalidAbi)'
                and activation['error_code'] == 'InvalidAbi'
                and 'FUNCTION 800 reachable HCALL lacks a Stable V1 artifact requirement: 0x83000001'
                    in activation['error_message']
                and isinstance(activation['config_version_before'], int)
                and activation['config_version_after'] == activation['config_version_before'] + 1
                and isinstance(activation['scheduled_updates_before'], int)
                and activation['scheduled_updates_after'] == activation['scheduled_updates_before'] + 1
                and activation['active_height_retained'] is True
                and activation['execution_errors'] == [] and activation['vm_events'] == []
                and activation['executions'] == 0 and activation['object_id'] == 1000
                and activation['object_version'] == 0 and activation['object_bytes'] == '07000000',
                'direct HCALL declaration was not rejected before execution/effects')
    return MODULE_ABI_TARGETS.copy()


def module_abi_coverage(strict_root, strict_verdict):
    from control_strict import only_child, within
    root = Path(strict_root).resolve()
    require(strict_verdict['status'] == 'PASS' and strict_verdict['t10_cases'] == 46,
            'module ABI attack proof cannot borrow an incomplete strict run')
    child = only_child(root, 't10-results')
    report = json.loads(within(root, child / 'summary.json').read_bytes())
    rows = [row for row in report['cases'] if row['id'] == 'direct_output_success']
    raw = within(root, child / 'direct_output_success.json').read_bytes()
    sample = json.loads(raw)
    require(len(rows) == 1 and rows[0]['status'] == sample['status'] == 'PASS'
            and rows[0]['evidence_sha256'] == sha(raw)
            and sample['source_commit'] == strict_verdict['source_commit']
            and sample['execution_kind'] == 'real_vm' and sample['suite_id'] == 7,
            'direct HCALL declaration sample is not sealed to this strict source')
    return declaration_rejections(child, sample)


TXIN_TARGETS = {'attack/target-forge/contract-handle', 'attack/target-forge/entry-id'}
TXIN_TEST = 'e04_txin::root_handle_and_entry_are_rejected_by_real_kernel_before_user_or_effects'
TXIN_CASES = {'positive': None, 'handle-count': (0, 2), 'handle-max': (0, 0xffffffff),
              'entry-zero': (4, 0), 'entry-one': (4, 1), 'entry-three': (4, 3),
              'entry-max': (4, 0xffffffff)}


def elf_symbol(data, needle):
    """Locate a private observation symbol in the actual executed ELF32 file."""
    require(data[:6] == b'\x7fELF\x01\x01', 'TXIN observer requires RV32 ELF')
    u32 = lambda at: struct.unpack_from('<I', data, at)[0]
    u16 = lambda at: struct.unpack_from('<H', data, at)[0]
    section = lambda index: u32(32) + index * u16(46)
    found = []
    for index in range(u16(48)):
        header = section(index)
        if u32(header + 4) != 2:
            continue
        strings = u32(section(u32(header + 24)) + 16)
        require(u32(header + 36) == 16, 'TXIN ELF symbol width changed')
        for offset in range(0, u32(header + 20), 16):
            row = u32(header + 16) + offset
            name = data[strings + u32(row):].split(b'\0', 1)[0]
            if (name == needle or (name.startswith(b'_R') and name.endswith(needle))
                    or (name.startswith(b'_ZN10minikernel') and
                    re.search(re.escape(needle)+rb'(?:17h[0-9a-f]{16})?E$', name))):
                found.append((u32(row + 4), u32(row + 8)))
    require(len(found) == 1, 'TXIN Kernel observation symbol missing/ambiguous')
    return found[0]


def txin_layout(positive, layout):
    """Reparse root/contract/entry identities without trusting receipt labels."""
    require(len(positive) >= 80, 'TXIN input header is truncated')
    header = struct.unpack_from('<20I', positive)
    require(header[:4] == (80, len(positive), 0, 80) and header[5] == 2
            and header[7] == header[9] == header[11] == header[17] == 0,
            'TXIN positive is not the fixed two-contract fixture')
    root = struct.unpack_from('<4I', positive, header[3])
    require(root[:2] == (0, 2) and root[3] > 0 and root[2] + root[3] <= len(positive),
            'TXIN valid RootCall identity/argument changed')
    imports = [struct.unpack_from('<10I', positive, header[4] + 40 * i) for i in range(2)]
    require([r[1] for r in imports] == [0, 1] and [r[4] for r in imports] == [0, 1]
            and all(r[2] == r[5] == 0 for r in imports)
            and len({r[0] for r in imports}) == len({r[3] for r in imports}) == 2,
            'TXIN domains, handles or imported entry slices are not independent')
    metadata_at, metadata_size = header[14:16]
    require(metadata_at >= 80 and metadata_size >= 128
            and metadata_at + metadata_size <= len(positive)
            and metadata_size <= layout['metadata'], 'TXIN metadata extent changed')
    bundle = struct.unpack_from('<8I', positive, metadata_at)
    require(bundle[:2] == (32, metadata_size) and bundle[2:4] == (32, 2)
            and bundle[4:] == (0, 0, 0, 0),
            'TXIN entry bundle changed')
    entries = [struct.unpack_from('<12I', positive, header[14] + bundle[2] + 48 * i)
               for i in range(2)]
    require([row[0] for row in entries] == [2, 0] and all(row[1] > 0 for row in entries),
            'TXIN explicit entry ids no longer prove the selected contract boundary')
    # The fixed two-contract fixture contains only u32 -> u32 signatures.
    # Reconstruct the compact helper projection independently of raw summaries.
    first_abi, compact = None, bytearray()
    abi_size = 16 + 8 * layout['types'] + 48 * layout['objects']
    plan_size = 28 + 64 * layout['objects']
    for index, record in enumerate(entries):
        abi_at, length, plan_at, plan_length = record[5:9]
        require(length == abi_size and plan_length == plan_size
                and 128 <= abi_at < abi_at + length <= metadata_size
                and 128 <= plan_at < plan_at + plan_length <= metadata_size,
                'TXIN wire ABI/plan capacity differs from frozen configuration')
        identity = (index, record[0])
        expected = bytearray(abi_size)
        struct.pack_into('<5I', expected, 0, *identity, 1, 1, 1)
        struct.pack_into('<I', expected, 16 + 4 * layout['types'], 1)
        require(positive[metadata_at + abi_at:metadata_at + abi_at + length] == expected,
                'TXIN ABI is not the independent u32 fixture')
        plan = struct.pack('<7I', *identity, 4, 0, 4, 4, 0) + bytes(plan_size - 28)
        require(positive[metadata_at + plan_at:metadata_at + plan_at + plan_length] == plan,
                'TXIN access plan is not independently derived from the ABI')
        abi = struct.pack('<8I', *identity, int.from_bytes(b'EAC2', 'little'), 1, 1, 0, 1, 1)
        compact.extend(abi)
        compact.extend(struct.pack('<8I', *identity, int.from_bytes(b'EAP2', 'little'), 4, 0, 4, 4, 0))
        if first_abi is None:
            first_abi = abi
    previous_end = layout['entries'] * (len(compact) // len(entries)) + layout['config']
    require(len(compact) + 4 < previous_end < layout['metadata'] - 4,
            'TXIN prior occupied extent is not inside frozen metadata capacity')
    return dict(root_offset=header[3], first_abi=first_abi, metadata=bytes(compact),
                previous_end=previous_end, capacity_rows=layout['entries'])


def txin_observer(kernel, manifest, layout):
    kernel_protocol(kernel, layout)
    grant_base, size = elf_symbol(kernel, b'10minikernel5grant5TABLE')
    entry, _ = elf_symbol(kernel, b'9entry_abi20import_from_tx_input')
    publish, _ = elf_symbol(kernel, b'4boot7txplane24publish_root_directories')
    arena_storage, arena_size = elf_symbol(kernel, b'ENTRY_SECURITY_CONFIG_ARENA')
    count = grant_base + 4 + layout['grants'] * 52
    # PinnedBuffer's borrow/alignment word precedes the private arena payload.
    arena = arena_storage + 4
    require(size == layout['grants'] * 52 + 8
            and arena_size == layout['metadata'] + 4
            and manifest['grant_count_address'] == count
            and manifest['entry_import_address'] == entry
            and manifest['directory_publish_address'] == publish
            and manifest['entry_metadata_arena_address'] == arena,
            'TXIN private observer layout differs from frozen configuration/ELF')
    return count, entry, publish, arena


def txin_execution(sample, name, transaction, grant_address, entry_address,
                   publish_address, metadata_address, expected, layout):
    events = sample['events']
    require(sample['name'] == name and sample['transaction_id'] == transaction
            and isinstance(events, list) and events
            and all(e['transaction_id'] == transaction for e in events)
            and [e['sequence'] for e in events] == list(range(1, len(events) + 1)),
            'TXIN execution events are missing, reordered or cross-transaction')
    imports = [e for e in events if e['kind'] == 'EcallEnter' and e['call_id'] == 0x82000001]
    require(len(imports) == 2 and all(event['mode'] == 'Some(Kernel)' for event in imports),
            'TXIN lacks the real Kernel size probe and input claim')
    checkpoints = [e for e in events if e['kind'] == 'KernelCheckpoint']
    expected_entry = name == 'positive' or name.startswith('entry-')
    expected_checkpoints = ([101, 102] if name == 'positive'
                            else [101] if expected_entry else [])
    addresses = {101: entry_address, 102: publish_address}
    require([e['call_id'] for e in checkpoints] == expected_checkpoints
            and all(e['pc'] == addresses[e['call_id']]
                    and imports[-1]['sequence'] < e['sequence'] for e in checkpoints),
            'TXIN rejection did not reach its real boot/entry-import boundary')
    abi, metadata, previous_end = expected['first_abi'], expected['metadata'], expected['previous_end']
    abi_start = metadata_address + 4
    # Each page-sized observer has its own offset. Addresses join those ranges.
    ranges = [(6, grant_address, 4), (7, abi_start, len(abi))]
    if name == 'positive':
        ranges.append((8, metadata_address, 4))
        start = abi_start + len(abi)
        for offset in range(0, previous_end - 4 - len(abi), 4096):
            ranges.append((8, start + offset, min(4096, previous_end - 4 - len(abi) - offset)))
    candidate_bytes, live_writes = [0] * len(abi), [0] * len(metadata)
    cleared, clear_events, first_writes = [0] * previous_end, 0, []
    for event in events:
        write = event['write']
        if write is None:
            require(event['kind'] != 'KernelMemoryWrite', 'TXIN memory event lost its write')
            continue
        tag = write['tag']
        require(event['kind'] == 'KernelMemoryWrite' and event['mode'] == 'Some(Kernel)'
                and tag in {row[0] for row in ranges}, 'TXIN unexpected Kernel observation kind or tag')
        offset, data = write['offset'], write['bytes']
        matching = [(base, length) for row_tag, base, length in ranges
                    if row_tag == tag and base <= write['address'] < base + length]
        require(len(matching) == 1, 'TXIN write escaped its ELF-verified observation range')
        base, length = matching[0]
        require(type(offset) is int and 0 <= offset < length
                and write['address'] == base + offset and len(data) in (1, 2, 4)
                and offset + len(data) <= length
                and all(type(byte) is int and 0 <= byte < 256 for byte in data),
                'TXIN write changed its ELF-verified observation range')
        if tag == 6:
            require(name == 'positive' or not any(data), 'TXIN rejection published a Grant')
            continue
        if tag == 7:
            first_writes.append(event)
        require(expected_entry and checkpoints, 'TXIN candidate was written before input admission')
        if event['sequence'] < checkpoints[0]['sequence']:
            at = write['address'] - metadata_address
            require(name == 'positive' and not any(data),
                    'TXIN prior occupancy clearing changed bytes or its boundary')
            for index in range(at, at + len(data)):
                cleared[index] += 1
            clear_events += 1
            continue
        at = write['address'] - abi_start
        require((name == 'positive' or name.startswith('entry-'))
                and 0 <= at < at + len(data) <= len(metadata)
                and (name != 'positive' or event['sequence'] < checkpoints[1]['sequence'])
                and data == list(metadata[at:at + len(data)]),
                'TXIN ABI candidate differs from input or escaped staging')
        for index in range(at, at + len(data)):
            live_writes[index] += 1
            if tag == 7:
                candidate_bytes[index] += 1
    complete = name == 'positive' or name.startswith('entry-')
    if complete:
        require(candidate_bytes == [1] * len(abi),
                'TXIN complete ABI candidate was not staged exactly once before publication/rejection')
    candidate = sample['entry_candidate']
    actual_first = abi if complete else bytes(len(abi))
    require(candidate['first_abi_address'] == abi_start
            and candidate['first_abi_sha256'] == sha(actual_first)
            and candidate['first_abi_matches_input'] is complete
            and candidate['first_abi_nonzero_write'] is complete
            and candidate['first_abi_write_events'] == len(first_writes)
            and candidate['directory_publish_checkpoints'] == int(name == 'positive')
            and candidate['late_root_rejection_with_written_candidate'] is
                (name in ('entry-one', 'entry-three')),
            'TXIN candidate summary disagrees with actual writes')
    prefix = sample.get('profile_config_prefix')
    tail = sample.get('entry_metadata_tail')
    if name == 'positive':
        seeded = bytes([1]) * (previous_end + 4)
        abi_extent = previous_end - 4
        actual_tail = metadata + bytes(abi_extent - len(metadata)) + bytes([1]) * 4
        require(isinstance(prefix, dict) and cleared == [1] * previous_end
                and live_writes == [1] * len(metadata)
                and prefix['arena_address'] == metadata_address
                and prefix['config_length'] == 0 and prefix['reserved_bytes'] == 4
                and prefix['reset_write_events'] == clear_events
                and prefix['previous_occupied_bytes'] == previous_end
                and prefix['final_sha256'] == sha(bytes(4))
                and prefix['seed_sha256'] == sha(seeded)
                and prefix['every_reserved_byte_zero'] is True
                and prefix['every_previous_byte_cleared_once_before_entry_import'] is True,
                'TXIN Profile clearing summary differs from complete prior-occupancy stores')
        require(isinstance(tail, dict) and tail['arena_address'] == metadata_address
                and tail['arena_bytes'] == layout['metadata'] and tail['active_rows'] == 2
                and tail['capacity_rows'] == expected['capacity_rows']
                and tail['cleared_tail_bytes'] == abi_extent - len(metadata)
                and tail['seed_sha256'] == sha(seeded) and tail['final_sha256'] == sha(actual_tail)
                and tail['live_abi_matches_input'] is True and tail['unused_tail_zero'] is True
                and tail['layout'] == 'compact-abi-and-plan'
                and tail['live_metadata_bytes'] == len(metadata)
                and tail['previous_occupied_bytes'] == abi_extent
                and tail['guard_after_previous_extent'] == [1] * 4,
                'TXIN metadata tail/guard differs from independently reconstructed occupancy')
    else:
        require(prefix is None and tail is None and not any(cleared),
                'TXIN rejection borrowed positive metadata clearing')
    contexts = [e for e in events if e['kind'] == 'ContextInstalled']
    effects = [e for e in events if e['kind'] == 'EcallEnter' and e['call_id'] in (0x84000001, 0x84000002)]
    require(sample['grant_initial'] == [0] * 4, 'TXIN initial Grant count was not empty')
    if name == 'positive':
        require(sample['class'] == 'Completed' and sample['exit_code'] == 144 and contexts
                and len(effects) == 1 and effects[0]['call_id'] == 0x84000001
                and sample['ledger_terminal'].startswith('Some(Terminal { class: Staged,'),
                'TXIN unmodified two-contract positive did not execute and stage Fib(12)=144')
    else:
        message = 'bad entry metadata import' if expected_entry else 'ledger returned invalid tx input: Index'
        require(sample['class'] == 'KernelFault'
                and (not expected_entry or 'a0=0x00000025' in sample['detail'])
                and message in sample['detail'] and not contexts and not effects
                and sample['ledger_terminal'] == 'None' and sample['grant_final'] == [0] * 4,
                'TXIN forged target was not rejected before Context/Grant/Stage')


def txin_coverage(strict_root, strict_verdict, *, build_options):
    """Strict same-source Kernel executions, not encoder/invalid-CallImport tests."""
    from control_strict import within, verify_foundation, verify_t6
    root = Path(strict_root).resolve()
    require(strict_verdict['status'] == 'PASS' and strict_verdict['t10_cases'] == 46,
            'TXIN proof cannot borrow an incomplete strict run')
    verify_foundation(root, strict_verdict['source_commit'])
    verify_t6(root, strict_verdict['source_commit'])
    foundation = root / 'foundation-results'
    child = foundation / 'e04-txin'
    raw_manifest = within(root, child / 'manifest.json').read_bytes()
    manifest = json.loads(raw_manifest)
    log = within(root, root / 'component-vm-contracts.log').read_text()
    seals = re.findall(r'^E04_TXIN_PROOF test=(\S+) manifest_sha256=([0-9a-f]{64})$', log, re.M)
    require(seals == [(TXIN_TEST, sha(raw_manifest))]
            and manifest['schema'] == 'txplane.e04.txin-targets.v1',
            'TXIN raw evidence was not sealed by the scheduled successful component test')
    built = json.loads(within(root, foundation / 'artifact-manifest.json').read_bytes())
    kernel = within(root, foundation / 'kernel-stable-v1.elf').read_bytes()
    require(sha(kernel) == built['kernel']['sha256'] == manifest['kernel_sha256']
            == manifest['kernel_symbols_sha256'], 'TXIN borrowed Kernel/symbols from another build')
    layout = protocol_layout(build_options)
    grant_count, entry, publish, arena = txin_observer(kernel, manifest, layout)
    t6 = json.loads(within(root, root / 't6-t8-results/runs/stable-final/artifact-manifest.json').read_bytes())
    for file, field, role in [('fib.elf', 'contract_sha256', 'elf'), ('fib.bpa', 'bpa_sha256', 'canonical_bpa')]:
        require(sha(within(root, child / file).read_bytes()) == manifest[field]
                == t6['contracts']['fib'][role]['sha256'], 'TXIN Fib artifact was not source-built in this strict run')
    rows = manifest['cases']
    require([row['name'] for row in rows] == list(TXIN_CASES), 'TXIN fixed positive/negative schedule changed')
    positive = within(root, child / 'positive.txin').read_bytes()
    expected_layout = txin_layout(positive, layout)
    for index, row in enumerate(rows, 1):
        name = row['name']
        raw = within(root, child / (name + '.json')).read_bytes()
        sample = json.loads(raw)
        input_bytes = within(root, child / (name + '.txin')).read_bytes()
        imported = within(root, child / (name + '.imported.txin')).read_bytes()
        expected = bytearray(positive)
        if TXIN_CASES[name] is not None:
            field, value = TXIN_CASES[name]
            struct.pack_into('<I', expected, expected_layout['root_offset'] + field, value)
        require(input_bytes == imported == expected and sha(input_bytes) == row['input_sha256']
                == sample['input_sha256'] and sha(raw) == row['evidence_sha256'],
                'TXIN mutation is not one exact field of the executed positive input')
        txin_execution(sample, name, index, grant_count, entry, publish, arena, expected_layout, layout)
    return TXIN_TARGETS.copy()
