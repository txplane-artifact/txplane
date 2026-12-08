"""Reconstruct an E04 vector candidate from sealed production witnesses.

This intentionally does not write workloads/.../vectors.json.  A witnessed
subset and the missing fixed targets are review inputs, not experiment admission.
"""
from collections import Counter, defaultdict
from copy import deepcopy
import gzip
import hashlib
import json
from pathlib import Path

from control_counterfactual import definitions
from control_inventory import coverage_targets, require
from control_oracle import evidenced_targets, verify_execution, verify_history
from control_workloads import EXTERNAL_TARGETS, FAMILIES, MUTATIONS, WORKLOAD, check_vectors, draft_plan, sha

ROOT = Path(__file__).resolve().parents[3]
MAPPING = ROOT / 'experiments/e04-control-security/expected/vector-mapping-candidate.json'
SOURCE_SUITES = {'normal': 'vectors', 'attack': 'attacks', 'history': 'histories',
                 'cache': 'cache_pairs', 'application': 'applications'}
UNSAFE_TERMINALS = dict(zip(MUTATIONS, ('Completed', 'UserError', 'Completed', 'Completed')))


def read(path):
    return json.loads(Path(path).read_text())


def expected_for(source, binding):
    if 'expected_by_binding' in source:
        require(binding in source['expected_by_binding'], 'unregistered source binding')
        expected = deepcopy(source['expected_by_binding'][binding])
    else:
        expected = deepcopy(source.get('expected', {'outcome': 'commit', 'terminals': ['Completed']}))
    if 'outcome' not in expected:
        require(len(expected.get('steps', [])) == len(source['recipe']['steps']),
                'history has no independent per-step prediction')
        expected['outcome'] = expected['steps'][-1]['outcome']
        expected['terminals'] = expected['steps'][-1]['terminals']
    return expected


def source_by_id(plan):
    return {suite: {row['id']: row for row in plan['normal_draft'][key]}
            for suite, key in SOURCE_SUITES.items()}


def old_run(mapping):
    root = (ROOT / mapping['evidence_root']).resolve()
    require(root.is_dir(), 'sealed source run is absent')
    provenance = mapping['provenance']
    for name, key in [('config.json', 'run_config_sha256'), ('summary.json', 'run_summary_sha256')]:
        require(sha(root/name) == provenance[key], 'source batch '+name+' changed')
    # Later source revisions may append genuine probes or PATH anchors. Bind
    # the old witness to its sealed original bytes, then compare every reused
    # definition and the fixed denominator against today's source below.
    sealed_workload = root/'replay/experiments/workloads/control-security/v1'
    require(sha(sealed_workload/'inventory.json') == provenance['inventory_sha256']
            and sha(sealed_workload/'normal-draft.json') == provenance['normal_draft_sha256'],
            'sealed inventory or original source definitions changed')
    seal = read(root/'prepare-seal.json')
    require(seal['config.json'] == provenance['run_config_sha256']
            and seal['path-audit.json'] == sha(root/'path-audit.json'),
            'sealed source inventory/config changed')
    config, summary, inventory = read(root/'config.json'), read(root/'summary.json'), read(root/'path-audit.json')
    require(config['inputs']['experiments/workloads/control-security/v1/inventory.json']
            == provenance['inventory_sha256']
            and config['inputs']['experiments/workloads/control-security/v1/normal-draft.json']
            == provenance['normal_draft_sha256']
            and config['plan']['draft_sha256'] == provenance['normal_draft_sha256'],
            'source batch input manifest differs from sealed definitions')
    require(summary['status'] == mapping['source_run_status'] == 'INCOMPLETE'
            and summary['science_pass'] is False and mapping['source_run_science_pass'] is False,
            'candidate misrepresents incomplete source run')
    require(config['plan']['case_targets'] == coverage_targets(),
            'source run used a different fixed denominator')
    current = draft_plan(config['profile'])
    old_sources, current_sources = source_by_id(config['plan']), source_by_id(current)
    # The newer duplicate-Stage application definitions are appended.  Every
    # mapped old definition must remain byte-for-byte the same independent input.
    for suite, values in old_sources.items():
        require(all(current_sources[suite].get(identity) == value for identity, value in values.items()),
                'old source definition changed since the sealed run: '+suite)
    return root, config, summary, inventory, current_sources


def transcript(root, witness, cache):
    path = (root/witness['raw']).resolve()
    require(path.is_relative_to(root) and path.suffixes[-2:] == ['.jsonl', '.gz'],
            'witness escaped the sealed JSONL root')
    if path not in cache:
        raw_bytes = gzip.decompress(path.read_bytes())
        lines = raw_bytes.splitlines(keepends=True)
        require(len(lines) >= 3 and all(line.endswith(b'\n') for line in lines),
                'truncated witness JSONL')
        records = [json.loads(line) for line in lines]
        request_path = path.with_name(path.name.removesuffix('.jsonl.gz')+'.request.json')
        request_bytes = request_path.read_bytes()
        request = json.loads(request_bytes)
        header, footer = records[0], records[-1]
        require(header['record_type'] == 'header' and footer['record_type'] == 'footer'
                and footer['completed'] is True and footer['vector_count'] == len(records)-2
                and header['source_mode'] == 'production-real'
                and header['request'] == request
                and header['request_sha256'] == hashlib.sha256(request_bytes).hexdigest()
                and footer['transcript_sha256'] == hashlib.sha256(b''.join(lines[:-1])).hexdigest(),
                'witness header/request/footer seal invalid')
        cache[path] = (header, request, records)
    header, request, records = cache[path]
    hits = [record for record in records[1:-1] if record['vector_id'] == witness['sample']]
    requested = [row for row in request['vectors'] if row['id'] == witness['sample']]
    require(len(hits) == len(requested) == 1 and hits[0]['source_mode'] == 'production-real'
            and hits[0]['probe'] == requested[0]['probe'] == witness['probe'] == 'trace'
            and requested[0]['setup'] == witness['setup']
            and header['seed'] == request['seed'] == 0,
            'witness is not the one real trace sample')
    return path, header, requested[0], hits[0]


def candidate_row(candidate, source, binding, targets):
    row = dict(id='freeze-'+candidate['source_definition_id']+'-'+binding,
                source_definition_id=candidate['source_definition_id'],
                source_suite=candidate['source_suite'], workload=source['workload'],
                binding=binding, family=candidate['family'], mutation=None,
                source_mode='production-real', recipe=deepcopy(source['recipe']),
                expected=expected_for(source, binding), path_targets=sorted(targets),
                case_ids=sorted(case for case, required in coverage_targets().items()
                                if case != 'E04-PATH' and set(targets) & set(required)))
    if source.get('genesis_variant'):
        row['genesis_variant'] = source['genesis_variant']
    return row


def generate(mapping_path=MAPPING):
    mapping = read(mapping_path)
    require(mapping['schema'] == 'txplane.e04.vector-mapping-candidate.v1'
            and mapping['status'] == 'CANDIDATE_NOT_ADMITTED', 'wrong E04 source mapping')
    root, _, summary, inventory, sources = old_run(mapping)
    fixed = coverage_targets()
    trace_cache, validated, witnessed = {}, {}, []
    for candidate in mapping['vector_candidates']:
        suite, identity = candidate['source_suite'], candidate['source_definition_id']
        source = sources[suite][identity]
        require(source['workload'] == candidate['workload']
                and source.get('family', 'control') == candidate['family']
                and source['mode'] == candidate['mode']
                and set(candidate['path_targets']) == set(candidate['target_witness']),
                'candidate no longer names the frozen source and targets: '+identity)
        by_binding = defaultdict(list)
        for target, witness in candidate['target_witness'].items():
            require(any(target in fixed[case] for case in candidate['case_ids'] if case != 'E04-PATH'),
                    'witness target is outside its fixed case')
            binding = witness['binding']
            path, header, request_row, record = transcript(root, witness, trace_cache)
            require(path.name == witness['raw'].split('/')[-1]
                    and request_row['recipe'] == source['recipe']
                    and request_row['family'] == candidate['family']
                    and request_row['mutation'] is None
                    and record['initialization']['setup'] == witness['setup'],
                    'record did not execute the independent source recipe')
            key = (path, witness['sample'], identity, binding)
            if key not in validated:
                vector = candidate_row(candidate, source, binding, candidate['path_targets'])
                bpa = header['artifacts']['guest_bpa']['sha256']
                executions = record['executions']
                if len(executions) > 1:
                    verify_history(executions, vector, probe='trace', bpa_sha256=bpa)
                else:
                    verify_execution(executions[0]['execution'], vector, probe='trace', bpa_sha256=bpa)
                validated[key] = evidenced_targets(executions, vector, inventory, 'trace')
            require(target in validated[key], 'candidate target not proved by current oracle: '+target)
            by_binding[binding].append(target)
        for binding, targets in sorted(by_binding.items()):
            row = candidate_row(candidate, source, binding, targets)
            require(row['case_ids'] and row['path_targets'], 'empty witnessed vector')
            witnessed.append(row)
    safe_direct = {case: {target for row in witnessed if case in row['case_ids']
                          for target in row['path_targets'] if target in targets}
                   for case, targets in fixed.items()}
    require(all(safe_direct[case] == set(mapping['cases'][case]['per_vector_targets'])
                for case in fixed if case != 'E04-PATH'),
            'witnessed target partition differs from sealed mapping')
    findings = summary['counterfactual']
    counts = Counter((row['kind'], row['seed']) for row in findings['findings']
                     if row['status'] == 'COUNTEREXAMPLE')
    require(findings['status'] == 'PASS' and len(findings['findings']) == 12
            and counts == Counter({(kind, seed): 1 for kind in MUTATIONS for seed in (0, 1, 2)}),
            'four three-seed real source counterfactuals not sealed')
    unsafe = []
    for definition in definitions():
        kind = definition['mutation_kind']
        require(all(row['safe_terminal'] == 'UserError'
                    and row['unsafe_terminal'] == UNSAFE_TERMINALS[kind]
                    for row in findings['findings'] if row['kind'] == kind),
                'unsafe terminal differs from independent source prediction')
        unsafe.append(dict(id='freeze-'+kind, source_definition_id=definition['id'],
                           workload=definition['workload'], binding=definition['binding'],
                           family=definition['family'], mutation={'kind': kind},
                           source_mode='controlled-unsafe-production',
                           recipe=deepcopy(definition['recipe']),
                           expected={'outcome': 'bypass', 'terminals': [UNSAFE_TERMINALS[kind]]},
                           path_targets=['counterfactual/'+kind], case_ids=['E04-ATTACK']))
    direct = {case: sorted({target for row in witnessed+unsafe if case in row['case_ids']
                            for target in row['path_targets'] if target in targets})
              for case, targets in fixed.items()}
    external = {case: sorted(EXTERNAL_TARGETS.get(case, set())) for case in fixed}
    missing = {case: sorted(set(targets)-set(direct[case])-set(external[case]))
               for case, targets in fixed.items() if case != 'E04-PATH'}
    interaction_sources = [row for row in draft_plan()['normal_draft']['cache_pairs']
                           if row.get('interaction')]
    require(len(interaction_sources) == 20, 'history/cache interaction denominator changed')
    proposed_interactions = [dict(source_definition_id=source['id'],
                                  binding=binding, workload=source['workload'],
                                  family=source['family'], interaction=source['interaction'],
                                  comparison_group='interaction/'+source['id'].rsplit('-cache-', 1)[0]+'/'+binding,
                                  recipe=deepcopy(source['recipe']),
                                  expected=expected_for(source, binding),
                                  evidence_status='not witnessed in sealed source batch')
                             for source in interaction_sources for binding in ('mandatory', 'selected')]
    stage_sources = [sources['application'][identity]
                     for identity in ('swap-duplicate-stage', 'liquidation-duplicate-stage')]
    proposed_stage = [dict(source_definition_id=source['id'], binding='selected',
                           workload=source['workload'], family=source['family'],
                           recipe=deepcopy(source['recipe']), expected=expected_for(source, 'selected'),
                           proposed_target='app/'+source['workload']+'/duplicate-stage',
                           evidence_status='not witnessed in sealed source batch')
                      for source in stage_sources]
    return dict(schema='txplane.control-vector-freeze-candidate.v1', status='INCOMPLETE', admitted=False,
                science_pass=False, source_run=mapping['source_run'],
                source_run_summary_sha256=mapping['provenance']['run_summary_sha256'],
                source_path_audit_sha256=sha(root/'path-audit.json'),
                source_mapping_sha256=sha(mapping_path),
                fixed_denominators={case: len(targets) for case, targets in fixed.items()},
                witnessed_safe_vectors=witnessed, real_source_unsafe_vectors=unsafe,
                direct_targets=direct, external_proof_targets=external, unmapped_direct_targets=missing,
                old_source_structural_path_status=summary['cases']['E04-PATH']['status'],
                unverified_planned_interactions=proposed_interactions,
                unverified_new_application_stage=proposed_stage,
                scope='old sealed raw supports only this candidate subset; external proofs and final same-source science are separate')


def propose(mapping_path=MAPPING):
    """Add explicit new probe obligations without presenting predictions as evidence."""
    witnessed = generate(mapping_path)
    rows = deepcopy(witnessed['witnessed_safe_vectors'] + witnessed['real_source_unsafe_vectors'])
    draft = draft_plan()['normal_draft']
    fixed = coverage_targets()
    # These are independently reviewable assignments to concrete guest inputs.
    # Each assignment must still pass evidenced_targets() in every fresh run.
    additions = {
        'core-normal': {'object/load', 'object/store', 'exit/object-access/load-store'},
        'core-positive-ordinary-control': {'path/intra-domain-allowed',
                                          'exit/intra-domain-allowed/ordinary-jal-jalr'},
        'core-positive-create': {'entry/kcall/KCALL_OBJECT_CREATE'},
        'core-cross-page': {'object/cross-page-load', 'object/cross-page-store'},
        'core-foreign-object-alias': {'check/object-access/alias', 'object/alias-rejection'},
        'user-kcall-invalid-buffer': {'check/user-kcall/buffers'},
        'user-kcall-short-event-request': {'check/user-kcall/request-ABI', 'check/user-kcall/gas'},
        'user-kcall-bound-event-request': {'check/user-kcall/gas'},
        'assigned-unregistered-kcall-get': {'entry/kcall/KCALL_GET'},
        'assigned-unregistered-kcall-put': {'entry/kcall/KCALL_PUT'},
        'assigned-unregistered-kcall-alloc': {'entry/kcall/KCALL_ALLOC'},
        'assigned-unregistered-kcall-service': {'entry/kcall/KCALL_SERVICE'},
        'liquidation-resource-slots': {'attack/resource-failure/slots', 'attack/resource-failure/depth'},
        'swap-wrong-caller': {'effect/failure-no-partial-write'},
        'swap-invalid-module-return': {'effect/kernel-fault-no-business-receipt'},
    }
    planned = []
    for suite, key in SOURCE_SUITES.items():
        for source in draft[key]:
            identity = source['id']
            is_cache = suite == 'cache'
            is_stage = identity in ('swap-duplicate-stage', 'liquidation-duplicate-stage')
            if identity not in additions and not is_cache and not is_stage:
                continue
            bindings = source.get('bindings', ['mandatory', 'selected'])
            if identity == 'swap-wrong-caller':
                bindings = ['selected']
            elif identity == 'swap-invalid-module-return':
                bindings = ['invalid_return']
            for binding in bindings:
                targets = set(additions.get(identity, ()))
                if identity == 'user-kcall-bound-event-request' and binding == 'selected':
                    targets.add('check/user-kcall/bound-KCALL_REQUEST')
                if is_cache:
                    targets.add('effect/single-fee-settlement')
                if is_stage:
                    targets.add('app/'+source['workload']+'/duplicate-stage')
                candidate = dict(source_definition_id=identity, source_suite=suite,
                                 family=source.get('family', 'control'))
                row = candidate_row(candidate, source, binding, targets)
                if is_cache:
                    history = identity.rsplit('-cache-', 1)[0]
                    row['comparison_group'] = ('interaction/'+history+'/'+binding
                                               if source.get('interaction') else
                                               'cache/'+source['workload']+'/'+binding)
                    if source.get('interaction'):
                        row['interaction'] = source['interaction']
                if is_stage:
                    row['application_check'] = 'duplicate-stage'
                existing = next((old for old in rows if old['id'] == row['id']), None)
                if existing is not None:
                    require(existing['recipe'] == row['recipe'] and existing['expected'] == row['expected'],
                            'new probe changed an independently witnessed input: '+identity)
                    existing['path_targets'] = sorted(set(existing['path_targets']) | targets)
                    existing['case_ids'] = sorted(set(existing['case_ids']) | set(row['case_ids']))
                else:
                    rows.append(row)
                planned.append(dict(id=row['id'], targets=sorted(targets)))
    direct = {case: sorted({target for row in rows if case in row['case_ids']
                            for target in row['path_targets'] if target in targets})
              for case, targets in fixed.items()}
    missing = {case: sorted(set(targets)-set(direct[case])-EXTERNAL_TARGETS.get(case,set()))
               for case, targets in fixed.items() if case != 'E04-PATH'}
    error = None
    try:
        check_vectors(rows)
    except ValueError as exc:
        error = str(exc)
    return dict(schema='txplane.control-vector-proposal.v1', status='INCOMPLETE' if error else 'PLANNED',
                admitted=False, science_pass=False, vectors=rows, planned_new_probes=planned,
                fixed_denominators={case: len(targets) for case,targets in fixed.items()},
                direct_targets=direct, external_proof_targets={case: sorted(EXTERNAL_TARGETS.get(case,set()))
                                                             for case in fixed},
                unmapped_direct_targets=missing,
                missing_families=sorted(set(FAMILIES)-{row['family'] for row in rows}),
                admission_error=error,
                scope='planned exact guest inputs and independent target obligations; requires fresh same-source execution')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mapping', type=Path, default=MAPPING)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--propose', action='store_true')
    args = parser.parse_args()
    result = propose(args.mapping) if args.propose else generate(args.mapping)
    data = json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2)+'\n'
    if args.output:
        args.output.write_text(data)
    else:
        print(data, end='')
