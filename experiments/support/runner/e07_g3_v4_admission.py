"""OPT-011 G3-D new-batch admission audit; never upgrades historical V3 PASS.

This is an evidence gate, not a producer of execution results. Each gate must
name new hashed evidence covering the exact build set. Missing gates remain
INCOMPLETE. Formal timing belongs to e07_g3_sampling.py.
"""
import argparse
import hashlib
import json
from pathlib import Path

from e07_g3_matrix import PLACEMENTS, paper_matrix

GATES = ('positive-equivalence', 'optional-rule-rejection', 'nonempty-rollback-recovery',
         'context-fail-closed', 'static-self-protection-and-unwired-counterfactual',
         'oracle-mutations', 'clean-isolation')
PROFILE = dict(call_bytes=16384, return_bytes=16384, abi_positions_per_direction=128,
               object_positions_per_direction=64, copied_bytes_per_tx=1048576,
               distinct_objects=64, grant_history=256, effect_candidates=64,
               frame_history=65, write_epoch_history=256)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def demand(scenario):
    """Bound actual fixture histories, not just simultaneous active objects.

    WriteEpoch: root writable provenance plus child publication/parent resume.
    Synthetic root has 24B descriptor +64B header; child 24B+24B header.
    These are explicit lower-bound canonical copy charges, not measured bytes.
    """
    n = scenario.n
    if scenario.rule == 'GrantShapeGuard':
        k = scenario.k
        return dict(distinct_objects=k, grant_history=k*(n+1), frame_history=n+1,
                    write_epoch_history=(k//2)*(1+2*n), effect_candidates=k//2,
                    call_bytes=24*k+4, return_bytes=4,
                    abi_positions_per_direction=k+1, object_positions_per_direction=k)
    if scenario.rule == 'SyntheticGuard':
        return dict(distinct_objects=1, grant_history=n+1, frame_history=n+1,
                    write_epoch_history=1+2*n, effect_candidates=1,
                    call_bytes=88+scenario.s, return_bytes=4,
                    abi_positions_per_direction=1+16+scenario.s//256+(scenario.s%256)//4,
                    object_positions_per_direction=1)
    return dict(distinct_objects=0, grant_history=0, frame_history=n+1,
                write_epoch_history=0, effect_candidates=0, call_bytes=4,
                return_bytes=4, abi_positions_per_direction=1, object_positions_per_direction=0)


def audit_matrix(profile):
    require(set(profile) == set(PROFILE), 'profile declaration must list every shared budget')
    require(all(type(v) is int and v > 0 for v in profile.values()), 'invalid profile budget')
    results = []
    for scenario in paper_matrix():
        used = demand(scenario)
        for name, count in used.items():
            require(count <= profile[name], f'{scenario.id}: {name} demand {count} exceeds {profile[name]}')
        results.append(dict(scenario=scenario.id, estimated_history_demand=used))
    return results


def check_provider(placement, evidence):
    require(placement in PLACEMENTS, 'unknown placement')
    require(evidence['semantic_position'] == placement, 'semantic position relabelled')
    require(evidence['security_abi'] == 4, 'historical V3 is not new borrowed ABI evidence')
    expected = 'module' if placement == 'kernel-module' else 'none' if placement == 'contract-static' else 'builtin'
    require(evidence['provider_kind'] == expected, 'wrong provider kind')
    imports = evidence['security_imports']
    require(isinstance(imports, list), 'imports must be explicit')
    require(len(imports) == (1 if placement == 'kernel-module' else 0), 'unused/missing SECURITY artifact')
    require(evidence['binding_verified'] is True and evidence['execution_verified'] is True,
            'provider metadata alone does not prove real execution')
    require(evidence.get('identity_evidence'), 'missing provider/import/dispatch identity evidence')


def audit(spec):
    require(spec.get('schema') == 'txplane.e07.g3-v4-admission-input.v1', 'wrong new-batch schema')
    require(spec.get('historical_results_reused') is False, 'new ABI requires new execution evidence')
    builds = spec['builds']
    require(builds, 'no builds')
    identities = {}
    toolchain = optimization = None
    sources = None
    for filename, digest in builds.items():
        directory=Path(filename).resolve()
        manifest_path=directory/'resolved.json'
        require(sha(manifest_path) == digest, 'changed build manifest: ' + str(manifest_path))
        manifest=json.loads(manifest_path.read_text())
        from e07_g3_providers import is_v4
        require(is_v4(manifest), 'admission requires a newly built V4 manifest')
        for name, expected in manifest['files'].items():
            require(sha(directory/name)==expected, 'changed build artifact')
        identity=manifest.get('source')
        if identity is None: identity=json.loads((directory/'source.json').read_text())['files']
        require(identity, 'missing source snapshot')
        if sources is None:sources=identity
        require(sources==identity, 'mixed source snapshots')
        tools=json.loads((directory/'toolchains.json').read_text())
        require(tools['status']=='PASS', 'failed toolchain validation')
        actual_optimization=json.loads((directory/'compile-profile.json').read_text())
        for name, expected in actual_optimization['files'].items():
            require(sha(directory/name)==expected, 'changed compiler configuration')
        if toolchain is None:toolchain=tools['toolchains']
        if optimization is None:optimization=actual_optimization['environment']
        require(toolchain==tools['toolchains'] and optimization==actual_optimization['environment'], 'inconsistent build toolchain/optimization')
        identities[str(directory)] = digest
    capacity = audit_matrix(spec['profile'])
    require(set(spec['providers']) == set(PLACEMENTS), 'missing placement provenance')
    for placement, evidence in spec['providers'].items():
        check_provider(placement, evidence)
    evidence_files = []
    for item in spec['evidence']:
        require(sha(item['path']) == item['sha256'], 'changed evidence')
        record = json.loads(Path(item['path']).read_text())
        require(record.get('builds') == identities, 'evidence does not bind exact new build set')
        require(record.get('security_abi') == 4, 'old evidence cannot admit V4')
        require(record.get('status') == 'PASS', 'failed evidence')
        require(record.get('memory_backend')=='software-mmu' and record.get('interpreter_loop')=='reference-with-step-quiet', 'missing actual execution mode evidence')
        require(item['gate'] in GATES, 'unknown admission gate')
        evidence_files.append(item)
    covered = {item['gate'] for item in evidence_files}
    gates = {name: 'PASS' if name in covered else 'MISSING' for name in GATES}
    return dict(schema='txplane.e07.g3-semantic-admission.v2',
                status='PASS' if covered == set(GATES) else 'INCOMPLETE',
                security_abi=4, builds=identities, profile=spec['profile'],
                providers=spec['providers'], gates=gates, evidence=evidence_files,
                common_settings=dict(memory_backend='software-mmu',interpreter_loop='reference-with-step-quiet',
                    toolchain=toolchain,optimization=optimization,resource_budgets=spec['profile']),
                matrix_capacity_audit=capacity, formal_timing_eligible=False,
                note='Capacity estimates are not dynamic counters; PASS gates require separate actual artifacts.')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', type=Path)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--capacity-only', action='store_true')
    args = p.parse_args()
    if args.capacity_only:
        result = dict(status='CAPACITY_PLAN_ONLY', profile=PROFILE, matrix=audit_matrix(PROFILE), formal_timing_eligible=False)
    else:
        p.error('--input required') if args.input is None else None
        result = audit(json.loads(args.input.read_text()))
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
