#!/usr/bin/env python3
"""Validate versioned claim/gate/atom references and scope; never promote evidence.

Schema v1 remains JSON-compatible YAML. Run this read-only validator in addition
to the existing experiment case registry validator. No guest/build invocation.
"""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REVISION = 'p1-cost-20261023-v1'
REGISTRY_DIGESTS = {
    "claims.yaml": "6f39eb40b22e9d80c86fd13640e3b7bef2481ae4d3b523902aa06500c71feec4",
    "evidence.yaml": "e4ead34c24e7fc00e2364c1a22f62724eb4a2c302ac506e1842c3b13ec282c64",
    "scores.yaml": "7792d6566eec897f80b01b042cfad8733d381157321c17b80a2c2bd25ab3abb6",
    "techniques.yaml": "6226b093ea79bd66b9e56b9f0e1b96cf740191d2e8bc3e4f14cb4d85b66d8ea7",
}
COST = ['EA-E03-DOMAIN', 'EA-E06-STAGES', 'EA-E07-COST-CLEANUP',
        'EA-E07-SEC', 'EA-E07-FUNC', 'EA-E07-LIFETIME-DECOUPLING',
        'EA-E07-COST-ARTIFACT-CACHE', 'EA-E07-EXECUTION-ORGANIZATION']
G5 = 'EA-E07-LIFETIME-DECOUPLING'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'duplicate JSON key: '+key)
            result[key] = value
        return result
    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def index(rows, label):
    require(isinstance(rows, list) and all(isinstance(x, dict) and isinstance(x.get('id'), str) for x in rows), 'invalid '+label)
    result = {x['id']: x for x in rows}
    require(len(result) == len(rows), 'duplicate '+label+' IDs')
    return result


def flag(context, key):
    value = context.get(key)
    require(value is None or type(value) is bool, 'scope condition must be boolean or unknown: '+key)
    return value


def resolve_gate(gate, context, atoms=None):
    """Three-valued conditions. False needs a reason; unknown never disappears."""
    required = list(gate.get('base_required_evidence', []))
    excluded, unresolved = [], []
    rule = gate.get('required_when')
    if rule:
        values = [flag(context, key) for key in rule['when_any']]
        if True not in values:
            # A conditional prerequisite without proof of non-applicability stays pending.
            unresolved.append(dict(evidence_id=gate['id'], reason='required_when lacks a true condition or explicit scoped exclusion'))
    for rule in gate.get('conditional_required_evidence', []):
        values = [flag(context, key) for key in rule['when_any']]
        target = rule['evidence_id']
        if True in values:
            required.append(target)
        elif None in values:
            unresolved.append(dict(evidence_id=target, reason='unknown condition'))
        else:
            reason = context.get('exclusions', {}).get(rule['excluded_reason_key'])
            exemption = rule.get('exclusion_requires')
            exempt = exemption is None or flag(context, exemption) is True
            if isinstance(reason, str) and reason.strip() and exempt:
                excluded.append(dict(evidence_id=target, reason=reason, counted_as_pass=False))
            else:
                unresolved.append(dict(evidence_id=target, reason='false condition needs explicit exclusion reason/exemption'))
    require(len(required) == len(set(required)), 'duplicate resolved gate atoms')
    cases = list(gate.get('case_ids', []))
    if atoms is not None:
        for ref in required:
            atom = atoms[ref]
            cases.extend(atom.get('case_ids', [atom['case_id']] if 'case_id' in atom else []))
    return dict(required_evidence=required, required_case_ids=list(dict.fromkeys(cases)),
                required_or_pending_evidence=list(dict.fromkeys(required+[x['evidence_id'] for x in unresolved])),
                excluded=excluded, unresolved=unresolved, gate_pass_inferred=False)


def combined_scope(claim, atoms):
    """A required atom can add a condition; the lane cannot erase that obligation."""
    base = claim.get('gate_scope', {})
    contexts = [{**base, **atoms[ref].get('gate_scope', {})} for ref in claim['required_evidence']]
    result = dict(base)
    for key in ['declares_profile_history', 'primary_count_trace', 'probe_comparison']:
        values = [flag(ctx, key) for ctx in contexts]
        result[key] = True if True in values else None if None in values else False
    # Exemption must hold for every required atom; inherited declaration is explicit.
    values = [flag(ctx, 'off_only_no_probe_question') for ctx in contexts]
    result['off_only_no_probe_question'] = all(value is True for value in values)
    return result


def acyclic(claims):
    active, done = set(), set()
    def visit(key):
        require(key not in active, 'claim dependency cycle at '+key)
        if key in done:
            return
        active.add(key)
        for dep in claims[key].get('depends_on', []):
            require(dep in claims, 'unknown claim dependency: '+dep)
            visit(dep)
        active.remove(key)
        done.add(key)
    for key in claims:
        visit(key)


def validate_documents(claim_document, evidence_document, technique_document):
    for d in [claim_document, evidence_document, technique_document]:
        require(d.get('schema_version') == 1, 'unsupported schema version')
    claims = index(claim_document['claims'], 'claim')
    atoms = index(evidence_document['evidence'], 'evidence')
    techniques = index(technique_document['techniques'], 'technique')
    acyclic(claims)
    for id, claim in claims.items():
        if claim.get('aggregate_only'):
            require('science_pass' not in claim and 'required_evidence' not in claim, 'aggregate P1 must not acquire science qualification')
            require(set(claim.get('derived_from', [])) <= set(claims), 'unknown aggregate lane')
            continue
        required = claim.get('required_evidence', [])
        gates = claim.get('required_gate_evidence', [])
        require(required and len(required) == len(set(required)), 'empty/duplicate required evidence: '+id)
        require(len(gates) == len(set(gates)), 'duplicate required gates: '+id)
        require(set(required+gates) <= set(atoms), 'dangling evidence/gate reference: '+id)
        require(set(claim.get('required_techniques', [])) <= set(techniques), 'unknown technique: '+id)
        for ref in required:
            require(atoms[ref]['evidence_role'] == 'claim' and atoms[ref]['primary_claim'] == id, 'foreign/gate atom counted as claim credit: '+ref)
        for ref in gates:
            require(atoms[ref]['evidence_role'] == 'gate_only', 'science atom used as gate: '+ref)
    for id, atom in atoms.items():
        role = atom['evidence_role']
        require(role in ['claim', 'gate_only', 'background'], 'unknown evidence role')
        if role == 'claim':
            require(atom['primary_claim'] in claims and atom['primary_claim'] in atom['claims_supported'], 'unknown/mismatched primary claim')
        elif role == 'gate_only':
            require(atom['primary_claim'] is None and atom['claims_supported'] == [], 'gate cannot earn claim credit')
        else:
            require(atom['primary_claim'] is None and atom['science_credit_eligible'] is False, 'background cannot earn claim credit')
        refs = atom.get('base_required_evidence', []) + atom.get('required_gate_evidence', []) + atom.get('required_gate_atoms', [])
        refs += [r['evidence_id'] for r in atom.get('conditional_required_evidence', [])]
        require(set(refs) <= set(atoms), 'dangling nested atom: '+id)
        if id.startswith('GATE-H6-S-'):
            for ref in atom.get('base_required_evidence', []) + [r['evidence_id'] for r in atom.get('conditional_required_evidence', [])]:
                require(atoms[ref]['evidence_role'] == 'gate_only', 'C3 history science credit leaked into H6-S')
        for rule in atom.get('conditional_required_evidence', []) + ([atom['required_when']] if 'required_when' in atom else []):
            require(isinstance(rule['when_any'], list) and rule['when_any'] and all(isinstance(x, str) for x in rule['when_any']), 'invalid conditional rule')
    require(claims['P1-Cost']['depends_on'] == ['C2'], 'Cost must depend on C2 only')
    require(claims['P1-Share']['depends_on'] == ['C1', 'C2'], 'Share C1/C2 dependency changed')
    require(claims['P1-Cost']['required_evidence'] == COST, 'current Cost denominator drift')
    for id in ['C2', 'P1-Cost', 'P1-Share']:
        require(claims[id]['threshold'] == 'M3', 'maturity threshold changed')
    require(claims['P1-Cost']['required_gate_evidence'] == ['GATE-H0', 'GATE-H1', 'GATE-H5-COST', 'GATE-H6-S-COST'], 'Cost gate boundary drift')
    require(claims['P1-Share']['required_gate_evidence'] == ['GATE-H0', 'GATE-H1', 'GATE-H5-SHARE', 'GATE-H6-S-SHARE'], 'Share gate boundary drift')
    require(claims['C2']['required_gate_evidence'] == ['GATE-H0', 'GATE-H1', 'GATE-H6-S-C2', 'GATE-H6-S-E04-PROBE'], 'C2 replay/probe prerequisite drift')
    require(atoms['GATE-H5-COST']['base_required_evidence'] == COST, 'H5 Cost denominator mismatch')
    require(atoms['GATE-H5-COST']['case_ids'] == [atoms[k]['case_id'] for k in COST], 'H5 Cost case boundary mismatch')
    require(atoms['GATE-H5-SHARE']['base_required_evidence'] == ['EA-E06-STAGES', 'EA-E07-SHARE-IPC'], 'H5 Share boundary mismatch')
    require('E07-SHARE-IPC' not in atoms['GATE-H5-COST']['case_ids'] and 'E07-LIFETIME-DECOUPLING' not in atoms['GATE-H5-SHARE']['case_ids'], 'Cost/Share scientific scope leak')
    require(atoms['GATE-H5-SHARE']['case_ids'] == ['E06-STAGES', 'E07-SHARE-IPC'], 'H5 Share case boundary mismatch')
    for id in ['GATE-H5-COST', 'GATE-H5-SHARE']:
        require(atoms[id]['required_projection'] == 'local-performance-oracle-and-provenance', 'H5 must not recursively require atom external SciencePass')
    resolutions = {}
    for id in ['P1-Cost', 'P1-Share', 'C2']:
        resolutions[id] = {k: resolve_gate(atoms[k], combined_scope(claims[id], atoms), atoms) for k in claims[id]['required_gate_evidence']}
    for id in ['GATE-H6-S-COST', 'GATE-H6-S-SHARE']:
        gate = atoms[id]
        require(gate['base_required_evidence'] == ['EA-E08-A', 'EA-E08-B'] and gate['case_ids'] == ['E08-A', 'E08-B'], 'H6-S A/B base drift')
        require(gate['conditional_required_evidence'] == [
            dict(evidence_id='GATE-H6-S-HISTORY', when_any=['declares_profile_history'], excluded_reason_key='E08-C'),
            dict(evidence_id='EA-E08-D', when_any=['primary_count_trace', 'probe_comparison'], excluded_reason_key='E08-D', exclusion_requires='off_only_no_probe_question')], 'H6-S C/D condition drift')
    require(atoms['GATE-H6-S-C2']['base_required_evidence'] == ['EA-E08-A', 'EA-E08-B'], 'C2 base replay drift')
    own = atoms[G5]
    resolved = resolve_gate(atoms['GATE-H6-S-COST'], own['gate_scope'], atoms)
    require(not resolved['unresolved'] and own['required_gate_atoms'] == resolved['required_evidence'], 'G5 primary diagnostics lack explicit required A/B/D gate atoms')
    require(own['primary_claim'] == 'P1-Cost' and own['status'] == 'scoped-pass' and own['engineering_complete'] is True and own['own_scope_pending'] == [], 'G5 own completion binding mismatch')
    require(own['science_credit_eligible'] is False and own['science_pass'] is False and own['paper_ready'] is False, 'G5 local completion must not promote external science')
    for id in ['EA-E07-COST-ARTIFACT-CACHE', 'EA-E07-EXECUTION-ORGANIZATION']:
        require(atoms[id]['status'] == 'not-run' and atoms[id]['run_ids'] == [] and atoms[id]['science_credit_eligible'] is False and atoms[id]['science_pass'] is False and atoms[id]['paper_ready'] is False, 'planned atom was promoted')
    return dict(status='PASS', qualification='STRUCTURE_AND_SCOPE_ONLY_NO_PROMOTION',
                claims=len(claims), evidence_atoms=len(atoms), cost_required_evidence=COST,
                gate_resolutions=resolutions, g5_h6_s_resolution=resolved,
                g5_own_complete=True, g5_own_pending=[], g5_science_pass=False, g5_paper_ready=False,
                required_atoms_not_science_qualified=[id for id in COST if not atoms[id]['science_credit_eligible']],
                external_gate_status={id: atoms[id]['status'] for id in ['GATE-H0', 'GATE-H1', 'GATE-H5-COST', 'GATE-H6-S-COST', 'GATE-H6-A']},
                applicability_resolved=all(not r['unresolved'] for v in resolutions.values() for r in v.values()),
                promotion_performed=False, guest_executions=0)


def validate_repository(root=ROOT, *, registry_only=True, historical_root=None):
    directory = root/'experiments/manifests'
    claims, evidence, techniques = [read(directory/(k+'.yaml')) for k in ['claims', 'evidence', 'techniques']]
    result = validate_documents(claims, evidence, techniques)
    require(claims['registry_revision'] == evidence['registry_revision'] == REVISION, 'registry identity mismatch')
    for name, expected in REGISTRY_DIGESTS.items():
        require(sha(directory/name) == expected, 'registry digest differs: ' + name)
    result.update(revision=REVISION, registry_digests='PASS', g5_bindings='NOT_CHECKED')
    if historical_root is not None:
        raise ValueError(
            'historical sealed G3/G5 audit bindings were retired from the current-source registry; '
            'new collections use runner receipts under each batch root and do not require in-tree '
            'acceptance markdown or archived experiment reports'
        )
    if not registry_only:
        raise ValueError(
            'current-source validation is registry-only; '
            'historical in-tree sealed reports and acceptance markdown are not required'
        )
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='new result file; refuse overwrite')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--registry-only', action='store_true',
                      help='verify the versioned claim and evidence registries (default)')
    mode.add_argument('--verify-historical', type=Path, metavar='BATCH_ROOT',
                      help='retired: historical sealed G3/G5 audit is no longer part of current-source validation')
    args = parser.parse_args()
    try:
        result = validate_repository(historical_root=args.verify_historical)
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(json.dumps(dict(status='FAIL', error=str(error), promotion_performed=False), ensure_ascii=False))
        raise SystemExit(1)
    if args.output:
        with args.output.open('x') as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
    print(json.dumps(result, ensure_ascii=False, indent=2))
