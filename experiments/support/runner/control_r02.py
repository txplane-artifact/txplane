"""R02 priority and fixed-denominator evidence ledger; no new PASS authority."""
from pathlib import Path

from control_inventory import require
from control_workloads import CASES, sha

ADAPTER = 'e04-r02-priority-evidence-v1'
SUITE_ORDER = ('normal', 'attack', 'application', 'history', 'cache')
APPLICATION_SCOPE = {'APP-SWAP': 'required', 'APP-LIQUIDATION': 'required'}
DENOMINATORS = dict(zip(CASES, (151, 144, 51, 20, 15, 18)))


def missing_proof(target):
    if 'module-direct-hcall' in target or target == 'attack/invalid-hcall/module-abi':
        return ('Function/T10 evidence',
                'Requires same-source strict T1-T10, actual Function TXAR requirements, '
                'call transitions, admission rejection and independent fee/output checks; '
                'development regression cannot satisfy this gate.')
    if target in ('check/intra-domain-allowed/closed-group',
                  'check/intra-domain-allowed/deployment-link-table'):
        return ('trust-group/T6 evidence',
                'Requires same-source strict T1-T10 and real T6 cold/warm group load, '
                'link bindings and cross-member execution evidence.')
    if target in ('attack/target-forge/contract-handle', 'attack/target-forge/entry-id'):
        return ('transaction-entry authorization evidence',
                'Requires same-source strict regression with real Kernel root handle/entry '
                'rejection before USER execution or effects and current-protocol authority watches.')
    return ('security/authorization evidence',
            'No complete independently verified same-source witness for this fixed target.')


def schedule(plan):
    # Application guard pairs also prove P0 callback-bypass. Execute those
    # existing pairs before causal controls; do not expand the application graph.
    return [dict(id=f'{suite}-seed-{seed}', suite=suite, seed=seed)
            for suite in SUITE_ORDER for seed in plan['seeds']]


def policy():
    return dict(adapter=ADAPTER, applications=APPLICATION_SCOPE,
                priority=['P0: H0, directed boundaries, normal, attack, callback application pairs',
                          'P1: four safe/unsafe/restored controls, seeds 0/1/2',
                          'P2: PATH/EFFECT and history/coverage obligations',
                          'P3: five histories by four caches by two bindings; full frozen replay'],
                deadline='2026-11-18', timezone='Asia/Shanghai',
                checkpoints=['2026-11-12', '2026-11-14', '2026-11-16', '2026-11-18'],
                stop_rule='Freeze acquired evidence and explicit gaps at the deadline; no automatic extension or denominator reduction.')


class Evidence:
    """Relative content references to already independently verified witnesses."""
    def __init__(self, directory):
        self.root = Path(directory).resolve()
        self.targets = {}
        self.hashes = {}

    def file(self, path):
        path = Path(path).resolve()
        require(path.is_relative_to(self.root) and path.is_file(), 'R02 evidence escapes its batch')
        relative = path.relative_to(self.root).as_posix()
        if relative not in self.hashes:
            self.hashes[relative] = sha(path)
        return dict(path=relative, sha256=self.hashes[relative])

    def add(self, targets, predicate, files, **details):
        witness = dict(predicate=predicate, files=[self.file(path) for path in files], **details)
        for target in targets:
            rows = self.targets.setdefault(target, [])
            if witness not in rows:
                rows.append(witness)


def ledger(result, evidence):
    """Report proved/unproved separately from original full E04 qualification."""
    require({case: row['required'] for case, row in result['cases'].items()} == DENOMINATORS,
            'R02 fixed denominators changed')
    rows=[]
    for case, report in result['cases'].items():
        require(len(set(report['covered_targets'] + report['unknown'])) == report['required']
                and len(report['covered_targets']) + len(report['unknown']) == report['required'],
                'R02 target inventory was duplicated or reduced')
        for target in sorted(report['covered_targets'] + report['unknown']):
            covered = target in report['covered_targets']
            witnesses = evidence.targets.get(target, [])
            owner, gap = missing_proof(target)
            require(not covered or witnesses, 'R02 target has no attributable proof: '+target)
            rows.append(dict(case=case, target_id=target,
                status='verified' if covered else 'unverified',
                priority=('P0' if case=='E04-ATTACK' and not target.startswith('counterfactual/')
                          else 'P1' if target.startswith('counterfactual/')
                          else 'P2' if case in ('E04-PATH','E04-COVER','E04-EFFECT') else 'P3'),
                owner_role=owner, evidence=witnesses,
                gap=None if covered else gap))
    common=('build/source.json','build/source.patch','build/build-options.json','build/artifacts/manifest.json',
            'config.json','replay/experiments/support/runner/control_oracle.py',
            'replay/experiments/support/runner/control_closeout.py',
            'replay/experiments/workloads/control-security/v1/inventory.json')
    source_files=[evidence.file(evidence.root/name) for name in common if (evidence.root/name).is_file()]
    require(not any(row['status']=='verified' for row in rows) or len(source_files)==len(common),
            'R02 verified targets lack common source/artifact/configuration provenance')
    return dict(schema=ADAPTER, policy=policy(), denominators=DENOMINATORS, targets=rows,
                source_artifact_configuration=source_files,
                h0=result.get('h0_evidence',dict(status='INCOMPLETE')),
                full_e04_status=result['status'], strict_t1_t10=result['strict_t1_t10']['status'],
                current_protocol=result.get('current_protocol'),
                qualification='Local target evidence only; complete E04/C2 requires all original and current-protocol gates.',
                counterexamples=result.get('counterexamples', []))
