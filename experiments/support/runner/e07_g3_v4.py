"""G3-D V4 functionality entry point; no formal timing or historical PASS reuse.

Prepare one rule/size/probe at a time. Source must remain frozen during prepare.
Run checks new manifest identities before invoking existing real-VM runners.
"""
import argparse
import json
from pathlib import Path
from e05_comp import write
from e07_security import ROOT, sha
from e07_g3_providers import is_v4
from e07_g3_matrix import paper_matrix
from e07_g3_v4_admission import PROFILE, audit_matrix


def build_path(config, scenario):
    if scenario.rule == 'NoReentry': return Path(config['builds']['nr']).resolve()
    if scenario.rule == 'GrantShapeGuard': return Path(config['builds']['gs']).resolve()
    return Path(config['builds']['synthetic'][str(scenario.s)]).resolve()


def validate_builds(config):
    builds = sorted({build_path(config, s) for s in paper_matrix()})
    identities = {}
    source = None
    for build in builds:
        manifest = json.loads((build/'resolved.json').read_text())
        if not is_v4(manifest): raise ValueError('V3 build cannot be admitted as V4: '+str(build))
        for name, digest in manifest['files'].items():
            if sha(build/name) != digest: raise ValueError('changed artifact: '+str(build/name))
        current = manifest.get('source')
        if current is None: current = json.loads((build/'source.json').read_text())['files']
        if not current: raise ValueError('missing source identity')
        if source is None: source = current
        if source != current: raise ValueError('mixed source snapshots')
        identities[str(build)] = sha(build/'resolved.json')
    audit_matrix(config['profile'])
    return identities


def prepare(rule, output, size, probe):
    if rule == 'nr':
        from e07_security import prepare as build
        return build(output, four_positions=True, borrowed_v4=True, probe=probe)
    if rule == 'gs':
        from opt009_grant_shape import prepare as build
        return build(None, Path(output).resolve(), probe=probe, borrowed_v4=True)
    from e07_g3_synthetic import prepare as build
    return build(output, size, probe, borrowed_v4=True)


def run(config, output, extended_gates=True):
    """All 27 positives + existing optional negatives/recovery, trace required.

    Missing context/counterfactual/clean gates remain separate; this function
    deliberately cannot issue whole-experiment admission PASS.
    """
    from e07_security_nr import run as nr_run
    from opt009_grant_shape import run as gs_run, DEFAULT_POINTS
    from e07_g3_synthetic import run as synthetic_run
    identities = validate_builds(config)
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    write(output/'build-identities.json', identities)
    records = []
    for scenario in paper_matrix():
        build = build_path(config, scenario)
        if scenario.rule == 'GrantShapeGuard':
            # Existing GS runner validates four points plus negative/recovery.
            if scenario.id != 'GS-4x1': continue
            destination = output/'grant-shape'
            gs_run(build, None, destination, DEFAULT_POINTS, True)
        elif scenario.rule == 'NoReentry':
            destination = output/scenario.id
            nr_run(build, destination, scenario.n, scenario.contracts, 'trace', 1)
        else:
            destination = output/scenario.id
            synthetic_run(build, destination, scenario.r, scenario.n, probe='trace')
        records.append(dict(case=scenario.id, directory=str(destination)))
    synth = Path(config['builds']['synthetic']['1024']).resolve()
    for n in (1,8):
        destination = output/f'synthetic-negative-N{n}'
        synthetic_run(synth, destination, 64, n, probe='trace', negative=True)
        records.append(dict(case=f'synthetic-negative-N{n}',directory=str(destination)))
    if extended_gates:
        from e07_g3_context_faults import run as context_run
        from e07_g3_static_counterfactuals import run as static_run
        from e07_g3_gs_overwide import run as overwide_run
        gs=Path(config['builds']['gs']).resolve()
        context_run(output/'context-faults',synth,gs)
        static_run(synth,output/'static-counterfactuals')
        overwide_run(gs,output/'gs-overwide-counterfactuals')
        for case in ('context-faults','static-counterfactuals','gs-overwide-counterfactuals'):
            records.append(dict(case=case,directory=str(output/case)))
    modes=set()
    for raw in output.rglob('raw.jsonl'):
        with raw.open() as stream:header=json.loads(next(stream))
        modes.add((header.get('memory_backend'),header.get('interpreter_loop')))
    if modes!={('software-mmu','reference-with-step-quiet')}:
        raise ValueError('missing or inconsistent real VM execution mode')
    files = []
    for path in sorted(output.rglob('verification.json')):
        result=json.loads(path.read_text())
        if result.get('status')!='PASS': raise ValueError('failed semantic verification '+str(path))
        files.append(dict(path=str(path),sha256=sha(path)))
    result=dict(schema='txplane.e07.g3-v4-semantic-run.v1',status='PASS',security_abi=4,
                builds=identities,memory_backend='software-mmu',interpreter_loop='reference-with-step-quiet',records=records,verification_files=files,profile=config['profile'],
                scope='27 positive points and existing optional-rule/rollback/recovery checks; trace only',
                pending_gates=([] if extended_gates else ['context-fail-closed','static-self-protection-and-unwired-counterfactual'])+['common-v4-provider-boundary-evidence','oracle-mutations','clean-isolation'],
                context_scope='static GS/Synthetic missing/corrupt/stale, forged-query; does not replace common V4 provider boundary tests',
                formal_timing_eligible=False)
    write(output/'verification.json',result)
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','run','capacity'))
    p.add_argument('--rule',choices=('nr','gs','synthetic'))
    p.add_argument('--size',type=int,default=1024)
    p.add_argument('--probe',choices=('off','count','trace'),default='trace')
    p.add_argument('--config',type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    if a.action=='prepare':
        if a.rule is None:p.error('--rule required')
        prepare(a.rule,a.output,a.size,a.probe)
    elif a.action=='run':
        if a.config is None:p.error('--config required')
        run(json.loads(a.config.read_text()),a.output)
    else:
        write(a.output,dict(status='CAPACITY_PLAN_ONLY',profile=PROFILE,matrix=audit_matrix(PROFILE),formal_timing_eligible=False))
