"""Fresh E01 H0 binding with detached raw and the existing independent oracle."""
import importlib.util
import json
from pathlib import Path
import shutil
import sys

from control_build import inventory, write
from control_inventory import require
from control_workloads import ROOT, sha
from process_budget import run
from real_evidence import profile_path, check_artifacts, execution_controls, effect_checkpoints, bind_effect_checkpoints
from r01_protocol import validate_watches


def read(path):
    return json.loads(Path(path).read_text())


def execute(batch):
    batch=Path(batch).resolve(); output=batch/'h0'
    if (output/'seal.json').exists():
        return verify(batch)
    require(not output.exists(), 'H0 attempt is unfinished; inspect its log before starting a new batch')
    output.mkdir()
    identity='e04-'+batch.name
    with (output/'execution.log').open('xb') as stream:
        outcome=run([str(ROOT/'experiments/run.sh'),'--profile','quick','all','E01','--batch-id',identity],
                    cwd=ROOT,stdout=stream,stderr=stream,timeout=1800)
    write(output/'execution.json',dict(outcome=outcome,batch_id=identity))
    require(outcome[0]==0 and outcome[2]=='finished', 'fresh E01 H0 did not pass; see h0/execution.log')
    original=ROOT/'experiments/results/E01/quick/batches'/identity
    index=read(original/'batch.json')
    require(read(original/'artifacts/source.json')==read(batch/'build/source.json'), 'H0 and E04 source identities differ')
    shutil.copytree(original/'artifacts',output/'artifacts')
    for name in ('batch.json','design-verification.json'):
        shutil.copyfile(original/name,output/name)
    for case,run_dir in index['runs'].items():
        run_dir=profile_path(run_dir, index["real"], original.parent.parent)
        raw=list(run_dir.glob('raw/*/result.json'))
        require(len(raw)==1, 'H0 quick gate must contain exactly one seed-0 sample per case')
        target=output/case;target.mkdir()
        shutil.copyfile(raw[0],target/'result.json')
        shutil.copyfile(run_dir/'config/effective.json',target/'config.json')
    write(output/'seal.json',inventory(output,'seal.json'))
    return verify(batch)


def verify(batch):
    batch=Path(batch); output=batch/'h0'
    require(read(output/'seal.json')==inventory(output,'seal.json'), 'H0 detached evidence changed')
    require(read(output/'artifacts/source.json')==read(batch/'build/source.json'), 'H0 source differs from E04')
    artifacts,manifest=check_artifacts(dict(real=dict(artifacts=str(output/'artifacts'),
                         artifact_manifest_sha256=sha(output/'artifacts/manifest.json'))))
    inputs=batch/'replay'
    plan_path=inputs/'experiments/e01-functional/config/plan.json'
    plan=read(plan_path)
    cases={v['case'] for v in plan['variants']}|{'E01-RESET'}
    index=read(output/'batch.json'); original=read(output/'design-verification.json')
    require(len(cases)==9 and set(index['required_cases'])==set(index['selected_cases'])==set(index['runs'])==cases
            and index['experiment']=='E01' and index['profile']=='quick', 'H0 nine-case inventory changed')
    require(original['status']=='PASS' and original['h0_pass'] is True and original['evidence_complete'] is True
            and original['batch_manifest_sha256']==sha(output/'batch.json'), 'original H0 report did not pass')
    path=inputs/'experiments/e01-functional/oracle.py'
    spec=importlib.util.spec_from_file_location('e04_detached_h0_oracle',path)
    oracle=importlib.util.module_from_spec(spec);spec.loader.exec_module(oracle)
    values={case:read(output/case/'result.json') for case in cases}
    require(manifest.get('schema_version') == 3 and plan.get('workload') == 'W-SMOKE/2',
            'E04 requires current-protocol W-SMOKE/2 H0 evidence')
    checkpoints=effect_checkpoints((artifacts/'kernel-symbols.txt').read_text())
    baseline=None; checked=[]
    for case in sorted(cases):
        raw=values[case];config=read(output/case/'config.json')
        require(config['experiment_id']=='E01' and config['case']['id']==case
                and config['profile']['seeds']==[0] and config['profile']['repetitions']==1 and config['profile']['warmup']==0,
                'H0 sample profile changed')
        require(raw['case_id']==case and raw['contract']==plan['contract']=='design-20260921'
                and raw['suite_id']==7 and raw['seed']==raw['iteration']==0
                and raw['kernel_sha256']==manifest['artifacts']['kernel.elf']
                and raw['bpa_sha256']==manifest['artifacts']['workload.bpa']
                and raw['plan_sha256']==sha(plan_path), 'H0 actual sample identity differs')
        if case=='E01-RESET':
            children,sources=raw['dependencies'],raw['sources']
            require(len(children)==len(sources)==8 and {v['case_id'] for v in children}==cases-{'E01-RESET'},
                    'H0 reset lacks terminal histories')
            for child,source in zip(children,sources):
                require(source['case']==child['case_id'] and child==values[child['case_id']]
                        and source['sha256']==sha(output/child['case_id']/'result.json'), 'H0 reset dependency differs')
        else:
            for row in raw['runs']:
                validate_watches(row['deployment'].get('watches'), manifest['protocol_adapter'])
                bind_effect_checkpoints(row, checkpoints)
            judgments=oracle.evaluate(plan,raw)
            require(judgments and all(r['status']=='pass' for r in judgments), 'independent H0 oracle rejected '+case)
            for row in raw['runs']:
                controls=execution_controls(row['execution'])
                if baseline is None:baseline=controls
                require(controls==baseline, 'H0 cross-case controls differ')
        checked.append(case)
    return dict(status='PASS',cases=checked,profile='quick',scope='same-source E01 H0 gate; no E04 closure credit',
                source_patch_sha256=read(output/'artifacts/source.json')['patch_sha256'])
