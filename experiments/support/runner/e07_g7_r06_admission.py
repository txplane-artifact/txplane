"""Current-source G7 admission for transaction and frame execution."""
from pathlib import Path
import shutil

from build_storage import verify_provenance
from control_strict import verify_build
from e05_experiment import inventory, read, require, write
from e07_build import sha
from e07_g7_evidence import equivalent_build, resources, copy_run, read_admission_checks
from e07_g7_current_calibration import verify as calibration_verify
from e07_g7_experiment import verify as quick_verify
from e07_g7_isolation import verify as isolation_verify
from e07_g7_semantics import verify as semantic_verify, require_semantic_coverage

LEGACY_SCHEMA='txplane.r06.g7.admission-package.v1'
SCHEMA='txplane.r06.g7.admission-package.v2'
DIRECT_SCHEMA='txplane.r06.g7.admission-package.v3'
ANCHORS=dict(build='manifest.json',semantics='prepare.json',isolation='manifest.json',
             quick='prepare.json',calibration='plan.json',strict='provenance.txt')
INPUT_SETS = (set(ANCHORS), set(ANCHORS) - {'quick'})


def verify(build,semantics,isolation,quick,calibration,strict):
    build,semantics,isolation,calibration,strict=map(Path,(build,semantics,isolation,calibration,strict))
    source=verify_provenance(build/'provenance')
    require(not source['dirty'],'R06 G7 paper admission requires clean source')
    measured = {'semantics': semantics}
    if quick is not None:
        quick = Path(quick)
        measured['quick'] = quick
    identities={name:equivalent_build(build,path/'build') for name,path in measured.items()}
    applicability={}
    for role,path in (measured | {'isolation': isolation}).items():
        evidence=verify_provenance(path)
        require(not evidence['dirty'],'R06 G7 admission evidence is dirty')
        from source_applicability import require_applicable
        proof=require_applicable(evidence,source,'e07-G7-evidence')
        if any(evidence[k]!=source[k] for k in ('files','layout','base_commit')):
            applicability[role]=proof
    require(read(calibration/'plan.json')['release_manifest_sha256']==sha(build/'manifest.json'),
            'R06 G7 calibration release identity differs')
    require(read(calibration/'plan.json')['profile']=='paper','R06 G7 full clean controls required')
    semantic=semantic_verify(semantics);coverage=require_semantic_coverage(semantic)
    isolated=isolation_verify(isolation,semantics/'build')
    quick_sequences = 0
    if quick is not None:
        main,stats=quick_verify(quick)
        require(main['profile']=='quick' and main['status']=='PASS' and main['expected_sequences']==40 and stats['timer_qualified'],
                'R06 G7 quick pre-admission failed')
        quick_sequences = main['executed_sequences']
    calibrated=calibration_verify(calibration,release=build)
    require(len(calibrated['comparisons'])==7,'R06 G7 clean control coverage incomplete')
    regressed=verify_build(strict,build/'provenance')
    resource=resources(semantics,quick)
    pending=[] if calibrated['status']=='PASS' else ['current clean/gate calibration is HOLD; retain and explain measured differences']
    return dict(schema='txplane.r06.g7.admission.v1',status='HOLD' if pending else 'PASS',
        **({'source_applicability':applicability} if applicability else {}),
        implementation_accepted=True,semantic_accepted=True,performance_admitted=not pending,
        performance_accepted=False,science_pass=False,pending=pending,
        evidence_identity=identities,required_coverage=coverage,semantic_sequences=semantic['tested_sequences'],
        isolation=isolated,quick_sequences=quick_sequences,calibration=calibrated,
        common_regressions=regressed,resources=resource)


def prepare(directory,**paths):
    directory=Path(directory);require(set(paths) in INPUT_SETS,'R06 G7 admission input set differs')
    checked=verify(**({'quick': None} | paths));directory.mkdir(exist_ok=False)
    write(directory/'r06-inputs.json',{n:dict(path=str(Path(p).resolve()),anchor=ANCHORS[n],sha256=sha(Path(p)/ANCHORS[n]))
        for n,p in paths.items()})
    write(directory/'checks.json',checked);return checked


def freeze(directory,destination,build):
    directory,destination,build=map(Path,(directory,destination,build))
    require(not destination.exists(),'R06 G7 admission destination exists')
    inputs=read(directory/'r06-inputs.json');require(set(inputs) in INPUT_SETS,'R06 G7 admission inputs differ')
    for name,item in inputs.items():
        require(item['anchor']==ANCHORS[name] and sha(Path(item['path'])/item['anchor'])==item['sha256'],
                'R06 G7 admission source changed')
    paths={n:Path(i['path']) for n,i in inputs.items()};reviewed=verify(**({'quick': None} | paths))
    require(reviewed==read_admission_checks(directory) and reviewed['status']=='PASS',
            'R06 G7 combined admission is incomplete or HOLD')
    equivalent_build(build,paths['build']);destination.mkdir()
    copy_run(paths['semantics'],destination/'semantics',family='semantics')
    if 'quick' in paths:
        copy_run(paths['quick'],destination/'quick',family='quick')
    shutil.copytree(paths['isolation'],destination/'isolation')
    # The strict oracle binds the original run basename in summary.txt. Keep
    # that identity when relocating evidence instead of rewriting the receipt.
    strict_name=paths['strict'].name
    strict=destination/'strict'/strict_name
    shutil.copytree(paths['strict'],strict)
    shutil.copytree(paths['calibration'],destination/'calibration',ignore=shutil.ignore_patterns('work'))
    checked=verify(build,destination/'semantics',destination/'isolation',destination/'quick' if 'quick' in paths else None,
                   destination/'calibration',strict)
    require({k:v for k,v in checked.items() if k!='evidence_identity'}==
            {k:v for k,v in reviewed.items() if k!='evidence_identity'},'R06 G7 admission relocation differs')
    write(destination/'checks.json',checked)
    write(destination/'seal.json',dict(schema=SCHEMA if 'quick' in paths else DIRECT_SCHEMA,strict_run_name=strict_name,
        build_manifest_sha256=sha(build/'manifest.json'),files=inventory(destination)))
    return checked


def verify_package(directory,build):
    directory,build=map(Path,(directory,build));seal=read(directory/'seal.json')
    require(seal['schema'] in (LEGACY_SCHEMA,SCHEMA,DIRECT_SCHEMA) and seal['build_manifest_sha256']==sha(build/'manifest.json') and
            seal['files']=={n:h for n,h in inventory(directory).items() if n!='seal.json'},'R06 G7 package changed')
    strict=directory/'strict'
    if seal['schema']!=LEGACY_SCHEMA:
        name=seal.get('strict_run_name')
        require(isinstance(name,str) and name not in ('','.','..') and Path(name).name==name,
                'R06 G7 invalid strict run name')
        strict=strict/name
    quick = directory/'quick'
    if seal['schema'] == DIRECT_SCHEMA:
        require(not quick.exists() and not quick.is_symlink(), 'unexpected quick evidence in direct full admission')
        quick = None
    checked=verify(build,directory/'semantics',directory/'isolation',quick,directory/'calibration',strict)
    require(checked==read_admission_checks(directory) and checked['status']=='PASS','R06 G7 package no longer qualifies')
    return checked
