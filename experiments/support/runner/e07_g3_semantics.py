"""Functional execution orchestration only; never a formal performance gate by itself.

Config: {"profile": actual_profile, "off":{"nr":dir,"gs":dir,
"synthetic":{"64":dir,...}}, "trace":{"nr":dir,"gs":dir,"synthetic":{"1024":dir}}}
Each group is independently probe fixed; both groups must share exact source identity.
Phases may build target-only adverse fixtures. Do NOT run during timing windows.
"""
import argparse,json,sys,subprocess
from pathlib import Path
from e07_security import ROOT,sha
from e07_g3_providers import is_v4
from e07_g3_matrix import paper_matrix
from e07_g3_v4 import validate_builds,build_path
from e05_comp import command,write
from real_evidence import require
from build_storage import source_identity


def audit(config):
    identities=validate_builds(dict(profile=config['profile'],builds=config['off']))
    source=None;records=[]
    for probe in ('off','trace'):
        group=config[probe]
        builds=[Path(group[k]).resolve() for k in ('nr','gs')]+[Path(p).resolve() for p in group['synthetic'].values()]
        for build in sorted(set(builds)):
            manifest=json.loads((build/'resolved.json').read_text())
            require(is_v4(manifest),'not a V4 build')
            require(manifest['compiled_probe']==probe,'mixed compiled probe')
            current=manifest.get('source') or json.loads((build/'source.json').read_text())['files']
            if source is None:source=current
            require(source==current,'off/trace source identity differs')
            for name,digest in manifest['files'].items():require(sha(build/name)==digest,'artifact changed '+name)
            records.append(dict(path=str(build),sha256=sha(build/'resolved.json'),probe=probe))
    return records


def run(config,out,phase):
    out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    identities=audit(config);write(out/'builds.json',identities)
    frozen=source_identity(ROOT)
    if phase in ('trace','mutants'):
        first=json.loads((Path(config['off']['nr'])/'resolved.json').read_text())
        require(frozen==first['source'],'adverse fixture compiler source differs from frozen base')
    reports=[]
    def report(name,path,scope):reports.append(dict(name=name,directory=str(path),scope=scope))
    if phase=='off':
        from e07_security_nr import run as nr_run
        from opt009_grant_shape import run as gs_run,DEFAULT_POINTS
        from e07_g3_synthetic import run as synth_run
        for point in paper_matrix():
            b=build_path(dict(builds=config['off']),point);d=out/point.id
            if point.rule=='NoReentry':nr_run(b,d,point.n,point.contracts,'off',1)
            elif point.rule=='GrantShapeGuard':
                if point.id!='GS-4x1':continue
                d=out/'GS-four-points';gs_run(b,None,d,DEFAULT_POINTS,True)
            else:
                synth_run(b,d,point.r,point.n,probe='off')
                synth_run(b,out/(point.id+'-negative-recovery'),point.r,point.n,probe='off',negative=True)
                report(point.id+'-negative-recovery',out/(point.id+'-negative-recovery'),'optional77 rejection+same Factory recovery; no tentative-write trace claim')
            report(point.id,d,'actual outcome oracle; diagnostic traces are not required for off')
    elif phase=='trace':
        from e07_security_nr import run as nr_run
        from opt009_grant_shape import run as gs_run,DEFAULT_POINTS
        from e07_g3_synthetic import run as synth_run
        from e07_g3_context_faults import run as context_run
        from e07_g3_static_counterfactuals import run as static_run
        from e07_g3_gs_overwide import run as overwide_run
        group=config['trace'];nr=Path(group['nr']).resolve();gs=Path(group['gs']).resolve();sy=Path(group['synthetic']['1024']).resolve()
        for contracts,n in ((2,1),(2,8),(5,8)):
            d=out/f'NR-{contracts}x{n}';nr_run(nr,d,n,contracts,'trace',1);report(d.name,d,'real position and rejection boundary')
        gs_run(gs,None,out/'GS-four-points',DEFAULT_POINTS,True);report('GS-four-points',out/'GS-four-points','real position, tentative stores and rejection/recovery')
        for n in (1,8):
            for negative in (False,True):
                d=out/f'Synthetic-N{n}-negative{int(negative)}';synth_run(sy,d,64,n,probe='trace',negative=negative);report(d.name,d,'real position and optional refusal; N8 negative requires preceding real stores')
        rollback=Path(__file__).with_name('e07_g3_v4_rollback.py')
        for probe in ('off','trace'):
            b=out/('rollback-'+probe+'-build');r=out/('rollback-'+probe+'-run')
            command([sys.executable,'-B',rollback,'prepare','--build',config[probe]['nr'],'--output',b],ROOT,out,timeout=7200)
            command([sys.executable,'-B',rollback,'run','--build',b,'--output',r],ROOT,out,timeout=1800)
            report('NR-rollback-'+probe,r,'four providers + unbound/unwired; only trace proves tentative store before refusal')
        context_run(out/'context-faults',sy,gs);report('context-faults',out/'context-faults','GS/Synthetic static missing/corrupt/stale with nonempty writes and recovery')
        static_run(sy,out/'static-counterfactuals');report('static-counterfactuals',out/'static-counterfactuals','forged query vs intentionally unwired contract; not normal-library bypass')
        overwide_run(gs,out/'gs-overwide-counterfactuals');report('gs-overwide-counterfactuals',out/'gs-overwide-counterfactuals','optional rule vs unwired counterfactual')
    elif phase=='mutants':
        script=Path(__file__).with_name('e07_g3_vm_mutants.py');d=out/'synthetic-mutants'
        command([sys.executable,'-B',script,'--build',config['off']['synthetic']['1024'],'--output',d],ROOT,out,timeout=7200)
        report('synthetic-four-VM-mutants',d,'actual mutated VM outcomes detected by independent oracle; not mutant business PASS')
    require(source_identity(ROOT)==frozen,'source changed during semantic execution')
    files=[]
    for path in sorted(out.rglob('verification.json')):
        result=json.loads(path.read_text());require(result.get('status')=='PASS','failed verification '+str(path))
        files.append(dict(path=str(path),sha256=sha(path)))
    require(files,'no independent verification files')
    write(out/'execution-summary.json',dict(status='EXECUTED_VERIFIED_SUBSET',phase=phase,builds=identities,records=reports,verification_files=files,formal_timing_eligible=False,
        pending=['common V4 CALL/KCALL/EFFECT provider boundary fixtures','clean before-after paired regression','formal probe-off sampling','nonoverlapping attribution','consolidated exact-build semantic admission']))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',required=True,type=Path);p.add_argument('--output',required=True,type=Path);p.add_argument('--phase',required=True,choices=('off','trace','mutants'));a=p.parse_args();run(json.loads(a.config.read_text()),a.output,a.phase)
