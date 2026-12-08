"""Build and execute a real MWE from a clean checkout of the sealed source tree."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

if __name__ == '__main__':
    # The copied module is deliberately launched with -I; only its own sealed
    # runner directory is added, never the original checkout or a PYTHONPATH.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_storage import record_source, seal_inputs, source_identity, source_layout, verify_inputs, verify_provenance
from e01_build import sha, check_build_artifacts
from e01_oracle import check, verify_result, canonical
from e08_oracle import deployment, digest
from performance_host import exclusive
from process_budget import run

# Reconstruction includes a fresh compiler/cache population. This limit is
# separate from the bounded native transaction and from performance samples.
RECONSTRUCTION_BUDGET = dict(rebuild_timeout_seconds=3600,
    native_timeout_seconds=300, replay_timeout_seconds=300,
    total_timeout_seconds=3900, cpus=4, memory_mb=8192, disk_mb=65536)


def write(path, value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')


def child(checkout, output):
    """Executed by the copied checkout's own Python module, not the parent imports."""
    import e01_build
    checkout, output = Path(checkout).resolve(), Path(output).resolve()
    check(not subprocess.check_output(['git','-C',str(checkout),'status','--porcelain'],text=True),
          'MWE checkout is dirty before compilation')
    artifacts=output/'artifacts';artifacts.mkdir()
    e01_build.build(checkout,artifacts,backend='software-mmu')
    env={k:v for k,v in os.environ.items() if not k.startswith('TXPLANE_')}
    env.update(TXPLANE_SEED='0',TXPLANE_ITERATION='0')
    argv=list(map(str,[artifacts/'txplane-e01',artifacts/'kernel.elf',artifacts/'smoke.bpa','E01-SUCCESS',output/'native.json']))
    with exclusive():
        with (output/'native.stdout').open('xb') as stdout,(output/'native.stderr').open('xb') as stderr:
            code,seconds,outcome=run(argv,cwd=checkout,env=env,stdout=stdout,stderr=stderr,
                timeout=RECONSTRUCTION_BUDGET['native_timeout_seconds'])
    write(output/'native-attempt.json',dict(argv=argv,returncode=code,outcome=outcome,
        elapsed_seconds=seconds,timeout_seconds=RECONSTRUCTION_BUDGET['native_timeout_seconds']))
    check(code==0 and outcome=='finished','clean-checkout MWE native driver failed')
    clean=subprocess.check_output(['git','-C',str(checkout),'status','--porcelain'],text=True)
    (output/'git-status-after.txt').write_text(clean)
    check(not clean,'MWE build modified tracked checkout inputs')
    source=verify_provenance(artifacts)
    seal_inputs(checkout,output/'source',source['files'],source['files'])


def execute(root, original_artifacts, output):
    root, original_artifacts, output=Path(root).resolve(),Path(original_artifacts).resolve(),Path(output).resolve()
    source=verify_provenance(original_artifacts)
    check(source_identity(root)==source['files'] and source_layout(root)==source['layout'],'MWE source changed since original build')
    output.mkdir()
    checkout=root/'target'/('e08-mwe-'+uuid.uuid4().hex)
    commands=[]
    def git(*args, cwd=root, extra=None):
        argv=['git',*map(str,args)]
        result=subprocess.run(argv,cwd=cwd,env=os.environ|(extra or {}),capture_output=True,text=True)
        commands.append(dict(argv=argv,cwd=str(cwd),returncode=result.returncode,stdout=result.stdout,stderr=result.stderr))
        write(output/'checkout-commands.json',commands)
        check(result.returncode==0,'clean MWE checkout command failed')
        return result.stdout
    with exclusive():
        git('clone','--no-hardlinks','--no-checkout',root,checkout)
        git('checkout','--detach',source['base_commit'],cwd=checkout)
        if source['dirty']:
            git('apply','--index','--binary',original_artifacts/'source.patch',cwd=checkout)
            git('-c','user.name=TxPlane experiment snapshot','-c','user.email=artifact@localhost',
                '-c','commit.gpgsign=false','commit','--no-verify','-m','R08 isolated development source snapshot',cwd=checkout)
        check(source_identity(checkout)==source['files'] and source_layout(checkout)==source['layout'],
              'new checkout does not reproduce the exact frozen source files and modes')
        clean=git('status','--porcelain',cwd=checkout)
        check(not clean,'new checkout was not clean')
        commit=git('rev-parse','HEAD',cwd=checkout).strip()
        write(output/'checkout.json',dict(source_commit=commit,original_base_commit=source['base_commit'],
            original_patch_sha256=source['patch_sha256'],development_snapshot=source['dirty'],
            source_files=source['files'],source_layout=source['layout'],git_status_before=clean,
            reconstruction_budget=RECONSTRUCTION_BUDGET,
            dependency_scope='pinned installed toolchains and Cargo source registry; fresh checkout-owned build/target/cache'))
    env=os.environ.copy();env['TXPLANE_CACHE_ROOT']=str(checkout/'experiments/results/shared-build-cache')
    env['PYTHONDONTWRITEBYTECODE']='1'
    argv=[sys.executable,'-IB',str(checkout/'experiments/support/runner/e08_mwe.py'),'--child',str(checkout),str(output)]
    with (output/'build.stdout').open('xb') as stdout,(output/'build.stderr').open('xb') as stderr:
        code,seconds,outcome=run(argv,cwd=checkout,env=env,stdout=stdout,stderr=stderr,
            timeout=RECONSTRUCTION_BUDGET['rebuild_timeout_seconds'])
    write(output/'build-attempt.json',dict(argv=argv,returncode=code,outcome=outcome,
        elapsed_seconds=seconds,timeout_seconds=RECONSTRUCTION_BUDGET['rebuild_timeout_seconds'],
        scope='source build and bounded native execution'))
    check(code==0 and outcome=='finished','clean-checkout MWE build/execution failed; preserve output')
    return verify(output,source)


def verify(output, original):
    output=Path(output);checkout=json.loads((output/'checkout.json').read_text())
    check(checkout['source_files']==original['files'] and checkout['source_layout']==original['layout'] and
          checkout['original_base_commit']==original['base_commit'] and checkout['original_patch_sha256']==original['patch_sha256'],
          'MWE original source binding changed')
    check(checkout['git_status_before']=='' and (output/'git-status-after.txt').read_text()=='','MWE checkout not clean')
    check(checkout['reconstruction_budget']==RECONSTRUCTION_BUDGET,'MWE reconstruction budget differs')
    for phase,limit in (('build','rebuild_timeout_seconds'),('native','native_timeout_seconds')):
        attempt=json.loads((output/(phase+'-attempt.json')).read_text())
        check(attempt['returncode']==0 and attempt['outcome']=='finished'
              and attempt['timeout_seconds']==RECONSTRUCTION_BUDGET[limit],'MWE attempt failed or budget changed')
    source=verify_provenance(output/'artifacts')
    check(source['dirty'] is False and source['base_commit']==checkout['source_commit'] and
          source['files']==original['files'] and source['layout']==original['layout'],'MWE compiled different/dirty source')
    verify_inputs(output/'source',source['files'])
    manifest=json.loads((output/'artifacts/manifest.json').read_text())
    check_build_artifacts(output/'artifacts',manifest)
    expected=json.loads((output/'source/experiments/e01-functional/expected/w-smoke-v1.json').read_text())
    raw=json.loads((output/'native.json').read_text());verify_result(raw,expected)
    check((raw['case_id'],raw['seed'],raw['iteration'])==('E01-SUCCESS',0,0),'MWE sample identity differs')
    rows=[]
    for variant in raw['variants']:
        deployment(variant['deployment'],manifest)
        check(variant['deployment']['memory_backend']=='SoftwareMmu' and variant['deployment']['backend_fallback'] is False,
              'MWE actual backend differs')
        rows.append(dict(variant=variant['variant'],execution=canonical(variant['execution']),
                         followup=canonical(variant['followup']),fresh_engine=canonical(variant['fresh_engine'])))
    return dict(status='PASS',source_build_reproduced=True,clean_checkout_commit=checkout['source_commit'],
        final_clean_paper_source=not checkout['development_snapshot'],native_raw_sha256=sha(output/'native.json'),
        artifact_manifest_sha256=sha(output/'artifacts/manifest.json'),semantic_sha256=digest(rows),
        scope='fresh checkout and build; E01 success plus same-ledger continuation and fresh-engine comparison')


if __name__=='__main__':
    if len(sys.argv)!=4 or sys.argv[1]!='--child':raise SystemExit('use --child CHECKOUT OUTPUT')
    child(sys.argv[2],sys.argv[3])
