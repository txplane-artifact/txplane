"""Resolve shared workspace identity before creating a temporary source snapshot."""
import hashlib
import os
from pathlib import Path
import subprocess


def absolute(value):
    path=Path(value)
    if not path.is_absolute():
        raise ValueError('cache/workspace paths must be absolute')
    return path.resolve()


def resolve_context(source, env=None):
    env=os.environ if env is None else env
    source=Path(source).resolve()
    result=subprocess.run(['git','-C',str(source),'rev-parse','--show-toplevel'],text=True,capture_output=True)
    if result.returncode:
        # Explicit roots also support exported source snapshots without .git.
        # Never infer a new cache location from an arbitrary temporary directory.
        if not (env.get('TXPLANE_CACHE_ROOT') or env.get('TXPLANE_WORKSPACE_ROOT')):
            raise ValueError('cannot identify Git checkout: set TXPLANE_CACHE_ROOT')
        top=source
    else:
        top=Path(result.stdout.strip()).resolve()
    if env.get('TXPLANE_CACHE_ROOT'):
        root=absolute(env['TXPLANE_CACHE_ROOT'])
    elif env.get('TXPLANE_WORKSPACE_ROOT'):
        root=absolute(env['TXPLANE_WORKSPACE_ROOT'])/'.txplane-cache'
    else:
        common=Path(subprocess.check_output(['git','-C',str(top),'rev-parse','--path-format=absolute','--git-common-dir'],text=True).strip()).resolve()
        if common.name!='.git' or not (common.parent/'.git').is_dir():
            raise ValueError('nonstandard Git layout: set TXPLANE_CACHE_ROOT')
        root=common.parent.parent/'.txplane-cache'
    return dict(cache_root=str(root),source_root=str(top),checkout_id=hashlib.sha256(str(top).encode()).hexdigest()[:20],
        artifact_root=str(absolute(env['TXPLANE_ARTIFACT_CACHE_DIR']) if env.get('TXPLANE_ARTIFACT_CACHE_DIR') else root/'artifacts/legacy-t10'),
        compiler_root=str(absolute(env['TXPLANE_ACCEPTANCE_CACHE_ROOT']) if env.get('TXPLANE_ACCEPTANCE_CACHE_ROOT') else root/'compiler'))
