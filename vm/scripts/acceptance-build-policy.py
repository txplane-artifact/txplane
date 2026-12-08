#!/usr/bin/env python3
"""Stable build policy; source strictness and functional scope are orthogonal."""
import argparse
import json
import os
import subprocess
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'scripts'))
from txplane_build_cache.context import resolve_context


def resolve(source, run, policy, backend, env=None):
    env=os.environ if env is None else env
    if policy not in ('source','reuse','cold') or backend not in ('software-mmu','host-mmu'):
        raise ValueError('invalid build policy/backend')
    artifact='1' if policy=='reuse' else '0'
    if env.get('TXPLANE_ARTIFACT_CACHE') not in (None,artifact):
        raise ValueError('TXPLANE_ARTIFACT_CACHE conflicts with --build-policy '+policy)
    if policy=='cold' and env.get('TXPLANE_KERNEL_BUILD_CACHE') not in (None,'0'):
        raise ValueError('cold conflicts with TXPLANE_KERNEL_BUILD_CACHE')
    if policy=='cold' and any(env.get(key) for key in ('RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER')):
        raise ValueError('cold requires RUSTC_WRAPPER and RUSTC_WORKSPACE_WRAPPER to be unset')
    context=resolve_context(source,env)
    compiler=(Path(run)/'cold-compiler' if policy=='cold' else
              Path(context['compiler_root'])/context['checkout_id']/backend)
    return context | dict(build_policy=policy,artifact_cache=artifact,compiler_partition=str(compiler),
        kernel_build_cache='0' if policy=='cold' else env.get('TXPLANE_KERNEL_BUILD_CACHE','0' if env.get('TXPLANE_STRICT_SOURCE','1')=='1' else '1'),
        dev_cache=str(Path(run)/'t10-development'),
        finished_artifact_scope='legacy-t10-bundle' if policy=='reuse' else 'none',
        unsupported_components=['independent cross-run Kernel component','cross-run host test executable','unified v2 experiment migration'],
        source_strict=int(env.get('TXPLANE_STRICT_SOURCE','1')))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',required=True);parser.add_argument('--run',required=True)
    parser.add_argument('--policy',choices=('source','reuse','cold'),required=True)
    parser.add_argument('--backend',required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=resolve(args.source,args.run,args.policy,args.backend)
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    for key in ('artifact_cache','artifact_root','compiler_partition','kernel_build_cache','dev_cache','cache_root'):
        print(result[key])


if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        print(str(error),file=sys.stderr);sys.exit(2)
