"""New provider request adapters. V3 historical requests retain their identity."""
from pathlib import Path
import hashlib

RULES = {'NoReentry': (91, 59021, 'no_reentry.txar'),
         'GrantShapeGuard': (93, 59023, 'grant_shape.txar'),
         'SyntheticGuard': (94, 59024, 'synthetic.txar'),
         'MixedStateScanV2': (95, 59025, 'mixed.txar')}


def provider_artifacts(build, placement, rule):
    module_id, artifact_id, filename = RULES[rule]
    if placement not in ('kernel-builtin', 'kernel-module', 'host-reference', 'contract-static'):
        raise ValueError('unknown security placement')
    if placement == 'kernel-module':
        path = Path(build) / filename
        return dict(security_modules=[dict(artifact_id=artifact_id,
                    input=dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest()),
                    error_codes=[77], kcall_ids=[], system_hooks=[])], security_builtins=[])
    if placement == 'contract-static':
        return dict(security_modules=[], security_builtins=[])
    return dict(security_modules=[], security_builtins=[dict(module_id=module_id,
                contract_selectable=True, configs=[[1,0,0,0,2,0,0,0]] if rule=='NoReentry' else [[]], error_codes=[77], kcall_ids=[], system_hooks=[])])


def is_v4(manifest):
    value = manifest.get('security_abi', 3)
    if type(value) is not int or value not in (3, 4):
        raise ValueError('unknown SECURITY ABI build identity')
    if value == 4 and manifest.get('provider_dispatch') != 'formal-v2':
        raise ValueError('borrowed V4 build lacks formal provider identity')
    return value == 4


# Cargo locks end before the caller copies the named executable. Another rule
# build may replace that path in this gap, so protect build AND copy together.
from contextlib import contextmanager
import fcntl
import json
import subprocess

@contextmanager
def native_driver_lock(root, target=None):
    path = (Path(target).parent/('.'+Path(target).name+'.publish.lock') if target is not None else
            Path(root) / 'experiments/results/compiler-cache/e07-g3-native.publish.lock')
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('a') as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)

def validate_native_driver(binary, probe, host_rules):
    import os
    env = dict(os.environ); env.pop('TXPLANE_CACHE_ROOT', None)
    result = subprocess.run([str(binary), '--capabilities'], check=True, capture_output=True, text=True, env=env)
    capability = json.loads(result.stdout)
    if capability.get('compiled_g3_probe') != probe or capability.get('compiled_host_rules') != list(host_rules):
        raise ValueError('copied driver feature identity differs: '+str(binary))
    Path(str(binary)+'.capabilities.json').write_text(json.dumps(capability, indent=2)+'\n')
    return capability


# Different from native publication lock: serialize the whole prepare interval
# to protect shared Kernel ELF/symbols and per-family guest/guard cargo outputs.
def serialized_preparation(root):
    from functools import wraps
    def decorate(function):
        @wraps(function)
        def invoke(*args, **kwargs):
            import inspect, hashlib
            bound=inspect.signature(function).bind(*args,**kwargs);bound.apply_defaults()
            scope=[function.__module__,bound.arguments.get('probe'),bound.arguments.get('mixed',False)]
            key=hashlib.sha256(json.dumps(scope).encode()).hexdigest()[:20]
            path=Path(root)/('experiments/results/compiler-cache/e07-g3-'+key+'.prepare.lock')
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('a') as stream:
                fcntl.flock(stream.fileno(),fcntl.LOCK_EX)
                try:
                    return function(*args,**kwargs)
                finally:
                    fcntl.flock(stream.fileno(),fcntl.LOCK_UN)
        return invoke
    return decorate
