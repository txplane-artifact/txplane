"""Verified per-command products for shared experiment build adapters.

Only compiler operations are cached. cargo test execution, clean/rebuild
experiments, generators and native measurements always retain their own calls.
"""
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import time
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

from build_storage import artifact_cache
import cargo_binary_cache
from component_reuse import acquire, compiler_lock, identity, preflight, sha, storage, write


def require_success(result, argv, cwd, logs):
    code, _, outcome = result
    if code != 0 or outcome != 'finished':
        tail = ''
        for path in reversed(logs):
            try:
                with Path(path).open('rb') as stream:
                    size = stream.seek(0, os.SEEK_END)
                    stream.seek(max(0, size - 4096))
                    tail = '\n'.join(stream.read().decode(errors='replace').strip().splitlines()[-8:])[-1600:]
            except OSError:
                continue
            if tail:
                break
        raise ValueError(f'compiler {outcome}, exit {code}: {shlex.join(argv)} '
                         f'(cwd {cwd}); logs: {", ".join(map(str, logs))}\n{tail}'.rstrip())


def run_logged(root, argv, cwd, env, log, *, timeout):
    """Keep Cargo stdout parseable and the actual invocation visible during a build."""
    from process_budget import run as supervised
    stderr = log.with_suffix('.stderr')
    receipt = log.with_suffix('.command.json')
    record = dict(argv=argv, cwd=str(cwd), log=log.name, stderr=stderr.name, status='running')
    write(receipt, record)

    def execute(actual):
        if actual != argv:
            record['executed_argv'] = actual
            write(receipt, record)
        with log.open('wb') as out, stderr.open('wb') as err:
            result = supervised(actual, cwd=cwd, env=env, stdout=out, stderr=err, timeout=timeout)
        record.update(exit_code=result[0], elapsed_seconds=result[1], outcome=result[2])
        return result

    try:
        result = run(root, argv, cwd, env, [log, stderr], execute)
        require_success(result, argv, cwd, [log, stderr])
    except (Exception, KeyboardInterrupt) as error:
        record.setdefault('outcome', 'interrupted' if isinstance(error, KeyboardInterrupt) else 'error')
        write(receipt, dict(record, status='failed', error=str(error)))
        raise
    write(receipt, dict(record, status='passed', exit_code=result[0], elapsed_seconds=result[1], outcome=result[2]))
    return result


def option(argv,name,default=None):
    for index,value in enumerate(argv):
        if value==name and index+1<len(argv): return argv[index+1]
        if value.startswith(name+'='): return value[len(name)+1:]
    return default


def manifest(root,argv,cwd):
    path=Path(option(argv,'--manifest-path',str(Path(cwd)/'Cargo.toml')))
    path=(path if path.is_absolute() else Path(cwd)/path).resolve()
    if not path.is_relative_to(root): return None
    if not path.is_file(): return None
    data=tomllib.loads(path.read_text())
    package=option(argv,'-p',option(argv,'--package'))
    if package:
        # Cargo workspace membership, not every Cargo.toml in the repository:
        # negative test fixtures may intentionally contain malformed manifests.
        paths=[path] if data.get('package') else []
        for pattern in data.get('workspace',{}).get('members',[]):
            paths.extend(p/'Cargo.toml' for p in path.parent.glob(pattern) if (p/'Cargo.toml').is_file())
        matches=[p for p in paths if tomllib.loads(p.read_text()).get('package',{}).get('name')==package]
        if len(matches)!=1: return None
        path=matches[0]
    elif not data.get('package'):
        return None  # An unselected workspace needs Cargo's full dependency resolution.
    # Generated workspaces retain the existing module-artifact cache. Their
    # absolute include paths are not silently normalized into a different recipe.
    name = path.relative_to(root).as_posix()
    prepared = cargo_binary_cache.batch(root)
    if prepared:
        return name if name in prepared[1]['files'] else None
    from build_storage import _source_name
    if _source_name(name) and subprocess.check_output(
            ['git', '--literal-pathspecs', 'ls-files', '--cached', '--others', '--exclude-standard', '--', name], cwd=root):
        return name
    return None


def prepared_member(root, argv, cwd, env, logs, execute, definitions):
    """Cache the shared Make recipe for a materialized, source-linked Guest.

    Generated G3/G4/E03 sources use their explicit adapters. This path covers
    prepare_guest consumers without treating an arbitrary Makefile as a build.
    """
    template=root/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk'
    chosen=option(argv,'-f')
    if ('artifacts' not in argv or chosen is None or Path(chosen).resolve()!=template
            or 'PROJECT_NAME' not in definitions or definitions.get('OUT_DIR','out')!='out'):
        return None
    module=Path(definitions.get('MAKEFILE_DIR',str(cwd))).resolve()
    library=module/'src/lib.rs'
    if not library.is_symlink():return None
    original=library.resolve().parent.parent
    source=original/'Cargo.toml'
    if not source.is_file() or not source.is_relative_to(root):return None
    workspace=next((p for p in (module,*module.parents) if (p/'Cargo.toml').is_file()
                    and 'workspace' in tomllib.loads((p/'Cargo.toml').read_text())),None)
    if workspace is None:return None
    folders=[p for p in (module,*module.parents) if p==workspace or p.is_relative_to(workspace)]
    paths=list((module/'src').rglob('*'))
    for folder in folders:
        paths.extend(folder/name for name in ('Cargo.toml','Cargo.lock','rust-toolchain.toml','build.rs'))
        for name in ('.cargo','.platform'):paths.extend((folder/name).rglob('*'))
    def generated_inputs():
        import hashlib
        return {path.relative_to(workspace).as_posix():hashlib.sha256(
            path.read_bytes().replace(str(workspace).encode(),b'<generated-workspace>')).hexdigest()
            for path in paths if path.is_file()}
    materialized=generated_inputs()
    selected={k:v for k,v in definitions.items() if k not in ('MAKEFILE_DIR','WORKSPACE_ROOT','CARGO_TARGET_DIR')}
    selected['log_streams'] = len(logs)
    selected.update(materialized=materialized,environment={k:v for k,v in env.items()
        if k in ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTUP_TOOLCHAIN','RUSTC','RISCV_TOOLCHAIN',
                 'TXPLANE_T9_SUITE','STRIP','OBJCOPY','CC','LD') or k.startswith('CARGO_PROFILE_')})
    name=definitions['PROJECT_NAME'];app=definitions.get('APP_NAME',name)
    names=(app+'.so',app+'.so.provenance.json','package.abi',name+'_struct_layouts.yaml',
           'txplane-depend-compile.toml','.cargo/lib'+app+'.so')
    outputs={n:module/'out'/n for n in names}
    outputs.update({'log-'+str(i):p for i,p in enumerate(logs)})
    target=Path(definitions.get('CARGO_TARGET_DIR',str(workspace/'target')))
    target=target if target.is_absolute() else cwd/target
    result=None
    def produce():
        nonlocal result
        result=execute(argv)
        require_success(result, argv, cwd, logs)
        if generated_inputs()!=materialized:raise ValueError('materialized Guest inputs changed during compilation')
    decision=acquire(root,'prepared-guest-member',[source.relative_to(root).as_posix(),
        'sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml'],selected,outputs,produce,
        extra=('contract-examples/txplane_foundation_acceptance/module_artifacts.mk',
               'contract-examples/txplane_foundation_acceptance/config_abi_v2.mk'),
        compiler_target=target,receipt=Path(logs[0]).with_suffix('.reuse.json'))
    return result or (0,decision['seconds'],'finished')


def run(root,argv,cwd,env,logs,execute):
    """execute(argv) writes the declared logs and returns (code,seconds,outcome)."""
    root=Path(root).resolve();argv=list(map(str,argv));cwd=Path(cwd).resolve()
    if not argv: return execute(argv)
    if Path(argv[0]).name=='make':
        definitions=dict(v.split('=',1) for v in argv if '=' in v and not v.startswith('-'))
        guest=prepared_member(root,argv,cwd,env,logs,execute,definitions)
        if guest is not None:return guest
        directory=Path(option(argv,'-C',str(cwd)))
        directory=(directory if directory.is_absolute() else cwd/directory).resolve()
        if (directory==root/'kernel' and 'KERNEL_ELF' in definitions and 'all' in argv
                and not any(v in argv for v in ('clean','stable-release1','stable-release2'))):
            target=Path(definitions.get('CARGO_TARGET_DIR',str(root/'kernel/target')))
            elf=Path(definitions['KERNEL_ELF']);symbols=elf.with_name(elf.name+'.symbols.elf')
            from txplane_config.integration import project
            profile=definitions.get('PROFILE') or project(root)['values']['build']['kernel_profile']
            original=target/definitions.get('TARGET','riscv32im-unknown-none-elf')/profile/'minikernel'
            outputs={'kernel.elf':elf,'symbols.elf':symbols,**{'log-'+str(i):p for i,p in enumerate(logs)}}
            result=None
            def produce():
                nonlocal result
                result=execute(argv)
                require_success(result, argv, cwd, logs)
                shutil.copy2(original,symbols)
            selected={k:v for k,v in definitions.items() if k not in ('CARGO_TARGET_DIR','KERNEL_ELF')}
            selected['PROFILE']=profile
            selected['log_streams'] = len(logs)
            selected['environment']={k:v for k,v in env.items() if k in ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS',
                'RUSTC','RUSTUP_TOOLCHAIN','RISCV_TOOLCHAIN','STRIP','CC','LD') or k.startswith('CARGO_PROFILE_')}
            decision=acquire(root,'kernel-command',['kernel/Cargo.toml'],selected,outputs,produce,
                extra=('kernel/Makefile','kernel/scripts'),compiler_target=target,receipt=elf.with_name(elf.name+'.reuse.json'))
            return result or (0,decision['seconds'],'finished')
        return execute(argv)
    if Path(argv[0]).name!='cargo': return execute(argv)
    action=next((v for v in argv[1:] if not v.startswith(('+','-'))),None)
    if action == 'generate-lockfile':
        result = execute(argv)
        if result[0] == 0 and result[2] == 'finished':
            # Generated workspaces only exist now. Exercise the actual offline
            # graph before any member or metadata compiler starts building.
            from experiment_cargo import locked_metadata
            location = Path(option(argv, '--manifest-path', 'Cargo.toml'))
            locked_metadata(cwd/location, env=env, cargo=[argv[0], *(v for v in argv[1:] if v.startswith('+'))])
        return result
    # Test/bench/example targets include dev-dependencies and custom harnesses.
    # Cargo's own fingerprint validates their full graph and is already a
    # no-op for unchanged inputs; a production-only key must not skip it.
    ir=action=='rustc' and '--emit=llvm-ir' in argv and '--lib' in argv
    if (action!='build' and not ir or any(v.split('=',1)[0] in ('--tests','--test','--benches','--bench',
             '--examples','--example','--all-targets','--workspace','--all','--exclude') for v in argv)
            or sum(v in ('-p','--package') or v.startswith('--package=') for v in argv)>1):
        return execute(argv)
    selected=manifest(root,argv,cwd)
    if selected is None: return execute(argv)
    ir_crate=tomllib.loads((root/selected).read_text())['package']['name'].replace('-','_') if ir else None
    target=Path(option(argv,'--target-dir',env.get('CARGO_TARGET_DIR',str(root/'target'))))
    target=(target if target.is_absolute() else cwd/target).resolve()
    settings={k:v for k,v in env.items() if k in ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTC','RUSTUP_TOOLCHAIN',
                                                'RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER','CARGO_TARGET_DIR')
              or k.startswith(('CARGO_PROFILE_','CARGO_TARGET_'))}
    # Target paths are retained because compiler transcripts address them. New
    # run directories never enter the common native target names.
    prepared = cargo_binary_cache.batch(root)
    report = prepared[2] if prepared else preflight(root)
    binary = cargo_binary_cache.selected_binary(argv, env)
    if binary and action == 'build':
        return cargo_binary_cache.run(root, argv, cwd, env, logs, execute, selected, binary, target,
                                     settings, report, prepared[1] if prepared else None)
    options = dict(argv=argv, cwd=str(cwd), settings=settings, log_streams=len(logs))
    key,inputs=identity(root,'cargo-command',[selected],options,report)
    location=storage(root)/'cargo-command'/key
    def validate(folder):
        record=json.loads((folder/'command.json').read_text())
        if record['identity']!=inputs or record['key']!=key: raise ValueError('compiler cache identity changed')
        expected={'command.json',*record['files']}
        actual={p.relative_to(folder).as_posix() for p in folder.rglob('*') if p.is_file()}
        if actual!=expected or any(p.is_symlink() for p in folder.rglob('*')): raise ValueError('compiler cache inventory changed')
        for name,row in record['files'].items():
            file=folder/name
            if [sha(file),file.stat().st_size,stat.S_IMODE(file.stat().st_mode)]!=row:
                raise ValueError('compiler cache product changed: '+name)
        return record
    started=time.monotonic()
    with compiler_lock(target), artifact_cache(location,validate) as (cached,hit):
        if not hit:
            separator=argv.index('--') if '--' in argv else len(argv)
            command=argv if any(v.startswith('--message-format') for v in argv[:separator]) else (
                argv[:separator]+['--message-format=json-render-diagnostics']+argv[separator:])
            result=execute(command)
            require_success(result, command, cwd, logs)
            if identity(root,'cargo-command',[selected],options,report)!=(key,inputs):
                raise ValueError('compiler inputs changed during build')
            artifacts=[]
            for line in Path(logs[0]).read_text(errors='replace').splitlines():
                try: row=json.loads(line)
                except ValueError: continue
                if isinstance(row, dict) and row.get('reason')=='compiler-artifact': artifacts.append(row)
            products={}
            for row in artifacts:
                for path in ([row['executable']] if row.get('executable') else row.get('filenames',[])):
                    path=Path(path)
                    if path.is_file() and path.resolve().is_relative_to(target) and path.suffix not in ('.rlib','.rmeta','.d'):
                        products[str(path)]=path
                if ir and row.get('target',{}).get('name')==ir_crate:
                    for file in target.rglob(ir_crate+'-*.ll'):
                        products[str(file)]=file
            if not products: raise ValueError('compiler did not record any executable/library product')
            files={};destinations={}
            for i,(destination,path) in enumerate(products.items()):
                name=f'products/{i:04}';(cached/'products').mkdir(exist_ok=True)
                shutil.copy2(path,cached/name);destinations[destination]=name
            for i,path in enumerate(logs): shutil.copy2(path,cached/f'log-{i}')
            for path in cached.rglob('*'):
                if path.is_file(): files[str(path.relative_to(cached))]=[sha(path),path.stat().st_size,stat.S_IMODE(path.stat().st_mode)]
            write(cached/'command.json',dict(key=key,identity=inputs,files=files,destinations=destinations,
                producer_commit=subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()))
        record=validate(cached)
        if hit:
            for destination,name in record['destinations'].items():
                path=Path(destination)
                if not path.resolve().is_relative_to(target): raise ValueError('cached compiler output escaped target')
                path.parent.mkdir(parents=True,exist_ok=True)
                temporary=path.with_name(path.name+'.restore-'+str(os.getpid()))
                shutil.copy2(cached/name,temporary);temporary.replace(path)
            for i,path in enumerate(logs): shutil.copy2(cached/f'log-{i}',path)
    # JSON consumers copy immutable products, not a shared Cargo target which
    # another feature variant may replace after releasing the compiler lock.
    log = Path(logs[0])
    data = log.read_text(errors='replace')
    for old,name in record['destinations'].items():
        data=data.replace(json.dumps(old),json.dumps(str(location/name)))
    log.write_text(data)
    write(Path(logs[0]).with_suffix('.reuse.json'),dict(key=key,hit=hit,origin=str(location),identity=inputs,
        producer_commit=record['producer_commit']))
    return 0,time.monotonic()-started,'finished'
