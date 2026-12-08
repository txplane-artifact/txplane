"""Component reuse for the existing isolated E04 variants; never cache a verdict.

The real overlay bytes and compiler wrapper are build inputs. Host and Kernel
have separate keys/targets; a cache hit retains original compiler transcripts.
"""
import json
import os
from pathlib import Path
import shutil

from component_reuse import acquire, identity, sha, write
from configured_build import environment as configured_environment
from control_inventory import require
from process_budget import run

DRIVER = 'experiments/support/transaction-driver'
WRAPPER = 'experiments/support/runner/control_rustc.py'


def component_options(kind, component, overlay, wrapper_sha256, *, kernel_features, symbol_reader_sha256):
    require(component in ('host','kernel'), 'unknown E04 mutant component')
    changes=[row for row in overlay['changes'] if row['file'].startswith('kernel/') == (component=='kernel')]
    options=dict(recipe='e04-mutant-component-v1',mutation=kind,component=component,
                 changes=changes,wrapper_sha256=wrapper_sha256,lto=True,codegen_units=1)
    if component=='host':options.update(profile='release',features=['control-experiment'])
    else:options.update(suite=7,kernel_features=kernel_features,symbol_reader_sha256=symbol_reader_sha256)
    return options


def build_components(root, safe_build, directory, compiler, kind, overlay, report, *, kernel_features):
    root,safe_build,directory,compiler=map(Path,(root,safe_build,directory,compiler))
    products=directory/'artifacts';products.mkdir()
    wrapper=root/WRAPPER
    reader=safe_build/'artifacts/symbol-tools/bin/llvm-nm'
    env=os.environ|dict(CARGO_NET_OFFLINE='true',RUSTUP_AUTO_INSTALL='0',RUSTC_WRAPPER=str(wrapper),
        CARGO_PROFILE_RELEASE_LTO='true',CARGO_PROFILE_RELEASE_CODEGEN_UNITS='1',
        TXPLANE_E04_OVERLAY=str(directory/'overlay/overlay.json'))
    receipts={};commands=[]
    for component in ('host','kernel'):
        if component=='kernel' and not any(c['file'].startswith('kernel/') for c in overlay['changes']):
            for name in ('kernel.elf','kernel-symbols.txt'):
                shutil.copy2(safe_build/'artifacts'/name,products/name)
            continue
        options=component_options(kind,component,overlay,sha(wrapper),
            kernel_features=kernel_features,symbol_reader_sha256=sha(reader))
        options['wrapper_mode']=wrapper.stat().st_mode&0o777
        options['log_streams'] = 2
        if component=='kernel':
            tools=safe_build/'artifacts/symbol-tools'
            options['symbol_reader_files']={p.relative_to(tools).as_posix():
                [sha(p),p.stat().st_mode&0o777] for p in sorted(tools.rglob('*')) if p.is_file()}
        options['environment']={k:v for k,v in env.items() if k in
            ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTC','RUSTUP_TOOLCHAIN','RISCV_TOOLCHAIN',
             'STRIP','OBJCOPY','CC','LD','RUSTC_WORKSPACE_WRAPPER') or
            k.startswith(('CARGO_PROFILE_','CARGO_TARGET_')) and k!='CARGO_TARGET_DIR'}
        workspace_wrapper=env.get('RUSTC_WORKSPACE_WRAPPER')
        if workspace_wrapper:
            resolved=shutil.which(workspace_wrapper) or workspace_wrapper
            options['workspace_wrapper_sha256']=sha(Path(resolved))
        manifests=[DRIVER+'/Cargo.toml'] if component=='host' else ['kernel/Cargo.toml']
        extra=() if component=='host' else ('kernel/Makefile','kernel/scripts')
        category='e04-mutant-'+component
        key,_=identity(root,category,manifests,options,report,extra)
        # Cargo does not fingerprint the overlay environment. Distinct effective
        # overlay/wrapper/input identities must never share mutable target state.
        target=compiler/kind/component/key
        records=directory/'compiler'/component;records.mkdir(parents=True)
        logs=[]
        def command(argv, extra_env=None):
            argv=list(map(str,argv));log=records/f'command-{len(logs):03}.log'
            selected=configured_environment(root,argv,env|(extra_env or {}))
            stderr = log.with_suffix('.stderr')
            with log.open('x') as stream, stderr.open('x') as err:
                outcome=run(argv,cwd=root,env=selected,stdout=stream,stderr=err,timeout=1800)
            logs.append(dict(argv=argv,result=list(outcome),log=log.name,stderr=stderr.name))
            write(records/'commands.json',logs)
            require(outcome[0]==0 and outcome[2]=='finished',f'E04 variant compiler failed ({outcome[2]}/{outcome[0]}): {log}, {stderr}')
            return log
        def produce():
            if component=='host':
                command(['cargo','build','--offline','--locked','--release','--manifest-path',
                    root/DRIVER/'Cargo.toml','--features','control-experiment','--bin','txplane-control-driver'],
                    {'CARGO_TARGET_DIR':str(target)})
                shutil.copy2(target/'release/txplane-control-driver',products/'driver')
                caplog=command([products/'driver','--capabilities'])
                capabilities=json.loads(caplog.read_text())
                require(capabilities['mutations']==[kind],'unsafe driver identity mismatch')
                write(records/'capabilities.json',capabilities)
            else:
                command(['make','-C',root/'kernel','ABI_SUITE=7','FEATURES='+kernel_features,
                    f'CARGO_TARGET_DIR={target}',f'KERNEL_ELF={products/"kernel.elf"}','all'])
                log=command([reader,'-S','-C',target/'riscv32im-unknown-none-elf/release-lto/minikernel'])
                shutil.copy2(log,products/'kernel-symbols.txt')
        outputs={n:products/n for n in (('driver',) if component=='host' else ('kernel.elf','kernel-symbols.txt'))}
        outputs.update({n:records/n for n in ('commands.json','command-000.log','command-001.log',
                                              'command-000.stderr','command-001.stderr')})
        if component=='host':outputs['capabilities.json']=records/'capabilities.json'
        receipts[component]=acquire(root,category,manifests,options,outputs,produce,extra=extra,report=report,
            compiler_target=target,receipt=records/'reuse.json')
        original=json.loads((records/'commands.json').read_text())
        require(len(original)==2 and all(c['result'][0]==0 and c['result'][2]=='finished' for c in original),
                'E04 original compiler commands incomplete')
        prefix = f'{kind}/compiler/{component}/'
        commands.extend(dict(c,log=prefix+c['log'],stderr=prefix+c['stderr']) for c in original)
    capabilities=json.loads((directory/'compiler/host/capabilities.json').read_text())
    require(capabilities['mutations']==[kind],'cached unsafe driver identity mismatch')
    return dict(capabilities=capabilities,reuse=receipts,commands=commands)
