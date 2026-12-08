"""Manage one persistent historical benchmark checkout; never change master HEAD.

Only this entry may operate the managed checkout. A source lease covers checkout,
measurement and evidence sealing. Existing quick-perf performance locks remain in
force; they are not held by the parent while quick-perf runs.
"""
import argparse
from contextlib import contextmanager, ExitStack
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[2]
CONFIG_SCHEMA = 'txplane.fixed-performance-workspace.v2'
CONFIG_PATHS = ('main_root', 'history_root', 'cache_root', 'python', 'tools_directory')


def repository_path(value, root=None):
    """Resolve user/config paths against this checkout, never the caller's cwd.

    Do not dereference the final component: venv/bin/python is often a symlink
    whose invocation path is needed to select the virtual environment.
    """
    path = Path(value)
    return path if path.is_absolute() else (ROOT if root is None else root) / path


def relative_config(config, root=None):
    """Serialize the same locations relative to the managing checkout."""
    root = ROOT if root is None else Path(root)
    result = dict(config, schema=CONFIG_SCHEMA, path_base='repository-root')
    for name in CONFIG_PATHS:
        path = repository_path(config[name], root)
        if name in ('main_root', 'history_root', 'cache_root'):
            path = plain_path(path)
        result[name] = os.path.relpath(path, root)
    require(result['main_root'] == '.', 'configuration must refer to this repository root')
    return result


def require(ok, message):
    if not ok:
        raise ValueError(message)


def now():
    return datetime.now(ZoneInfo('Asia/Shanghai')).isoformat()


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    require(not path.is_symlink() and not temporary.exists(), 'unsafe state destination')
    with temporary.open('x') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    temporary.replace(path)


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], env=os.environ | {'GIT_OPTIONAL_LOCKS': '0'})


def text_git(root, *args):
    return git(root, *args).decode().strip()


def plain_path(path):
    path = Path(path).absolute()
    require(all(not p.is_symlink() for p in (path, *path.parents)), 'symlink in managed path: ' + str(path))
    return Path(os.path.abspath(path))


@contextmanager
def lease(paths):
    """Nonblocking acquisition releases earlier locks on conflict (no inversion)."""
    with ExitStack() as stack:
        handles = []
        for path in paths:
            path = plain_path(path)
            path.parent.mkdir(parents=True, exist_ok=True)
            handle = stack.enter_context(path.open('a'))
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError('another benchmark/build owns ' + str(path)) from None
            handles.append(handle)
        yield tuple(handle.fileno() for handle in handles)


def cache_output(name):
    parts = Path(name).parts
    # These are explicitly rebuildable directories, not a blanket ignored-file
    # exception. checkout also rejects commits which track anything inside them.
    if any(p in {'target', 'target-gen-meta', '__pycache__'} for p in parts):
        return True
    if parts and parts[0] == 'contract-examples':
        return bool(set(parts) & {'out', '.make', 'all_so'}) or any(
            parts[i:i+2] == ('deps', '0x1') for i in range(len(parts)-1))
    return name in {
        'sdk-and-tools/crates/assets/0x1.bpa.provenance.json',
        'sdk-and-tools/crates/prebuilt/libtxplane_runtime.so.provenance.json',
        'sdk-and-tools/reference-build/prebuilt/libtxplane_runtime.so.provenance.json'}


def clean(root, *, managed=False):
    flags = git(root, 'ls-files', '-v', '-z')
    require(not any(row[:1].islower() or row[:1] == b'S' for row in flags.split(b'\0') if row),
            'assume-unchanged/skip-worktree flags are unsupported for recorded source')
    require(not git(root, 'status', '--porcelain=v1', '-z', '--untracked-files=all'),
            'source has staged, unstaged or untracked changes: ' + str(root))
    for name in ('MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-merge', 'rebase-apply'):
        p = Path(text_git(root, 'rev-parse', '--git-path', name))
        require(not (p if p.is_absolute() else root/p).exists(), 'unfinished Git operation')
    require(not (root/'target').is_symlink(), 'target must be private to this checkout')
    for item in git(root, 'ls-files', '--stage', '-z').split(b'\0'):
        if not item:
            continue
        metadata, name = item.split(b'\t',1)
        mode = metadata.split()[0]
        if mode == b'120000':
            path = root/os.fsdecode(name)
            require(path.is_file() and path.resolve().is_relative_to(root), 'source link must name an internal file')
        if mode == b'160000':
            path = root/os.fsdecode(name)
            require(not path.exists() or (path.is_dir() and not path.is_symlink() and not any(path.iterdir())),
                    'populated submodule provenance requires an explicit implementation')
    if managed:
        require(not text_git(root, 'branch', '--show-current'), 'history checkout must remain detached')
        ignored = git(root, 'ls-files', '--others', '--ignored', '--exclude-standard', '-z')
        checked_directories = set()
        for item in ignored.split(b'\0'):
            if item:
                name = os.fsdecode(item)
                require(cache_output(name), 'unknown ignored input in managed checkout: ' + name)
                path = root/name
                require(not (path.is_symlink() and (path.is_dir() or not path.exists())),
                        'output directory or broken output link: ' + name)
                # Ignore symlinks inside Cargo outputs (toolchain artifacts may
                # use them), but never allow an output directory to escape.
                for parent in (root/name).parents:
                    if parent == root or parent in checked_directories:
                        break
                    require(not parent.is_symlink(), 'symlinked build output directory: ' + name)
                    checked_directories.add(parent)
    return text_git(root, 'rev-parse', 'HEAD')


class Workspace:
    def __init__(self, config, *, root=None):
        self.saved_config = dict(config)
        self.config = dict(config)
        if config.get('schema') == CONFIG_SCHEMA:
            require(config.get('path_base') == 'repository-root' and config['main_root'] == '.',
                    'relative configuration must use this repository root')
            for name in CONFIG_PATHS:
                require(isinstance(config[name], str) and config[name] and not Path(config[name]).is_absolute(),
                        'relative configuration requires a relative ' + name)
                self.config[name] = str(repository_path(config[name], root))
        else:
            require(config.get('schema') == 'txplane.fixed-performance-workspace.v1', 'unsupported configuration schema')
            require(all(Path(config[name]).is_absolute() for name in CONFIG_PATHS),
                    'legacy configuration requires absolute paths')
        self.source_lease = ()
        self.main = plain_path(self.config['main_root'])
        self.base = self.main/'target/perf-workspace'
        self.history = plain_path(self.config['history_root'])
        require(self.history == self.base/'history', 'history must use the fixed managed path')
        self.cache = plain_path(self.config['cache_root'])
        self.config.update(main_root=str(self.main), history_root=str(self.history), cache_root=str(self.cache),
                           python=os.path.abspath(self.config['python']),
                           tools_directory=str(Path(self.config['tools_directory']).resolve()))
        self.common = Path(text_git(self.main, 'rev-parse', '--path-format=absolute', '--git-common-dir')).resolve()
        require(self.common == self.main/'.git', 'main_root must be the main checkout')
        identity = hashlib.sha256(str(self.main).encode()).hexdigest()[:20]
        self.lock = self.cache/'locks'/('perf-workspace-' + identity + '.lock')

    def state_path(self, source):
        return self.base/('history-state.json' if source == self.history else 'master-state.json')

    def idle(self, source, commit):
        path = self.state_path(source)
        state = read(path) if path.exists() else {}
        require(state.get('phase') not in {'MEASURING', 'NEEDS_SEAL', 'FAILED'},
                'previous run must be sealed/reviewed before reuse: ' + str(state.get('archive')))
        if state.get('phase') == 'SEALED':
            completion = Path(state['sealed_baseline'])
            require(hashlib.sha256(completion.read_bytes()).hexdigest() == state['completion_sha256'],
                    'previous sealed completion changed')
            subprocess.run([self.config['python'], '-B', str(Path(self.config['tools_directory'])/'seal_baseline.py'),
                            '--verify', str(completion)], env=self.environment(), pass_fds=self.source_lease, check=True)

    def choose(self, commit):
        return self.main if text_git(self.main, 'rev-parse', 'HEAD') == commit else self.history

    def prepare(self, commit):
        commit = text_git(self.main, 'rev-parse', '--verify', '--end-of-options', commit + '^{commit}')
        source = self.choose(commit)
        self.idle(source, commit)
        if source == self.main:
            require(text_git(self.main, 'branch', '--show-current') == 'master', 'main checkout must stay on master')
            require(clean(source) == commit, 'master changed during preparation')
            return source, commit
        owner = self.base/'history-owner.json'
        if self.history.exists():
            require(owner.exists() and read(owner).get('main_root') == str(self.main)
                    and read(owner).get('history_root') == str(self.history),
                    'refusing to adopt an existing unmanaged directory')
            require(Path(text_git(self.history, 'rev-parse', '--path-format=absolute', '--git-common-dir')).resolve() == self.common,
                    'history belongs to another repository')
        locks = [self.history/'target/quick-perf-prepare.lock'] if self.history.exists() else []
        # No lock waits while another lock is held. On contention the caller can
        # retry later; no partial checkout takes place.
        locks += [self.cache/'locks/activity.lock', self.main/'target/opt004-performance.lock']
        with lease(locks):
            names = git(self.main, 'ls-tree', '-r', '--name-only', '-z', commit)
            require(not any(cache_output(os.fsdecode(n)) and '__pycache__' not in Path(os.fsdecode(n)).parts
                            for n in names.split(b'\0') if n),
                    'target commit tracks a reserved build-output path')
            if not self.history.exists():
                require(not owner.exists(), 'managed worktree disappeared; inspect before recreating')
                self.history.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(['git', '-C', str(self.main), 'worktree', 'add', '--detach', str(self.history), commit],
                               pass_fds=self.source_lease, check=True)
                write(owner, dict(main_root=str(self.main),history_root=str(self.history),created_at=now()))
            else:
                old = clean(self.history, managed=True)
                if old != commit:
                    subprocess.run(['git', '-C', str(self.history), 'checkout', '--detach', '--no-overwrite-ignore', commit],
                                   pass_fds=self.source_lease, check=True)
            require(clean(self.history, managed=True) == commit, 'history source changed during checkout')
            write(self.state_path(source), dict(phase='READY',commit=commit,source_root=str(source),prepared_at=now()))
        return source, commit

    def environment(self):
        env = os.environ | {'PYTHONDONTWRITEBYTECODE':'1', 'CARGO_NET_OFFLINE':'true',
                            'RUSTUP_AUTO_INSTALL':'0', 'TXPLANE_CACHE_ROOT':str(self.cache)}
        env.setdefault('CARGO_BUILD_JOBS', '8')
        # The installed kernel toolchain supplies its matching LLVM utilities.
        # This changes tool discovery only; no compiler/profile/cache overrides.
        toolchain = self.config.get('llvm_toolchain')
        if toolchain:
            sysroot = subprocess.check_output(['rustup','run',toolchain,'rustc','--print','sysroot'],text=True).strip()
            host = subprocess.check_output(['rustup','run',toolchain,'rustc','-vV'],text=True)
            triple = next(line.removeprefix('host: ') for line in host.splitlines() if line.startswith('host: '))
            env['PATH'] = str(Path(sysroot)/'lib/rustlib'/triple/'bin') + os.pathsep + env['PATH']
        return env

    def seal(self, directory):
        directory = repository_path(directory, self.main).resolve()
        manifest = read(directory/'manifest.json')
        require(len(manifest['arms']) == 1, 'expected one managed measurement arm')
        role, arm = next(iter(manifest['arms'].items()))
        source = Path(arm['source_root'])
        require(source in {self.main,self.history}, 'unknown measurement source')
        require(clean(source, managed=source==self.history) == arm['commit'], 'source changed before sealing')
        state = read(self.state_path(source))
        require(state['archive'] == str(directory) and state['phase'] == 'NEEDS_SEAL', 'not the pending measurement')
        command = [self.config['python'], '-B', str(Path(self.config['tools_directory'])/'seal_baseline.py'),
                   '--root', str(source), '--pair', arm['result_directory'], '--commit', arm['commit'],
                   '--role', role, '--archive', str(directory)]
        log = directory/('seal-' + datetime.now().strftime('%Y%m%dT%H%M%S%f') + '.log')
        with log.open('x') as stream:
            subprocess.run(command, cwd=source, env=self.environment(), stdout=stream, stderr=subprocess.STDOUT,
                           pass_fds=self.source_lease, check=True)
        sealed = directory/('sealed-' + role + '-' + arm['commit'][:12])/'completion.json'
        record = read(sealed)
        require(record['status'] == 'SEALED_BASELINE' and record['commit'] == arm['commit'], 'sealing did not finish')
        require(clean(source, managed=source==self.history) == arm['commit'], 'source changed while sealing')
        # Do not mutate the measured arm after the auditor sealed its identity.
        manifest.update(status='SEALED_BASELINE',sealed_baseline=str(sealed),sealed_at=now())
        write(directory/'manifest.json',manifest)
        write(self.state_path(source),dict(phase='SEALED',commit=arm['commit'],archive=str(directory),
              sealed_baseline=str(sealed),completion_sha256=hashlib.sha256(sealed.read_bytes()).hexdigest()))
        return sealed

    def run(self, commit, directory, role):
        source, commit = self.prepare(commit)
        directory = repository_path(directory, self.main)
        require(not directory.is_symlink(), 'archive destination must not be a symlink')
        # The documented target/Txplane-perf-record may link to the archive.
        # Resolve it before the new-output/history-containment checks.
        directory = plain_path(directory.resolve())
        require(not directory.exists() and not directory.is_relative_to(self.history), 'use a new archive outside the reusable history checkout')
        require(Path(self.config['tools_directory'],'seal_baseline.py').is_file(), 'install seal_baseline.py before measuring')
        directory.mkdir(parents=True)
        short = text_git(self.main, 'rev-parse', '--short=12', commit)
        pair = directory/(role+'-'+short)
        arm=dict(commit=commit,source_root=str(source),result_directory=str(pair),
                 cargo_target=str(source/'target'),branch=text_git(source,'branch','--show-current'),
                 source_status_before='',status='RUNNING',started_at=now(),
                 historical_data_reused=False,newly_measured=True)
        manifest=dict(schema='txplane.managed-performance-baseline.v1',status='RUNNING',created_at=now(),
                      cpu=16,repetitions=3,slot_bytes=16777216,arms={role:arm},workspace_config=self.saved_config,commands=[])
        write(directory/'manifest.json',manifest)
        state=dict(phase='MEASURING',archive=str(directory),commit=commit,source_root=str(source))
        write(self.state_path(source),state)
        command=[self.config['python'],'-B',str(source/'scripts/quick-perf.py'),'--memory-backend','both',
                 '--cpu','16','--repetitions','3','--verbose','--output',str(pair)]
        env=self.environment();env['MPLCONFIGDIR']=str(directory/'matplotlib-cache')
        record=dict(argv=command,cwd=str(source),started_at=now())
        manifest['commands'].append(record);write(directory/'manifest.json',manifest)
        try:
            with (directory/'quick-perf.log').open('x') as stream:
                result=subprocess.run(command,cwd=source,env=env,stdout=stream,stderr=subprocess.STDOUT,
                                      pass_fds=self.source_lease)
            record.update(exit_code=result.returncode,finished_at=now())
            require(result.returncode==0,'quick-perf failed; preserve evidence and inspect quick-perf.log')
            require(clean(source,managed=source==self.history)==commit,'source changed during measurement')
            arm.update(status='PASS',exit_code=0,finished_at=now(),source_commit_after=commit,source_status_after='')
            manifest['status']='MEASUREMENTS_COMPLETED_PENDING_AUDIT'
            write(directory/'manifest.json',manifest)
            write(directory/(role+'-measurement-completion.json'),arm)
            state['phase']='NEEDS_SEAL';write(self.state_path(source),state)
        except BaseException as error:
            manifest.update(status='FAILED',error=str(error));write(directory/'manifest.json',manifest)
            state['phase']='FAILED';write(self.state_path(source),state)
            raise
        return self.seal(directory)


def main():
    parser=argparse.ArgumentParser(description=__doc__,
                                  epilog='All relative paths use the TxPlane repository root, regardless of cwd.')
    parser.add_argument('--config',type=Path,default=Path('target/perf-workspace/config.json'))
    sub=parser.add_subparsers(dest='action',required=True)
    init=sub.add_parser('init',help='write one local configuration; no build or benchmark')
    init.add_argument('--cache-root',type=Path,default=Path('../.txplane-cache'))
    init.add_argument('--python',type=Path,default=Path('target/quick-perf-venv/bin/python'))
    init.add_argument('--tools-directory',type=Path,default=Path('target/Txplane-perf-record/tools'))
    init.add_argument('--llvm-toolchain',default='nightly-2025-11-25')
    sub.add_parser('status')
    for name in ['prepare','run']:
        p=sub.add_parser(name);p.add_argument('--commit',required=True)
        if name=='run':
            p.add_argument('--directory',type=Path,required=True)
            p.add_argument('--role',choices=['before','after'],default='before')
    p=sub.add_parser('seal',help='resume evidence sealing without another measurement')
    p.add_argument('--directory',type=Path,required=True)
    args=parser.parse_args()
    args.config = repository_path(args.config)
    if args.action=='init':
        require(not args.config.exists(),'configuration already exists; inspect before changing')
        python = repository_path(args.python)
        config=relative_config(dict(main_root='.', history_root='target/perf-workspace/history',
                    cache_root=str(args.cache_root), python=str(args.python), tools_directory=str(args.tools_directory),
                    llvm_toolchain=args.llvm_toolchain))
        require(python.is_file() and os.access(python,os.X_OK),'Python must be executable')
        Workspace(config);write(args.config,config);print(json.dumps(config));return
    workspace=Workspace(read(args.config))
    require(workspace.main == ROOT, 'configuration belongs to another repository; use that checkout entry')
    if args.action=='status':
        print(json.dumps(dict(config=workspace.saved_config,states={p.name:read(p) for p in workspace.base.glob('*-state.json')}),ensure_ascii=False,indent=2));return
    with lease([workspace.lock]) as descriptors:
        workspace.source_lease = descriptors
        if args.action=='prepare':
            source,commit=workspace.prepare(args.commit)
            print(json.dumps(dict(source_root=str(source),commit=commit,cargo_target=str(source/'target'))))
        elif args.action=='run':
            print(workspace.run(args.commit,args.directory,args.role))
        else:
            print(workspace.seal(args.directory))


if __name__=='__main__':
    main()
