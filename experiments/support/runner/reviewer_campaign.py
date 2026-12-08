"""Plan, supervise and publish the selected public native experiments."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import time
import uuid

from campaign_mixed import environment
from campaign_policy import digest
from campaign_process import finish
from component_reuse import sha
from e05_experiment import read, require, write
from experiment_preflight import check_stable_abi, stable_abi_command
from build_readiness import preflight as check_build_readiness
from strict_test_inventory import backends as inventory_backends, check as check_test_inventory
from experiment_profile import protocol_profile, public_profile
from performance_host import HostBusy, exclusive, lease_environment, lock_paths
from process_budget import terminate_group
from reviewer_checkpoint import begin, checkpoint, new_task_failures, publication, resume_checkpoint, verified_publications
from reviewer_recipes import recipes, select
from reviewer_schedule import Stage, admit, history, physical_cpus as physical_cores, priorities, resources, stage_seconds
from result_layout import run_directory
from workspace_paths import experiment_status

ROOT = Path(__file__).resolve().parents[3]
RUNNER = Path(__file__).resolve().parent
SCHEMA = 'txplane.reviewer-campaign.v2'


class Run:
    def __init__(self, target, profile, tag, commit, output, cpu, jobs, *, timing_workers=None, force_e10_quick=False):
        self.target, self.profile, self.commit = target, profile, commit
        self.id = tag + '-' + target.lower().replace('e07-', '')
        self.cpu, self.jobs = cpu, jobs
        self.timing_workers = timing_workers
        self.force_e10_quick = force_e10_quick
        self.root, self.python = ROOT, sys.executable
        self.results = ROOT/'experiments/results'
        self.native = run_directory(self.results, target.split('-')[0], protocol_profile(profile), self.id)
        self.meta = self.results/'reviewer-work'/tag/target
        self.owner = self.meta/'resource-owner.json'
        self.dest = output/target
        self.stages = []
        self.sources = recipes(self)
        self.stage('export', 'postprocess', witness=self.dest/'manifest.json')
        self.command(os.environ.get('TXPLANE_PLOT_PYTHON') or self.python, '-B', RUNNER/'reviewer_export.py',
                     self.meta/'export-inputs.json', self.dest)

    def stage(self, name, phase, *, fresh=(), witness=None, replay=False, additions=None, requires=None):
        self.stages.append(Stage(name, phase, tuple(fresh), witness, replay, additions, requires=requires))

    def command(self, *args, allowed=(0,)):
        self.stages[-1].steps.append(([str(item) for item in args], allowed))

    def run(self, *args):
        self.command(ROOT/'experiments/run.sh', *args)

    def runner(self, tool, *args, **kwargs):
        self.command(self.python, '-B', RUNNER/(tool + '.py'), *args, **kwargs)

    def material(self, action):
        self.runner('reviewer_materials', action, self.meta, self.id, self.cpu, self.commit or '<source-commit>')

    def export_inputs(self):
        if self.profile == 'full':
            head = subprocess.check_output(['git','rev-parse','HEAD'],cwd=self.root,text=True).strip()
            require(head == self.commit and not experiment_status(self.root),
                    'source changed during the full campaign; see the retained native evidence')
        write(self.meta/'export-inputs.json', dict(target=self.target, profile=self.profile, run_id=self.id,
              commit=self.commit, native_inputs=[(key, str(path)) for key, path in self.sources]))


def next_stage(run, row):
    completed = row['completed']
    failed = row.get('stage_failures', {})
    preceding = set()
    for step in run.stages:
        inputs = preceding if step.requires is None else step.requires
        if step.name not in completed and step.name not in failed and all(name in completed for name in inputs):
            return step
        preceding.add(step.name)


def after_stage(run, row, stage, error=None):
    """Finish a native stage and keep independently runnable studies in this attempt."""
    if error is not None:
        row.update(status='failed', error=str(error))
        if stage.name == 'export' or not any(s.requires is not None for s in run.stages):
            return
        row.setdefault('stage_failures', {})[stage.name] = dict(row['current'], error=str(error))
    row.pop('current')
    row['status'] = 'published' if stage.name == 'export' else 'pending'
    if row.get('stage_failures') and next_stage(run, row) is None:
        row['status'] = 'failed'
        row['blocked_stages'] = [s.name for s in run.stages if s.name not in row['completed']
                                 and s.name not in row['stage_failures']]


def ready_stages(runs, rows, scores):
    ready = []
    def pending(target, stage):
        return target in rows and rows[target]['status'] not in ('failed','published') and stage not in rows[target]['completed']
    for target, run in runs.items():
        row = rows[target]
        if row['status'] != 'pending':
            continue
        step = next_stage(run, row)
        if step is None:
            continue
        if target == 'E10' and any(r['status'] not in ('published','failed') for t,r in rows.items() if t != target):
            continue
        # A selected producer may save a long compilation. A missing/failed
        # producer never becomes a prerequisite for a standalone E08.
        if target == 'E08' and step.name == 'representative-build' and (
                pending('E07-G3','build') or pending('E07-G4','build-trace')):
            continue
        if target == 'E08' and step.name == 'representatives' and (
                pending('E07-G1','measure') or pending('E07-G2','measure')):
            continue
        ready.append((run, step))
    return sorted(ready, key=lambda pair: (pair[1].name != 'export',
                                           -scores[pair[0].target][pair[1].name]))


def abi_preflight_targets(runs):
    # Both standalone scripts check suite 7 on quick as well as full. Other
    # native consumers declare strict admission explicitly in their recipes.
    return [target for target, run in runs.items() if target in ('E04', 'E10') or
            any(stage.name == 'strict' for stage in run.stages)]


def verify_campaign_abi(root, state, targets):
    pending = [target for target in targets if state['groups'][target]['status'] != 'published']
    if not pending:
        return
    receipt = check_stable_abi(root)
    state['stable_abi'] = dict(receipt, source_commit=state['source_commit'], targets=pending)
    print(f"[Stable ABI] {receipt['status']} ({', '.join(pending)})\n{receipt['output']}", flush=True)
    if receipt['status'] != 'PASS':
        for target in pending:
            state['groups'][target].update(status='failed', error='Stable ABI preflight failed: '+receipt['output'])


def verify_build_inputs(root, state, strict_targets, targets):
    pending = [t for t in targets if state['groups'][t]['status'] == 'pending']
    if not pending:
        return
    print('[preflight] Checking tool and library versions and resolving locked dependencies before dispatch', flush=True)
    receipt = check_build_readiness(root, pending, strict_targets, fetch=True)
    state['build_dependencies'] = receipt
    for target, errors in receipt['errors'].items():
        message = '\n'.join(errors)
        state['groups'][target].update(status='failed', error=message)
        print(f'[preflight] {target}: {message}', file=sys.stderr, flush=True)
    print(f"[preflight] {receipt['status']}, {len(receipt['workspaces'])} unique Cargo workspaces", flush=True)
    return receipt.get('missing_target_sources')


def projected_order(runs, state):
    """Dry schedule using the same ready/admission rules and historical stage weights."""
    policy = state['scheduling']
    scores = {t:priorities(run,state['priority_seconds']) for t,run in runs.items()}
    rows = {t:dict(status='pending',completed={}) for t in runs}
    active, order, now = {}, [], 0
    while not all(r['status']=='published' for r in rows.values()):
        ready = ready_stages(runs,rows,scores)
        jobs = admit(ready,[entry[0] for entry in active.values()],policy,memory=policy['memory_bytes'])
        for job in jobs:
            target = job['target']
            run, stage = next((r,s) for r,s in ready if r.target==target)
            duration = stage_seconds(run,stage,state['priority_seconds'])
            order.append(dict(stage=job['id'],cpus=job['cpus'],
                              concurrent_with=[other[0]['id'] for other in active.values()]))
            rows[target]['status'] = 'running'
            active[target] = (job,stage,now+duration)
        require(active, 'unresolvable public stage dependencies')
        now = min(end for _,_,end in active.values())
        for target, (_,stage,end) in list(active.items()):
            if end == now:
                rows[target]['completed'][stage.name] = {}
                rows[target]['status'] = 'published' if stage.name=='export' else 'pending'
                del active[target]
    return order


def peer_inputs(step, runs, rows):
    args = []
    def done(target, phase):
        return target in runs and rows[target].get('status') != 'failed' and phase in rows[target]['completed']
    if step == 'representative-build':
        if done('E07-G3','build'):
            r = runs['E07-G3']
            build = r.results/'E07'/protocol_profile(r.profile)/(r.id+'-build')
            if all((build/'builds'/('mixed-'+probe)/'resolved.json').is_file() for probe in ('off','trace')):
                args += ['--g3-build-run',str(build)]
        for probe in ('off','trace'):
            if done('E07-G4', 'build-'+probe):
                r = runs['E07-G4']
                build = r.results/'E07/quick'/(r.id+'-build-'+probe)/'build'
                if (build/'resolved.json').is_file():
                    args += ['--g4-'+probe+'-build',str(build)]
    if step == 'representatives':
        if done('E07-G1','measure'):
            batch = runs['E07-G1'].native/'batch'
            jobs = read(batch/'run.json')['jobs'] if (batch/'run.json').is_file() else []
            if len({(j['variant'],j['path'],j['scenario']) for j in jobs if j['group']=='reset-negative'}) == 36:
                args += ['--g1', str(batch)]
        if done('E07-G2','measure'):
            from e07_g2_scale_main import STUDIES
            batch = runs['E07-G2'].native/'batch'
            if all((batch/study/'fixture/source/source.json').is_file() for study in STUDIES):
                args += ['--g2',str(batch)]
    return args


def proofs(paths):
    # One canonical optional local location; never crawl all archived raw data.
    auto = ROOT/'experiments/results/qualifications'
    explicit = {p.resolve() for p in paths}
    result = []
    for path in sorted(explicit | {p.resolve() for p in auto.glob('*/qualification.json')}):
        try:
            record = read(path)
            from intra_qualification import SCHEMA as qualification_schema, policy as qualification_policy
            require(isinstance(record,dict) and record.get('schema') == qualification_schema and
                    record.get('policy') == qualification_policy() and isinstance(record.get('evidence'),dict),
                    'invalid qualification: '+str(path))
            require(all((path.parent/name).is_file() for name in record['evidence']),
                    'missing original qualification evidence: '+str(path))
            result.append(dict(path=str(path), sha256=sha(path)))
        except (OSError,ValueError,KeyError):
            if path in explicit:
                raise
            print('Ignoring unreadable optional qualification: '+str(path),file=sys.stderr)
    return result


def launch(run, stage, index, job, policy, lease, extra, fences):
    argv, allowed = stage.steps[index]
    cpus = job['cpus']
    native = dict(job, io_slots=job['native_io_slots'], intra=dict(timing_policy=policy['timing_policy'],
                  qualifications=policy['qualifications'], workers=1 if policy['serial'] else min(8,len(cpus)),
                  measurement_workers=min(8,len(cpus)) if policy['qualifications'] and not policy['serial'] else 1))
    env = environment(os.environ, native, run.meta)
    env.update(TXPLANE_EXPERIMENT_PYTHON=run.python, TXPLANE_CONFIG_PYTHON=run.python,
               PYTHONDONTWRITEBYTECODE='1', PATH=str(Path(run.python).parent)+os.pathsep+os.environ['PATH'])
    if lease:
        env.update(lease_environment(lease, cpus, run.id+'/'+stage.name))
    command = [*argv, *extra]
    # The E10 driver configures its registered topology and manages isolation itself.
    if not (run.target in ('E04','E10') and stage.name == 'standalone'):
        command = ['taskset', '-c', ','.join(map(str,cpus)), *command]
    log = run.meta/(stage.name + '-' + str(index+1) + '-' + str(time.time_ns()) + '.log')
    print(f'[{run.target}/{stage.name}] {shlex.join(command)}', flush=True)
    with log.open('xb') as stream:
        process = subprocess.Popen(command, cwd=ROOT, env=env, pass_fds=(*lease,*fences), start_new_session=True,
                                   stdout=stream, stderr=subprocess.STDOUT)
    return process, allowed, log


def report(state, runs, output, status):
    state['status'] = status
    state['results'] = [dict(target=t, status=r['status'], work=str(runs[t].meta),
        **({'manifest':str(runs[t].dest/'manifest.json')} if r['status']=='published' else {}),
        **({'message':r['error']} if 'error' in r else {})) for t,r in state['groups'].items()]
    write(output/'campaign.json', state)


def supervise(runs, state, output, fences):
    rows, policy = state['groups'], state['scheduling']
    active = {}
    lease = ()
    scores = {t:priorities(run,state['priority_seconds']) for t,run in runs.items()}

    def failed(target, stage, exc):
        after_stage(runs[target], rows[target], stage, exc)
        print(f'[{target}] {exc}', file=sys.stderr, flush=True)

    with ExitStack() as locks:
        try:
            while True:
                for target, worker in list(active.items()):
                    process, allowed, log = worker['child']
                    new = new_task_failures(runs[target].meta, rows[target].get('task_failures', {}))
                    if new:
                        rows[target].setdefault('task_failures', {}).update(new)
                        for failure in new.values():
                            print(f'[{target}] {failure.get("name", "task")} unit={failure["unit"]}: {failure["error"]}',
                                  file=sys.stderr, flush=True)
                        report(state,runs,output,'running')
                    code = process.poll()
                    if code is None:
                        continue
                    run, stage, job = runs[target], worker['stage'], worker['job']
                    try:
                        require(not finish(process), 'native process left workers in its CPU lane: '+str(log))
                        if run.target=='E10' and code==42:
                            raise ValueError(f'E10 native host prerequisites unavailable (exit 42). See {log}')
                        require(code in allowed, f'exit {code}. See {log}')
                        idx = worker['index'] + 1
                        if idx < len(stage.steps):
                            worker['child'] = launch(run,stage,idx,job,policy,lease,[],fences)
                            worker['index'] = idx
                            rows[target]['current'].update(command=idx+1, log=str(worker['child'][2]))
                            report(state,runs,output,'running')
                            continue
                        row = rows[target]
                        receipt = {'witness_sha256':publication(run)} if stage.name == 'export' else checkpoint(stage)
                        row['completed'][stage.name] = dict(**receipt, phase=stage.phase, cpus=job['cpus'],
                            started_unix=row['current']['started'], finished_unix=time.time(),
                            compiler_jobs=job['build_jobs'],
                            seconds=round(time.monotonic()-worker['began'],6),
                            native_arguments=row['current']['peer_inputs'])
                        after_stage(run, row, stage)
                    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
                        failed(target,stage,exc)
                    del active[target]
                    report(state,runs,output,'running')
                if not active and lease:
                    locks.close()
                    lease = ()
                ready = ready_stages(runs, rows, scores)
                chosen = admit(ready, [w['job'] for w in active.values()], policy)
                if not chosen and not active:
                    if all(row['status'] in ('published','failed') for row in rows.values()):
                        return
                    raise ValueError('no admissible stage; inspect campaign.json and the available host resources')
                if chosen and not active and not lease:
                    try:
                        if chosen[0]['exclusive_preparation']:
                            # Standalone drivers acquire their own reservation.
                            with exclusive():
                                pass
                        else:
                            lease = locks.enter_context(exclusive())
                    except HostBusy:
                        if 'waiting_for_host_since' not in state:
                            state['waiting_for_host_since'] = time.time()
                            report(state,runs,output,'waiting_for_host')
                            print('Waiting for the existing native host reservation.',flush=True)
                        time.sleep(2)
                        continue
                    state.pop('waiting_for_host_since',None)
                for job in chosen:
                    target = job['target']
                    run, stage = next((r,s) for r,s in ready if r.target==target)
                    row = rows[target]
                    row.update(status='running', current={'name':stage.name})
                    try:
                        current = begin(stage)
                        extra = peer_inputs(stage.name,runs,rows) if target == 'E08' else []
                        row['current'] = dict(current, started=time.time(), cpus=job['cpus'], peer_inputs=extra)
                        report(state,runs,output,'running')
                        if stage.name == 'export':
                            run.export_inputs()
                        began = time.monotonic()
                        child = launch(run,stage,0,job,policy,lease,extra,fences)
                        active[target] = dict(job=job,stage=stage,index=0,began=began,child=child)
                        row['current'].update(command=1, log=str(child[2]))
                        report(state,runs,output,'running')
                    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
                        failed(target,stage,exc)
                        report(state,runs,output,'running')
                sole = next(iter(active.values())) if len(active)==1 else None
                if (sole and sole['job']['exclusive_preparation'] and
                        (sole['stage'].phase == 'measurement' or sole['stage'].name == 'standalone')):
                    # Native timing and standalone protocols can use every CPU.
                    sole['child'][0].wait()
                elif active:
                    # Exclusive functional/build stages can still contain many
                    # independent workers. Drain their failure events while live.
                    time.sleep(1 if sole and sole['job']['exclusive_preparation'] else .15)
        finally:
            for worker in active.values():
                terminate_group(worker['child'][0])
            if active:
                report(state,runs,output,'interrupted')


def select_e10_quick(state, force_quick):
    """Persist the full campaign's choice, including when resuming an older checkpoint."""
    if state['profile'] != 'full' or 'E10' not in state['targets']:
        require(not force_quick, '--force-quick requires --full with E10 selected')
        return False
    mode = state.setdefault('e10_quick_mode', 'force' if force_quick else 'skip')
    require(mode in ('skip', 'force'), 'invalid E10 quick selection in campaign checkpoint')
    require(not force_quick or mode == 'force', 'E10 quick selection differs from the original campaign')
    return mode == 'force'


def print_plan_summary(profile, runs, first, output, sloc):
    print(f'{profile.capitalize()} campaign preview | Groups: {len(runs)} | '
          f'{sum(len(run.stages) for run in runs.values())} stages')
    print('Selected groups:', ', '.join(runs))
    if sloc:
        print('Before timing: R13 source census')
    print('First scheduled after preflight:', ', '.join(job['id'] for job in first))
    print('First figure: ./experiments/run.sh reproduce --from-archived --target E07-G4 --verify-reproducible')
    print('First native run: ./experiments/run.sh reproduce --quick --target E01')
    print('E07-G4 reference: ~15 s, ~0.25 MiB of final files; expect Reproducibility verified and two PDF/PNG pairs.')
    parent = next(p for p in (output, *output.parents) if p.exists())
    print(f'Output filesystem: {shutil.disk_usage(parent).free / 1024**3:.1f} GiB free. '
          'Allow separate space for native results and build caches.')
    if 'E01' in runs:
        print('E01 fresh build checks for 8 GiB free; total campaign peak is unmeasured.')
    if 'E10' in runs and profile == 'full':
        print('E10 full maps up to seven physical-core budgets on an exclusive host.')
    print('Fresh-run success: exit 0, campaign.json status=published, and a manifest.json per selected group.')
    print('Use --dry-run > plan.json for the full plan and stage list.')
    print('With --output DIR, open DIR/campaign.json; the default parent is experiments/results/reviewer/.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=public_profile, choices=('quick','full'), required=True)
    parser.add_argument('--target', action='append', help='Select one or more of the 16 independent targets')
    parser.add_argument('--force-quick', action='store_true', help='Run a fresh E10 quick batch before full E10')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--cloc', type=Path, help='local pinned cloc 2.04 for a full source census')
    parser.add_argument('--cpu', type=int)
    parser.add_argument('--serial', action='store_true', help='One public stage at a time; serial optional timing lanes')
    parser.add_argument('--qualification', type=Path, action='append', default=[])
    parser.add_argument('--resume', action='store_true', help='Resume the campaign in --output')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--summary', action='store_true', help='Print a short read-only campaign preview')
    parser.add_argument('--continue-diagnostics', action='store_true',
                        help='enumerate all selected strict inventories on failure before stopping the campaign')
    opts = parser.parse_args(argv)
    opts.dry_run = opts.dry_run or opts.summary
    require(not opts.resume or (opts.output and not opts.dry_run), '--resume requires an existing --output and a fresh-run mode')
    # An unpacked source preview can plan work without claiming a measured revision.
    commit = None
    if (ROOT / '.git').exists():
        commit = subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    else:
        require(opts.dry_run, 'fresh measurements require a Git checkout; use --dry-run to inspect a source archive')
    tag = 'review-' + (('plan-'+opts.profile) if opts.dry_run else
                      datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid.uuid4().hex[:8])
    output = (opts.output or ROOT/'experiments/results/reviewer'/tag).resolve()
    targets = select(opts.target)
    require(not opts.force_quick or (opts.profile == 'full' and 'E10' in targets),
            '--force-quick requires --full with E10 selected')
    require(opts.dry_run or not output.is_relative_to(ROOT) or output.is_relative_to(ROOT/'experiments/results'),
            'use experiments/results or a directory outside the checkout for fresh output')
    source_status = experiment_status(ROOT) if not opts.dry_run else b''
    dirty = bool(source_status)
    require(not dirty or opts.profile != 'full', 'full runs require a clean source commit'
            + ('; blocking paths:\n' + os.fsdecode(source_status).rstrip() if dirty else ''))
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    from configured_build import options
    configuration = digest(options(ROOT, {}))
    rebooted = False
    lock_scope = ExitStack()
    with lock_scope:
        if not opts.dry_run:
            if opts.resume:
                require((output/'campaign.json').is_file(), 'missing campaign.json to resume')
            else:
                output.mkdir(parents=True, exist_ok=True)
            lock = lock_scope.enter_context((output/'.campaign.lock').open('a'))
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ValueError('another coordinator owns this output') from exc
            # A native driver can outlive a killed coordinator. Both locks stay
            # open in each direct worker until exit, including standalone scripts.
            host_lock = lock_scope.enter_context(lock_paths()[1].with_name('reviewer-campaign.lock').open('a'))
            try:
                fcntl.flock(host_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ValueError('another public campaign is still active on this host') from exc
            if not opts.resume:
                require(all(p.name == '.campaign.lock' for p in output.iterdir()), 'output is not empty; use --resume or a new directory')
        if opts.resume:
            state = read(output/'campaign.json')
            require(state['schema'] == SCHEMA and (state['source_commit'],state['profile'],state['checkout'])
                    == (commit,opts.profile,str(ROOT)) and state['history_identity']['machine']==sha('/etc/machine-id')
                    and state['configuration_sha256'] == configuration and not (dirty or state['dirty']),
                    'resume requires the original clean checkout, effective configuration, profile and host')
            rebooted = state['boot_id'] != boot
            if rebooted:
                state.setdefault('earlier_boots',[]).append(state['boot_id'])
                state['boot_id'] = boot
            require(not opts.target or targets == state['targets'], 'selected targets differ from the original campaign')
            targets, tag, policy = state['targets'], state['run_id'], state['scheduling']
            require(set(policy['cpus']) <= os.sched_getaffinity(0) and len(policy['cpus']) <= len(resources(policy['timing_cpu'],False)['cpus'])
                    and (opts.cpu is None or opts.cpu == policy['timing_cpu']) and (not opts.serial or policy['serial']),
                    'original CPU allocation is unavailable or options differ')
            require(not opts.qualification or {str(p.resolve()) for p in opts.qualification} <=
                    {r['path'] for r in policy['qualifications']}, 'qualification differs from the original campaign')
            for ref in policy['qualifications']:
                require(sha(ref['path']) == ref['sha256'], 'frozen qualification changed')
        else:
            policy = resources(opts.cpu, opts.serial)
            policy['qualifications'] = proofs(opts.qualification)
            ident = dict(commit=commit, profile=opts.profile, machine=sha('/etc/machine-id'), configuration=configuration, policy=policy)
            weights, sources = history(ROOT,opts.profile,ident)
            state = dict(schema=SCHEMA, profile=opts.profile, source_commit=commit, dirty=dirty, checkout=str(ROOT),
                run_id=tag, boot_id=boot, configuration_sha256=configuration, targets=targets, scheduling=policy, priority_seconds=weights,
                historical_inputs=sources, history_identity=ident, all_selected=targets==select(None),
                groups={t:dict(attempt=1,status='pending',completed={}) for t in targets})
        force_e10_quick = select_e10_quick(state, opts.force_quick)
        include_sloc = opts.profile == 'full' and state['all_selected']
        require(opts.cloc is None or include_sloc, '--cloc is used by a full all-target campaign or standalone R13')
        sloc_path = output/'R13'
        sloc_plan = dict(directory='R13', independent_recount=True, macro='derived/eval_numbers.tex') if include_sloc else None
        runs = {}
        for target in targets:
            row = state['groups'][target]
            def make_run():
                attempt = tag if row['attempt'] == 1 else tag+'-a'+str(row['attempt'])
                return Run(target, opts.profile, attempt, commit, output, policy['timing_cpu'],
                           min(4, min(map(len,policy['pools']))),
                           force_e10_quick=force_e10_quick,
                           timing_workers=1 if policy['serial'] or not policy['qualifications'] else
                           min(8,len(policy['cpus']),max(1,policy['memory_bytes']//(4*1024**3))))
            run = make_run()
            if opts.resume:
                try:
                    restart = resume_checkpoint(run, row, rebooted)
                except (OSError, ValueError) as error:
                    row.update(status='failed', error=f'could not retain checkpoint for {target}: {error}')
                    runs[target] = run
                    continue
                if restart:
                    previous = dict(row, restart_reason=restart)
                    previous.pop('previous_attempts', None)
                    row.setdefault('previous_attempts', []).append(previous)
                    row.update(attempt=row['attempt']+1, completed={})
                    row.pop('task_failures', None)
                    row.pop('unverified_publication', None)
                    row.pop('stage_failures', None)
                    row.pop('blocked_stages', None)
                    run = make_run()
                    print(f'[{target}] fresh attempt {row["attempt"]}: {restart}', flush=True)
                row.pop('error', None)
                row.pop('current', None)
                row['status'] = 'published' if 'export' in row['completed'] else 'pending'
            runs[target] = run
            if not opts.dry_run:
                run.meta.mkdir(parents=True,exist_ok=opts.resume)
        abi_targets = abi_preflight_targets(runs)
        preflight_plan = dict(command=stable_abi_command(ROOT), targets=abi_targets) if abi_targets else None
        inventory_plan = dict(targets=abi_targets, backends=inventory_backends(abi_targets),
                              mode='continue-diagnostics' if opts.continue_diagnostics else 'fail-fast')
        if opts.dry_run:
            scores = {t:priorities(r,state['priority_seconds']) for t,r in runs.items()}
            ready = ready_stages(runs,state['groups'],scores)
            first = admit(ready,[],policy,memory=policy['memory_bytes'])
            e10 = {}
            if 'E10' in runs:
                from e10_contract import native_plan
                try:
                    matrix = native_plan('paper' if opts.profile == 'full' else 'quick')
                    host = matrix['host']
                    e10 = dict(core_points=host['points'], logical_cpus=len(host['inventory']['online']),
                               numa_nodes=host['numa_nodes'], available_physical=host['available_physical'], cells=len(matrix['cells']), blocks=matrix['blocks'],
                               transactions_per_cell=matrix['transactions_per_cell'])
                except (OSError, ValueError) as error:
                    e10 = dict(status='UNAVAILABLE', reason=str(error))
            if opts.summary:
                print_plan_summary(opts.profile, runs, first, output, include_sloc)
                if e10:
                    print('E10 host matrix:', json.dumps(e10))
                return 0
            order = projected_order(runs,state)
            print(json.dumps(dict(schema=SCHEMA,profile=opts.profile,source_commit=commit,run_id=tag,targets=targets,
                scheduling=policy,production_sloc=sloc_plan,stable_abi_preflight=preflight_plan,test_inventory_preflight=inventory_plan,build_preflight_targets=targets,projected_order=order,
                **({'e10_matrix': e10} if e10 else {}),
                first_jobs=[dict(stage=j['id'],cpus=j['cpus']) for j in first],
                results=[dict(target=t,status='planned',stages=[dict(name=s.name,phase=s.phase,
                         remaining_priority_seconds=round(scores[t][s.name])) for s in r.stages],
                         commands=[cmd for s in r.stages for cmd,_ in s.steps]) for t,r in runs.items()]),
                ensure_ascii=False,indent=2))
            return 0
        if not opts.resume:
            write(output/'plan.json', dict(source_commit=commit,scheduling=policy,production_sloc=sloc_plan,stable_abi_preflight=preflight_plan,test_inventory_preflight=inventory_plan,build_preflight_targets=targets,
                ordered_stages=projected_order(runs,state),historical_inputs=state['historical_inputs']))
        report(state,runs,output,'running')
        print(f'Campaign {tag}. Progress and restart state: {output}/campaign.json', flush=True)
        def interrupt(_signal, _frame):
            raise KeyboardInterrupt
        old = signal.signal(signal.SIGTERM, interrupt)
        try:
            # Resuming a publication-only tail requires its plotting interpreter.
            # The shell already imported that backend before entering the campaign.
            native = [t for t, run in runs.items() if any(stage.phase != 'postprocess' and
                      stage.name not in state['groups'][t]['completed'] for stage in run.stages)]
            if include_sloc:
                from r13_production import publish as publish_sloc
                try:
                    state['production_sloc'] = publish_sloc(ROOT, commit, sloc_path, opts.cloc)
                except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                    state['production_sloc'] = dict(status='failed', error=str(error))
                    for name in ('production-sloc.tex', 'eval_numbers.tex'):
                        path = output/'derived'/name
                        if path.is_file():
                            path.rename(path.with_name(f'.unverified-{time.time_ns()}-{name}'))
                    report(state, runs, output, 'preflight_failed')
                    print(f'[R13] {error}', file=sys.stderr, flush=True)
                    return 2
            verify_campaign_abi(ROOT, state, [t for t in abi_targets if t in native])
            missing_sources = verify_build_inputs(ROOT, state, abi_targets, native)
            state['test_inventory'] = check_test_inventory(ROOT, [t for t in abi_targets if t in native],
                output/'preflight', continue_diagnostics=opts.continue_diagnostics, missing_sources=missing_sources)
            if state['test_inventory']['status'] == 'FAIL':
                report(state,runs,output,'preflight_failed')
                print(f'[preflight] Test inventory failed; campaign stopped before dispatch. See {output}/campaign.json',
                      file=sys.stderr, flush=True)
                return 2
            report(state,runs,output,'running')
            supervise(runs,state,output,(lock.fileno(),host_lock.fileno()))
        except KeyboardInterrupt:
            report(state,runs,output,'interrupted')
            raise
        finally:
            signal.signal(signal.SIGTERM,old)
        from reviewer_export import campaign_macros
        published = verified_publications(runs, state['groups'])
        macros = [r.dest/'derived/eval_numbers.tex' for r in published if (r.dest/'derived/eval_numbers.tex').is_file()]
        combined = output/'derived/eval_numbers.tex'
        state.pop('summary_error', None)
        if macros or include_sloc:
            try:
                campaign_macros(output, macros, state.get('production_sloc') if include_sloc else None)
            except (OSError, ValueError) as error:
                state['summary_error'] = str(error)
                print(f'[summary] {error}', file=sys.stderr, flush=True)
        if 'summary_error' in state and include_sloc:
            combined.with_name('production-sloc.tex').unlink(missing_ok=True)
        if (not (macros or include_sloc) or 'summary_error' in state) and combined.is_file():
            retained = combined.with_name('.unverified-eval_numbers-' + str(time.time_ns()) + '.tex')
            combined.rename(retained)
            state['unverified_summary'] = str(retained)
        complete = len(published)==len(targets) and 'summary_error' not in state
        report(state,runs,output,'published' if complete else 'incomplete')
        if not dirty:
            seconds = {t.lower()+'-'+name: value['seconds'] for t,row in state['groups'].items()
                       for name,value in row['completed'].items() if 'seconds' in value}
            write(ROOT/'experiments/results/reviewer-work/history'/(tag+'.json'),
                  dict(identity=state['history_identity'],seconds=seconds))
        print(f'{len(published)}/{len(targets)} selected groups published in {output}',flush=True)
        return 0 if complete else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError,OSError) as error:
        sys.exit(str(error))
    except KeyboardInterrupt:
        sys.exit(130)
