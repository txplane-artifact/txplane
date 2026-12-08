"""Native experiment steps. All measurement and publication paths belong to this invocation."""
from experiment_profile import protocol_profile
from result_layout import batch_directory

TARGETS = ('E01', 'E02', 'E03', 'E04', 'E05', 'E06',
           *(f'E07-G{i}' for i in range(1, 8)), 'E08', 'E09', 'E10')


def select(names):
    chosen = set()
    for name in names or ['all']:
        name = name.upper()
        if len(name) >= 2 and name[0] == 'E' and name[1] in '123456789' and (len(name) == 2 or name[2] == '-'):
            name = 'E0' + name[1:]
        if name == 'ALL':
            chosen.update(TARGETS)
        elif name == 'E07':
            chosen.update(target for target in TARGETS if target.startswith('E07-'))
        elif name in TARGETS:
            chosen.add(name)
        else:
            raise ValueError(f'unknown measurement target {name}. Choose from {", ".join(TARGETS)}, E07 or all')
    return [target for target in TARGETS if target in chosen]


def strict(r):
    r.stage('strict', 'exclusive', fresh=[r.meta/'strict-run'], witness=r.meta/'admission.json')
    r.material('strict')


def group_g3(r):
    build_id = r.id + '-build'
    tool = 'e07_g3_r04'
    base = r.native.parent
    r.stage('build', 'build', fresh=[base/build_id], witness=base/build_id/'builds.json')
    r.runner(tool, 'prepare', '--profile', r.profile, '--run-id', build_id)
    if r.profile == 'quick':
        actions = ('diagnose', 'real-gates')
        r.stage('gates', 'exclusive', fresh=[base/(r.id + '-' + a) for a in actions])
        for action in actions:
            r.runner(tool, action, '--profile', 'quick', '--build-run-id', build_id,
                     '--cpu', r.cpu, '--run-id', r.id + '-' + action)
        return [('diagnostics', base/(r.id + '-diagnose')/'diagnostics/references.json'),
                ('semantic-gates', base/(r.id + '-real-gates')/'real-gates/references.json')]
    admission_id = r.id + '-admission'
    r.stage('gates', 'exclusive', fresh=[base/admission_id], witness=base/admission_id/'references.json')
    r.runner(tool, 'admit', '--profile', 'full', '--build-run-id', build_id,
             '--cpu', r.cpu, '--run-id', admission_id)
    strict(r)
    r.stage('calibration', 'measurement', fresh=[r.meta/'g3-clean-evidence', r.meta/'g3-calibration-evidence'])
    for phase in ('initial', 'formal'):
        r.material('g3-' + phase)
        if phase == 'initial':
            r.runner('e07_g3_sampling', 'run', '--config', r.meta/'g3-calibration-config.json',
                     '--output', r.meta/'g3-calibration-evidence/samples')
    # The native sampler deliberately exits 2 pending post-sampling archive. The
    # next step replays the exact raw batch and accepts ONLY that specific gap.
    r.stage('measure', 'measurement', fresh=[r.native, r.results/'releases'/(r.id + '-sampling')])
    r.runner(tool, 'run', '--profile', 'full', '--run-id', r.id, '--config', r.meta/'g3-config.json',
             allowed=(0, 2))
    r.material('g3-register')
    archive = r.native.parent / (r.id + '-archive')
    registration = ['--release-id', r.id + '-sampling', '--samples', r.native, '--run-id', r.id]
    r.stage('archive', 'postprocess', fresh=[archive], witness=archive/'delivery-archive.json')
    r.runner('e07_g3_r04_archive', 'create', *registration, '--output', archive)
    r.stage('closeout', 'postprocess')
    r.material('g3-delivery')
    r.runner(tool, 'closeout', '--profile', 'full', '--run-id', r.id, '--delivery', r.meta/'g3-delivery.json')
    r.runner(tool, 'verify', '--profile', 'full', '--run-id', r.id)
    r.runner('e07_g3_r04_archive', 'register-closeout', *registration, '--final-release-id', r.id + '-final')
    r.runner('e07_g3_report', '--samples', r.native, '--calibration', r.meta/'g3-calibration-evidence/samples',
             '--output', r.native/'final-report')
    return [('g3', r.native/'final-report')]


def group_g4(r):
    tool = 'e07_g4'
    owner = ['--owner', r.owner]
    quick = r.results / 'E07/quick'
    for probe in ('off', 'trace'):
        build_id = r.id + '-build-' + probe
        r.stage('build-' + probe, 'build', fresh=[quick/build_id], witness=quick/build_id/'build/resolved.json')
        r.runner(tool, 'prepare', '--probe', probe, '--run-id', build_id, *owner)
    r.stage('gates', 'exclusive', fresh=[quick/(r.id+s) for s in ('-tests', '-gates-off', '-gates-trace')])
    r.runner(tool, 'targeted', '--run-id', r.id + '-tests', *owner)
    for probe in ('off', 'trace'):
        build_id = r.id + '-build-' + probe
        r.runner(tool, 'gates', '--build', quick/build_id/'build', '--run-id', r.id + '-gates-' + probe,
                 '--cpu', r.cpu, *owner)
    off = quick/(r.id + '-build-off')/'build'
    if r.profile == 'quick':
        r.stage('measure', 'measurement', fresh=[r.native])
        r.runner(tool, 'sample', '--profile', 'quick', '--build', off, '--run-id', r.id, '--cpu', r.cpu, *owner)
        return [('statistics', r.native/'samples/statistics.json'), ('completion', r.native/'completion.json')]
    strict(r)
    r.stage('calibration', 'measurement', fresh=[quick/(r.id+s) for s in ('-probes', '-calibration')])
    r.material('g4-config')
    r.runner(tool, 'probe-check', '--build', quick/(r.id + '-build-trace')/'build',
             '--config', r.meta/'g4-probes.json', '--run-id', r.id + '-probes', *owner)
    r.runner(tool, 'calibrate', '--build', off, '--config', r.meta/'g4-calibration-input.json',
             '--run-id', r.id + '-calibration', '--cpu', r.cpu, *owner)
    r.stage('measure', 'measurement')
    for action in ('all', 'verify'):
        r.run('--profile', 'full', action, 'E07', '--case', 'E07-SEMANTIC-PLACEMENT-FUNC',
              '--run-id', r.id, '--e07-g4-config', r.meta/'g4-config.json')
    return [('g4', r.native/'report')]


def recipes(r):
    t, p, out = r.target, r.profile, r.native
    if t in ('E03', 'E06', 'E08') or (t.startswith('E07-') and t != 'E07-G3'):
        r.stage('owner', 'prepare', witness=r.owner)
        r.material('owner')
    if p == 'full' and (t == 'E04' or t.startswith('E07-') and t not in ('E07-G3','E07-G4')):
        strict(r)
    batch = batch_directory(r.results, t, protocol_profile(p), r.id) if t in ('E01', 'E02', 'E08') else None
    if t in ('E01', 'E02'):
        r.stage('functional', 'functional')
        args = ['--batch-id', r.id]
        if t == 'E02':
            args += ['--jobs', r.jobs]
        r.run('--profile', p, 'all', t, *args)
        return [(t.lower(), batch / ('design-verification.json' if t == 'E01' else 'summary.json'))]
    if t == 'E03':
        args = ['--run-id', r.id, '--r07-resource-owner', r.owner]
        options = ['--domain-samples-per-block', 50, '--domain-checkpoints', 20] if p == 'full' else []
        r.stage('build', 'build', fresh=[out], witness=out/'prepared-build.json')
        r.run('--profile', p, 'prepare', t, *args, *options, '--r07-staged-build')
        if p == 'full':
            strict(r)
            options += ['--r07-strict', r.meta/'strict-run']
        r.stage('measure', 'measurement')
        workers = ['--domain-workers', r.timing_workers] if r.timing_workers else []
        r.run('--profile', p, 'all', t, *args, *options, *workers, '--r07-staged-build')
        r.stage('collect', 'postprocess', replay=True)
        r.run('--profile', p, 'collect', t, *args)
        return [('e03', out/'measurement'/'derived/domain-report'),
                ('completion', out/'completion.json')]
    if t == 'E04':
        r.stage('standalone', 'exclusive')
        args = ['--strict-run', r.meta/'strict-run'] if p == 'full' else []
        r.command(r.root/'experiments/e04-control-security/run-e04-full.sh', '--profile', p, '--run-id', r.id, '--jobs', r.jobs, *args)
        return [('e04', out/'summary.json')]
    if t == 'E05':
        r.stage('functional', 'exclusive')
        r.run('--profile', p, 'all', t, '--run-id', r.id)
        return [('e05', out/'summary.json')]
    if t == 'E06':
        args = ['--run-id', r.id, '--r07-resource-owner', r.owner, '--r07-staged-build']
        r.stage('build', 'build', fresh=[out], witness=out/'prepared-build.json')
        r.run('--profile', p, 'prepare', t, *args)
        if p == 'quick':
            r.stage('diagnostics', 'exclusive')
            r.run('--profile', p, 'all', t, *args)
            return [('diagnostics', out/'diagnostics/verification.json'), ('completion', out/'completion.json')]
        prod = r.meta/'production'
        args = ['--build', out/'build', '--output', prod]
        r.stage('measure', 'measurement', fresh=[prod])
        r.run('explain', t, 'paper-run', *args, '--cpu', r.cpu, '--blocks', 7)
        r.stage('collect', 'postprocess', replay=True)
        r.run('explain', t, 'paper-collect', *args)
        r.run('explain', t, 'paper-plot', prod)
        return [('e06', prod/'derived')]
    if t == 'E07-G3':
        return group_g3(r)
    if t == 'E07-G4':
        return group_g4(r)
    if t.startswith('E07-'):
        group = t[-2:]
        r.stage('measure', 'measurement', witness=out/'completion.json')
        args = ['--admission', r.meta/'admission.json'] if p == 'full' else []
        r.runner('e07_r06', 'all', '--group', group, '--profile', p, '--run-id', r.id,
                 '--resource-owner', r.owner, *args)
        where = dict(G1='batch/derived', G2='batch/write-locality/report', G5='batch/samples-paper',
                     G6='batch/result.json', G7='measurement')
        if p == 'quick':
            quick = dict(G1='batch/summary.json', G2='batch/write-locality/report', G5='batch/samples-quick/statistics.json',
                         G6='batch/closeout.json', G7='batch/summary.json')
            refs = [('observations', out/quick[group]), ('completion', out/'completion.json')]
            if group == 'G2':
                refs.append(('full-read', out/'batch/full-read/report'))
            return refs
        result = [(group.lower(), out/where[group])]
        if group == 'G2':
            result.append(('full-read', out/'batch/full-read/report/paired.json'))
        return result
    if t == 'E08':
        rep = r.native.parent/(r.id + '-representatives')
        r.stage('representative-build', 'build', fresh=[rep], witness=rep/'prepared-build.json')
        r.runner('e08_representatives', 'prepare-build', '--output', rep, '--resource-owner', r.owner)
        r.stage('crossover-build', 'build', fresh=[r.meta/'crossover-build'], witness=r.meta/'crossover-cache.json',
                requires=('owner',))
        r.material('crossover-build')
        r.stage('main', 'exclusive', requires=('owner',))
        r.run('--profile', p, 'all', t, '--batch-id', r.id)
        r.stage('representatives', 'exclusive', witness=rep/'verification.json', additions=rep,
                requires=('representative-build',))
        r.runner('e08_representatives', 'all', '--prepared-build', '--output', rep, '--resource-owner', r.owner)
        cross = r.meta/'crossover'
        r.stage('crossover-measure', 'measurement', fresh=[cross], requires=('crossover-build',))
        r.run('crossover', t, 'all', '--profile', p, '--cpu', r.cpu, '--build', r.meta/'crossover-build', '--output', cross)
        return [('e08_consistency', batch/'summary.json'), ('representatives', rep/'verification.json'), ('e08_crossover', cross)]
    if t == 'E09':
        from e09_cases import toml
        application = []
        if p == 'quick':
            app_id = r.id + '-app'
            r.stage('application', 'exclusive')
            r.run('--profile', 'quick', 'all', t, '--study', 'E09-APP-FIT', '--batch-id', app_id)
            application = ['--application-batch', batch_directory(r.results, 'E09', 'quick', app_id)]
        fast = ['--smoke', '--blocks', 1] if p == 'quick' else []
        r.stage('services', 'measurement', fresh=[r.meta/'apps'])
        r.run('timing', t, '--study', 'E09-APP-FIT', '--cpu', r.cpu, *application,
              '--output', r.meta/'apps', *fast)
        plan = r.root/'experiments/e09-application/studies/pgo-holdout.toml'
        cases = [arg for case in toml(plan)['training']['cases'] for arg in ('--case', case)]
        r.stage('training', 'measurement', fresh=[r.meta/'training-inputs', r.meta/'executors'], requires=())
        r.command(r.python, '-B', r.root/'scripts/quick-perf.py', '--no-vm-pgo', '--memory-backend', 'both',
                  '--cpu', r.cpu, *cases, '--repetitions', 1, '--output', r.meta/'training-inputs')
        study = ['timing', t, '--study', 'E09-PGO-HOLDOUT', '--cpu', r.cpu]
        r.run(*study, '--freeze-executor', '--training-plan', plan, '--training-inputs', r.meta/'training-inputs',
              '--output', r.meta/'executors')
        executors = ['--executors', r.meta/'executors']
        r.stage('holdout', 'measurement', fresh=[r.meta/'pgo', r.meta/'aa'], requires=('training',))
        if p == 'full':
            r.run(*study, *executors, '--calibration-only', '--blocks', 6, '--output', r.meta/'aa')
        r.run(*study, *executors, '--backend', 'software-mmu', '--backend', 'host-mmu',
              '--warmups', 2, '--calibration-blocks', 2, '--output', r.meta/'pgo', *(fast or ['--blocks', 12]))
        r.stage('collect', 'postprocess', fresh=[r.meta/'recomputed'], requires=('holdout',))
        r.run('timing', t, '--report', r.meta/'pgo', '--output', r.meta/'recomputed')
        return [('e09_apps', r.meta/'apps'), ('e09_pgo', r.meta/'pgo')]
    if t == 'E10':
        r.stage('standalone', 'exclusive')
        options = []
        if p == 'full':
            options.append('--force-quick' if r.force_e10_quick else '--skip-quick')
        r.command(r.root/'experiments/parallel/run-e10-full.sh', '--profile', p, '--run-id', r.id, *options)
        return [('e10', out if p == 'full' else out.parent/(r.id + '-quick'))]
    raise ValueError(t)
