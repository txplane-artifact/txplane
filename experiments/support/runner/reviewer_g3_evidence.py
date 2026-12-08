"""Bind native G3 preconditions and register the measured batch for relocation replay."""
from pathlib import Path
import shutil

import e07_g3_r04 as r04
import e07_g3_r04_admission as admission
import e07_g3_sampling as sampling
import release_index as release
from e05_experiment import read, require, write


def assemble(root, meta, run_id, cpu, phase):
    base = root/'experiments/results/E07/paper'
    build_run = base/f'{run_id}-build'
    builds = {family:str(build_run/'builds'/f'{family}-off') for family in ('nr','gs','mixed')}
    identities = r04.diagnostic_builds(build_run)
    config = dict(r04.current_config(), builds=builds, cpu=cpu)

    if phase == 'initial':
        evidence = read(base/f'{run_id}-admission'/'references.json')
        require(set(evidence) == set(admission.SEMANTIC_GATES), 'missing G3 semantic gate')
        clean = meta/'g3-clean-evidence'
        clean.mkdir(exist_ok=False)
        strict_source = (meta/'strict-run').resolve()
        shutil.copytree(strict_source, clean/strict_source.name, symlinks=False)
        evidence['clean-regression'] = admission.seal(clean, 'clean-regression', identities, directory=strict_source.name)
        mixed = Path(builds['mixed'])
        settings = dict(toolchain=read(mixed/'toolchains.json')['toolchains'],
            optimization=read(mixed/'compile-profile.json')['environment'],
            resource_budgets=read(mixed/'build-options.json')['configuration']['projections']['abi'],
            memory_backend='software-mmu', interpreter_loop='reference-with-step-quiet')
        spec = dict(schema=admission.INPUT_SCHEMA, config=config, builds=identities,
                    common_settings=settings, evidence=evidence)
        audit = admission.audit(spec)
        required = (*admission.SEMANTIC_GATES, 'clean-regression')
        write(meta/'g3-initial-audit.json', audit)
        require(all(audit['gates'][gate] == 'PASS' for gate in required), str(audit['gates']))
        write(meta/'g3-initial-admission.json', spec)
        calibration = dict(config, mode='unbound-calibration', admission=admission.reference(meta/'g3-initial-admission.json'))
        write(meta/'g3-calibration-config.json', calibration)
    elif phase == 'formal':
        calibration = meta/'g3-calibration-evidence'
        ref = admission.seal(calibration, 'same-mechanism-calibration', identities, directory='samples')
        spec = read(meta/'g3-initial-admission.json')
        spec['evidence']['same-mechanism-calibration'] = ref
        audit = admission.audit(spec)
        write(meta/'g3-formal-admission-audit.json', audit)
        required = (*admission.SEMANTIC_GATES, 'clean-regression', 'same-mechanism-calibration')
        require(all(audit['gates'][gate] == 'PASS' for gate in required), str(audit['gates']))
        write(meta/'g3-formal-admission.json', spec)
        config['admission'] = admission.reference(meta/'g3-formal-admission.json')
        write(meta/'g3-config.json', config)
    elif phase == 'delivery':
        archive = root/'experiments/results/E07/paper'/f'{run_id}-archive'
        delivery = read(archive/'delivery-archive.json')
        evidence = read(meta/'g3-formal-admission.json')['evidence']
        for key in ('clean-regression', 'same-mechanism-calibration'):
            delivery['evidence'][key] = evidence[key]
        write(meta/'g3-delivery.json', delivery)
    else:
        raise ValueError('unknown assembly phase')


def design_documents(root):
    """Bind the executable G3 protocol modules from the delivered tree."""
    root = Path(root).resolve()
    documents = (root/'experiments/support/runner/e07_g3_matrix.py',
                 root/'experiments/support/runner/e07_g3_r04.py')
    for path in documents:
        require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root),
                'missing or external G3 public design input: ' + str(path))
    return documents


def register(root, meta, run_id, commit):
    samples = root/'experiments/results/E07/paper'/run_id
    statistics, cells, plan, frozen = sampling.replay(samples)
    require(statistics['status'] == 'PASS' and statistics['acceptance']['gaps'] == ['archive-reproduction'],
            'G3 can proceed only with verified samples and a sole pending relocation check')
    gates = frozen['r04_admission']['gates']
    required = (*admission.SEMANTIC_GATES, 'clean-regression', 'same-mechanism-calibration')
    require(all(gates[name] == 'PASS' for name in required), 'incomplete pre-sampling evidence')

    binding = sampling.batch_binding(samples, plan, statistics, cells)
    raw = samples/'raw'
    raw.mkdir()
    for name, digest in binding['raw_inventory'].items():
        original = samples/name
        require(release.sha(original) == digest, 'G3 raw input changed')
        destination = raw/name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, destination)
        require(release.sha(destination) == digest, 'G3 raw copy changed')

    config = plan['config']
    builds = [Path(path) for path in config['builds'].values()]
    source = release.read(Path(config['builds']['mixed'])/'source.json')
    require(not source['dirty'] and source['base_commit'] == commit, 'G3 source identity changed')
    entry = release.template('E07', r04.CASE, 'paper', samples.name, samples.relative_to(root).as_posix())
    runner = root/'experiments/support/runner'
    operations, protocol = design_documents(root)
    flags = [config['mode'], f"{len(plan['order'])}-blocks", f"{plan['roles'].count('steady')}-steady", 'PGO-off']
    entry.update(
        source=dict(commit=commit, dirty=False), design_version=release.sha(protocol),
        contract_version=f"protocol-{config['protocol_version']}-sampling-revision-{config['sampling_revision']}"
                         "-defined-writer-frame-history-v2",
        configuration=dict(sha256=release.sha(samples/'plan.json'), flags=flags, features=[]),
        toolchain=dict(identity='Frozen toolchains.json in each measured build'),
        pgo=dict(mode='off', profile_id=None), oracle_version=release.sha(runner/'e07_g3_sampling.py'),
        statistics_version=statistics['schema'],
        local_acceptance=dict(status='pass', scope=f"Registered semantic gates and {statistics['scenario_count']} "
                              "paired timing scenarios. Archive reproduction pending."),
        external_gates=[dict(id='formal-sampling', status='pending', reason='Awaiting archive reproduction and closeout.')],
        raw=release.inventory(root, raw.relative_to(root).as_posix()),
    )

    def evidence(role, paths):
        paths = sorted(set(paths))
        require(paths and all(p.is_file() for p in paths), 'missing G3 evidence for ' + role)
        files = [dict(path=p.relative_to(root).as_posix(), sha256=release.sha(p)) for p in paths]
        entry['evidence'][role] = dict(state='recorded', files=files)

    evidence('source', [b/n for b in builds for n in ('source.json', 'source.patch')])
    evidence('design', [operations, protocol, samples/'registration.json'])
    evidence('configuration', [samples/'plan.json', meta/'g3-config.json', meta/'g3-formal-admission.json',
                               *(b/'resolved.json' for b in builds)])
    evidence('toolchain', [b/'toolchains.json' for b in builds])
    evidence('host', [samples/'plan.json', *(p for b in builds for p in b.glob('*-driver'))])
    evidence('kernel', [p for b in builds for p in b.glob('*.elf')])
    evidence('bpa', [p for b in builds for p in b.glob('*.bpa')])
    evidence('inputs', [samples/'plan.json', *(samples/p for p in binding['raw_inventory'] if Path(p).name == 'request.json')])
    evidence('oracle', [runner/n for n in ('e07_g3_sampling.py', 'e07_g3_r04_admission.py',
                                          'e07_g3_mixed.py', 'e07_security_oracle.py')])
    evidence('statistics', [samples/'statistics.json'])
    evidence('acceptance', [samples/'statistics.json', meta/'g3-formal-admission-audit.json'])
    entry['evidence']['pgo'] = dict(state='not_applicable', reason='Registered G3 comparison uses PGO off.')
    entry['evidence']['txar'] = dict(state='not_applicable', reason='The driver uses native Kernel, BPA and request inputs.')
    release_id = run_id + '-sampling'
    release.init(root, release_id, paper_base=commit)
    release.add(root, release_id, entry)
    release.verify(root, release_id, require_complete=True)
