"""Registered object transport studies. Each host binary has a single statically linked transport."""
import json
from pathlib import Path
import uuid

import e07_g2_locality as locality
from e05_experiment import require
from e07_g2_causal import collect, execute, plan, reservation, sha, write
from e07_g2_isolated_build import build as build_core, inputs
from e07_g2_isolated_layout import link
from e07_g2_statistics import ACCEPTANCE_POLICY, measurement_status, ordering_summary, scale_contrasts
from e07_g2_object_scale import SCALE_FEATURE, SCALE_WORKLOAD, cells, fixture_workload
from e07_r06_build import fixture
from performance_host import selected_cpu

STUDIES = {'write-locality': (locality.FEATURE, locality.WORKLOAD), 'full-read': (SCALE_FEATURE, SCALE_WORKLOAD)}


def read(path):
    return json.loads(path.read_text())


def studies(selection):
    return tuple(STUDIES) if selection == 'both' else (selection,)


def kinds(study):
    return ('rw-count', 'rw-off') if study == 'write-locality' else ('rw-count','ro-count','rw-off','ro-off')


def preview(study, profile):
    local = study == 'write-locality'
    configs = len(locality.cells()) * 3 if local else sum(len(c['modes']) for c in cells())
    blocks = 12 if profile == 'paper' else 6 if local else 3
    warm = 10 if profile == 'paper' else 3
    if profile == 'equivalence':
        blocks, warm = 1, 1
    negatives = len(locality.negative_cells()) * 3 if local else 5 * 3 + 2 * 2
    return dict(study=study, configurations=configs, independent_blocks=blocks, measured_per_sequence=warm,
                counted_sequences=configs+negatives, timed_build_sequences=configs*blocks+negatives,
                timed_warm_transactions=configs*blocks*warm, p95_p99_required=False)


def interrupted(path):
    if path.exists():
        dest = path.parent/'incomplete'/path.name
        dest.mkdir(parents=True, exist_ok=True)
        path.rename(dest/uuid.uuid4().hex)


def host_layout(host, name, sources):
    backend = 'cow' if name.startswith('rw') else 'plain'
    probe = name.split('-')[1]
    core, layout = host/(name+'-core'), host/(name+'-layout')
    if not (layout/'audit.json').is_file():
        interrupted(layout)
        if not (core/'result.json').is_file():
            interrupted(core)
            with reservation() as lease:
                build_core(backend, probe, core, lease=lease, object_source=True, fat_lto=True)
        with reservation() as lease:
            require(link(core, layout, 'main', lease=lease), 'static transport layout failed')
    audit = read(layout/'audit.json')
    frozen = read(Path(read(layout/'plan.json')['build'])/'plan.json')
    from compile_policy import select, included
    from build_storage import source_layout
    # Verify the original cohort unchanged; compare only compiler dependencies
    # against the consumer. Retain the original plan and its broad inventory.
    source_root=Path(__file__).resolve().parents[3]
    projected=select(frozen['inputs'],root=source_root,inventory=frozen['inputs'],included=included(frozen))
    require({n:frozen['source_layout'].get(n) for n in sources}==source_layout(source_root,sources),
            'G2 compiler input modes or link targets changed')
    require(audit['status']=='PASS' and projected==sources and frozen['backend']==backend and
            frozen['probe']==probe and frozen['fat_lto'] and not frozen['phase_timing'] and
            'e07-object-source' in frozen['features'], 'layout does not match the current G2 core')
    return layout


def prepare(root, study, profile, cpu, layouts, kernel=None):
    feature, workload = STUDIES[study]
    guest = root/'fixture'
    if not (guest/'manifest.json').is_file():
        interrupted(guest)
        with reservation():
            fixture(guest, 'contract-examples/txplane_ipc_object', ('ipc_b','ipc_a'), kernel=kernel, guest_features=(feature,))
    manifest = read(guest/'manifest.json')
    require(manifest.get('workload') == workload, 'G2 fixture must declare the registered workload')
    require(fixture_workload(manifest)==workload and all(sha(guest/n)==v for n,v in manifest['artifacts'].items()),
            'guest or kernel differs from the registered fixture')
    plans = root/'plans'
    if not (plans/'bundle.json').is_file():
        interrupted(plans)
        plans.mkdir(parents=True)
        records = {}
        for name in kinds(study):
            semantic, probe = name.split('-')
            path = plans/(name+'.json')
            plan(layouts[name], guest, path, 'check' if probe=='count' else profile,
                 'locality' if study=='write-locality' else 'rw', cpu, True, semantic)
            records[name] = dict(path=str(path), sha256=sha(path))
        schema = 'txplane.g2.write-locality.v2' if study=='write-locality' else 'txplane.g2.scale-light-bundle.v2'
        write(plans/'bundle.json', dict(schema=schema, workload=workload, profile=profile,
              **preview(study,profile), order=kinds(study), plans=records))
    return guest/'kernel.elf'


def verify_layout_binding(spec):
    # The static audit certifies exact ELF bytes, including the address of the common hot loop.
    (record,) = spec['audits']
    path = Path(record['path'])
    audit = read(path)
    require(sha(path)==record['sha256'] and audit['status']=='PASS', 'G2 static layout audit changed')
    require(all(audit['variants'][mode]['sha256']==binary['sha256'] for mode,binary in spec['binaries'].items()),
            'registered binary differs from its static layout audit')


def run_batch(root, sample):
    bundle = read(root/'plans'/'bundle.json')
    batch = root/'batch'
    batch.mkdir(exist_ok=True)
    seal = batch/'bundle.json'
    if seal.is_file():
        require(read(seal)==bundle, 'registered bundle changed')
    else:
        write(seal,bundle)
    for name in bundle['order']:
        record = bundle['plans'][name]
        plan_path = Path(record['path'])
        require(sha(plan_path)==record['sha256'], 'schedule changed')
        spec = read(plan_path)
        verify_layout_binding(spec)
        arm = batch/name
        if sample:
            if not all((arm/f).is_file() for f in ('spec.json','runner.py','oracle-manifest.json')):
                interrupted(arm)
            execute(plan_path,arm,resume=arm.exists())
        else:
            require(read(arm/'spec.json')==spec, 'recorded schedule differs')
            collect(arm)
    return batch


def report(batch, directory, study):
    if study == 'write-locality':
        from e07_g2_locality_plot import render
    else:
        from e07_g2_scale_plot import render
    # Preserve the previous successful export if a replay or plot fails.
    tmp = directory.parent/(directory.name+'-'+uuid.uuid4().hex)
    render(batch,tmp)
    interrupted(directory)
    tmp.rename(directory)
    if study == 'write-locality':
        import sys as _sys
        plot_support = Path(__file__).resolve().parents[1] / 'plot'
        if str(plot_support) not in _sys.path:
            _sys.path.insert(0, str(plot_support))
        from experiment_hooks import export_g2_paper
        export_g2_paper(directory, paper_dir=directory.parent / 'paper')


def ordering_point(row):
    return (row.get('semantic', 'rw'), row['size'], row['calls'], row['write_bytes'],
            row.get('distinct_windows', 0))


def perform(directory, active, profile, cpu, action, *, acceptance_policy=ACCEPTANCE_POLICY):
    require(__debug__, 'G2 receipt checks require Python without -O')
    create = action in ('prepare','run','all')
    if create:
        sources = inputs()
        names = dict.fromkeys(n for s in active for n in kinds(s))
        layouts = {n:host_layout(directory/'host',n,sources) for n in names}
        kernel = None
        for study in active:
            kernel = prepare(directory/study,study,profile,cpu,layouts,kernel)
    pairs = [];formal=True
    if action != 'prepare':
        for study in active:
            root = directory/study
            batch = run_batch(root,create)
            from intra_execution import read_plan,formal as is_formal
            for name in kinds(study):
                formal=formal and is_formal(read_plan(batch/name,'E07-G2'))
            comparisons = read(batch/'rw-off/paired.json') if study=='write-locality' else scale_contrasts(batch,profile)
            registered = locality.cells() if study == 'write-locality' else cells()
            require({ordering_point(r) for r in comparisons} == {ordering_point(c) for c in registered},
                    f'G2 paired results do not cover the registered {study} points')
            pairs.extend(dict(r,study=study) for r in comparisons)
            if action in ('all','plot','collect'):
                report(batch,root/'report',study)
    ordering = ordering_summary(pairs)
    status = measurement_status(ordering, acceptance_policy)
    return dict(status=status, directory=str(directory),formal_sampling_eligible=formal,
                acceptance_policy=acceptance_policy,
                ordering_hypothesis_supported=ordering['status']=='PASS',
                semantic_verification='NOT_MEASURED' if action == 'prepare' else 'PASS',
                scope='registered common-core fixtures, receipts and sampling',
                common_core_ordering=ordering,
                native_ordering=dict(evaluated=False, default_report='native/verification.json'),
                studies=[preview(s,profile) for s in active])


def study_statistics(directory, profile):
    """Bind the two published comparisons and their verified inputs for the R06 index."""
    tables = {}
    for study in STUDIES:
        root = directory/study
        manifest = read(root/'report'/'manifest.json')
        require(manifest['profile']==profile and manifest['workload']==STUDIES[study][1], 'wrong G2 report')
        rel = 'paired.csv' if study=='write-locality' else 'paired.json'
        table = root/'report'/rel
        require(sha(table)==manifest['artifacts'][rel], 'G2 paired statistics changed')
        tables[study] = dict(table=str(table.relative_to(directory)), sha256=sha(table),
                             manifest_sha256=sha(root/'report'/'manifest.json'), **preview(study,profile))
    return tables


def lifecycle(args, runner):
    selection = getattr(args,'e07_g2_study',None) or 'both'
    active = studies(selection)
    registration = [preview(s,args.profile) for s in active]
    if args.dry_run or args.action == 'list':
        print(json.dumps(dict(case_id='E07-SHARE-IPC',profile=args.profile,studies=registration),indent=2))
        return 0
    create = args.action in ('prepare','run','all')
    require(create or args.action in ('verify','collect','plot'), 'unsupported G2 action')
    identity = args.run_id or ('e07-g2-'+uuid.uuid4().hex[:12] if create else '')
    require(identity and runner.ID.fullmatch(identity), 'G2 needs a valid run ID')
    directory = runner.run_path('E07',args.profile,identity).resolve()
    require(directory.exists() or (create and not (args.resume or args.skip_existing)), 'G2 run does not exist')
    directory.mkdir(parents=True,exist_ok=True)
    with runner.locked(directory):
        header = directory/'g2-studies.json'
        require(header.is_file() or not (directory/'run.json').exists(),
                'existing run ID uses a different protocol; select a fresh G2 run ID')
        if header.exists():
            saved = read(header)
            require(not create or args.resume or args.skip_existing, 'run exists; resume or use a fresh ID')
            if getattr(args,'e07_g2_study',None) is None:
                active = tuple(saved['studies'])
            require(saved['profile']==args.profile and tuple(saved['studies'])==active, 'G2 run selection changed')
            cpu = saved['cpu']
            acceptance = saved.get('acceptance_policy')
        else:
            require(create and not (args.resume or args.skip_existing), 'missing G2 registration')
            cpu = selected_cpu()
            acceptance = ACCEPTANCE_POLICY
            write(header,dict(profile=args.profile,studies=active,cpu=cpu,acceptance_policy=acceptance))
        result = perform(directory,active,args.profile,cpu,args.action,acceptance_policy=acceptance)
        if args.action != 'prepare':
            write(directory/'summary.json',result)
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return int(result['status'] not in ('PASS','PREPARED'))
