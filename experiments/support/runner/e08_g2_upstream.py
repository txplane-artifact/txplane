"""Admit current G2 object studies to R08 without resampling or rewriting raw.

The frozen plans retain their original absolute paths. Only file lookup is
relocated; launch commands, requests, artifacts and oracle identities stay bound.
Legacy transport matrices keep their own verifier in e08_representatives.
"""
import hashlib
from pathlib import Path
import shutil

from build_storage import verify_provenance
from e05_experiment import read, require
from e07_g2_causal import collect, sha
from e07_g2_isolated_build import feature_set, input_names
from e07_g2_object_scale import fixture_workload
from e07_g2_scale_main import STUDIES, kinds


def freeze_workspace(root, workspace, files):
    """Freeze E08's generated G2 source links before collecting observations.

    Imported G2 evidence already omits this workspace. Keep this operation
    local to fresh E08 fixtures; neither source files nor sampled bytes change.
    """
    root, workspace = Path(root).resolve(), Path(workspace).absolute()
    require(workspace.is_dir() and workspace.resolve() == workspace,
            'R08 G2 workspace missing or redirected: ' + str(workspace))
    copies = []
    for path in sorted(workspace.rglob('*')):
        if not path.is_symlink():
            continue
        try:
            target = path.resolve(strict=True)
        except (OSError, RuntimeError) as error:
            raise ValueError('R08 G2 unresolved source link: ' + str(path)) from error
        require(target.is_file() and target.is_relative_to(root),
                f'R08 G2 source link escapes checkout or is not a file: {path} -> {target}')
        data = target.read_bytes()
        require(files.get(target.relative_to(root).as_posix()) == hashlib.sha256(data).hexdigest(),
                f'R08 G2 source link is unrecorded or changed: {path} -> {target}')
        copies.append((path, data, target.stat().st_mode & 0o777))
    # Validate every link before replacing any, preserving a failed fixture.
    for path, data, mode in copies:
        path.unlink()
        path.write_bytes(data)
        path.chmod(mode)


def study_root(directory):
    directory = Path(directory).resolve()
    for root in (directory, directory / 'batch'):
        if (root / 'g2-studies.json').exists() or any((root / s).exists() for s in STUDIES):
            return root
    return None


def source(directory):
    root = study_root(directory)
    require(root is not None, 'R08 requires the G2 object-study root or its R06 batch')
    records = [verify_provenance(root / s / 'fixture/source') for s in STUDIES]
    require(records[0]['files'] == records[1]['files'], 'G2 studies have different source inputs')
    return records[0]


def host_inputs(source, build, *, root=None):
    """Reconstruct included Rust/data inputs from matching source witnesses.

    Early compiler-policy records used the already expanded inputs as the
    baseline and consequently recorded an empty included list. Preserve those
    records, but independently recover their dependency closure. An absent or
    different source witness cannot supply an applicability verdict.
    """
    from compile_policy import included
    from build_storage import source_layout
    if root is None:
        from e07_g2_isolated_build import ROOT
        root = ROOT
    root = Path(root).resolve()
    files = source['files']
    legacy = 'compiler_input_policy' not in build
    names = input_names(files, legacy=legacy, included=included(build))
    if not legacy:
        def witnesses(selected):
            needed = {n for n in selected if n.endswith('.rs')}
            needed.update(n for n in files if Path(n).name == 'Cargo.toml')
            for name in needed:
                require((root/name).is_file() and sha(root/name) == files[name],
                        'G2 compiler dependency source witness differs: '+name)
            layout = source_layout(root, needed)
            require(layout == {n:source['layout'][n] for n in needed},
                    'G2 compiler dependency source layout differs')
        witnesses(names)
        names = input_names(files, root=root, included=included(build))
        witnesses(names)
    return {name:files[name] for name in names}


class Evidence:
    def __init__(self, directory, expected_source):
        self.root = study_root(directory)
        require(self.root is not None, 'missing G2 object studies')
        self.source = source(self.root)
        from source_applicability import require_applicable
        self.applicability=require_applicable(self.source,expected_source,'e07-G2-evidence')
        # This is a frozen plan locator, never a directory to read on this host.
        first = read(self.root / 'write-locality/plans/bundle.json')['plans']['rw-count']['path']
        path = Path(first)
        require(path.is_absolute() and path.parts[-3:] == ('write-locality','plans','rw-count.json'),
                'invalid G2 plan origin')
        self.origin = path.parents[2]
        self.files = set()

    def local(self, path):
        path = Path(path)
        require(path.is_absolute() and '..' not in path.parts and path.is_relative_to(self.origin),
                'G2 evidence references a file outside its registered run')
        target = self.root / path.relative_to(self.origin)
        require(target.resolve().is_relative_to(self.root) and target.is_file(), 'missing G2 evidence: '+str(target))
        self.files.add(target.relative_to(self.root))
        return target

    def file(self, relative):
        return self.local(self.origin / relative)

    def checked(self, record, relative=None):
        if relative is not None:
            require(record['path'] == str(self.origin / relative), 'G2 registered locator changed')
        path = self.local(record['path'])
        require(sha(path) == record['sha256'], 'G2 evidence checksum differs: '+str(path))
        return path

    def inspect(self):
        """Bind both studies, all arms and compiled artifacts; do not trust PASS files."""
        profiles = set()
        schedules = {}
        for study, (_, workload) in STUDIES.items():
            base = Path(study)
            for n in ('source.json','source.patch'):
                self.file(base / 'fixture/source' / n)
            manifest_path = self.file(base / 'fixture/manifest.json')
            fixture = read(manifest_path)
            require(fixture['source_sha256'] == sha(self.file(base / 'fixture/source/source.json'))
                    and fixture_workload(fixture) == workload, 'G2 fixture source/workload differs')
            require(set(fixture['artifacts']) == {'guest.bpa','kernel.elf','ipc_a.so','ipc_b.so'},
                    'G2 fixture artifacts incomplete')
            for name, checksum in fixture['artifacts'].items():
                require(sha(self.file(base / 'fixture' / name)) == checksum, 'G2 guest artifact changed')
            bundle = read(self.file(base / 'plans/bundle.json'))
            schema = 'txplane.g2.write-locality.v2' if study == 'write-locality' else 'txplane.g2.scale-light-bundle.v2'
            require(bundle['schema'] == schema and bundle['workload'] == workload
                    and bundle['profile'] in ('quick','paper','equivalence') and tuple(bundle['order']) == kinds(study)
                    and set(bundle['plans']) == set(kinds(study)), 'G2 registered study/arm population differs')
            require(read(self.file(base / 'batch/bundle.json')) == bundle, 'G2 sampled bundle changed')
            profiles.add(bundle['profile'])
            schedules[study] = {}
            for name in kinds(study):
                semantic, probe = name.split('-')
                spec = read(self.checked(bundle['plans'][name], base / 'plans' / (name+'.json')))
                arm = base / 'batch' / name
                require(read(self.file(arm / 'spec.json')) == spec, 'G2 raw schedule differs from its plan')
                require(spec['schema'] == 'txplane.g2.causal-schedule.v1' and spec['workload'] == workload
                        and spec['semantic'] == semantic and spec['guest_features'] == fixture['guest_features']
                        and spec['profile'] == ('check' if probe == 'count' else bundle['profile']),
                        'G2 arm workload/profile differs')
                self.checked(spec['fixture_manifest'], base / 'fixture/manifest.json')
                for key, filename in (('bpa','guest.bpa'),('kernel','kernel.elf')):
                    self.checked(spec['fixture'][key], base / 'fixture' / filename)
                layout = Path('host') / (name+'-layout')
                core = Path('host') / (name+'-core')
                placed = read(self.file(layout / 'plan.json'))
                require(placed['build'] == str(self.origin / core), 'G2 core binding differs')
                build = read(self.file(core / 'plan.json'))
                expected_inputs = host_inputs(self.source, build)
                backend = 'cow' if semantic == 'rw' else 'plain'
                require(build['inputs'] == expected_inputs and build['backend'] == backend
                        and build['probe'] == probe and build['fat_lto'] and not build['phase_timing']
                        and build['features'] == feature_set(backend, probe, object_source=True),
                        'G2 host build/source/probe differs')
                require(len(spec['audits']) == 1, 'G2 static audit missing or duplicated')
                audit = read(self.checked(spec['audits'][0], layout / 'audit.json'))
                modes = ('copy','cow','handoff') if semantic == 'rw' else ('copy','share')
                require(audit['status'] == 'PASS' and set(spec['binaries']) == set(modes),
                        'G2 transport/static layout coverage differs')
                for mode, binary in spec['binaries'].items():
                    self.checked(binary, layout / mode / 'driver')
                    require(audit['variants'][mode]['sha256'] == binary['sha256']
                            and binary['expected_probe'] == probe and not binary['phase_timing'],
                            'G2 binary differs from its static audit/probe')
                oracle = read(self.file(arm / 'oracle-manifest.json'))
                require({'e07_g2_causal.py','e07_g2_object_scale.py','e07_g2_locality.py'} <= oracle.keys(),
                        'G2 frozen oracle incomplete')
                for filename, checksum in oracle.items():
                    require(Path(filename).name == filename and checksum == self.source['files'].get(
                        'experiments/support/runner/'+filename), 'G2 oracle/source differs')
                    require(sha(self.file(arm / 'recorded-runner' / filename)) == checksum, 'G2 frozen oracle changed')
                require(sha(self.file(arm / 'runner.py')) == oracle['e07_g2_causal.py'], 'G2 collector changed')
                intra = arm / 'intra' / 'E07-G2'
                if (self.root / intra).exists():
                    from intra_execution import read_plan
                    self.file(intra / 'plan.json')
                    self.file(intra / 'execution.json')
                    require(read_plan(self.root / arm, 'E07-G2') is not None,
                            'G2 intra execution evidence incomplete')
                    for path in sorted((self.root / intra).rglob('*')):
                        if path.is_file():
                            self.file(path.relative_to(self.root))
                raw = self.root / arm / 'raw'
                require({p.name for p in raw.iterdir()} == {j['id'] for j in spec['jobs']}, 'G2 raw sequences incomplete')
                for job in spec['jobs']:
                    record = read(self.file(arm / 'raw' / job['id'] / 'record.json'))
                    require(set(record['files']) == {'request.json','result.json.gz','attempt.json',
                            'verification.json','stdout.log','stderr.log'}, 'G2 raw record incomplete')
                    for filename in record['files']:
                        self.file(arm / 'raw' / job['id'] / filename)
                schedules[study][name] = spec
        require(len(profiles) == 1, 'G2 studies have different sampling profiles')
        if (self.root / 'g2-studies.json').is_file():
            header = read(self.file(Path('g2-studies.json')))
            require(tuple(header['studies']) == tuple(STUDIES) and header['profile'] in profiles,
                    'G2 run does not register both studies')
        return schedules


def archive(directory, destination, expected_source):
    """Copy evidence/artifacts once; omit compiler caches and derived charts/tables."""
    evidence = Evidence(directory, expected_source)
    evidence.inspect()
    destination = Path(destination)
    require(not destination.exists(), 'preserve the existing G2 evidence')
    for relative in sorted(evidence.files):
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(evidence.root / relative, target)


def verify(directory, expected_source):
    evidence = Evidence(directory, expected_source)
    schedules = evidence.inspect()
    studies = {}
    for study, arms in schedules.items():
        results = {}
        for name in arms:
            relative = Path(study) / 'batch' / name
            results[name] = collect(evidence.root / relative, original_directory=evidence.origin / relative,
                                    source_files=evidence.source['files'], persist=False)
        for semantic in ('rw',) if study == 'write-locality' else ('rw','ro'):
            counted = results[semantic+'-count']['representative_fingerprints']
            timed = results[semantic+'-off']['representative_fingerprints']
            require(all(timed.get(k) == v for k,v in counted.items()), 'G2 count/off business or recovery differs')
        studies[study] = {name:dict(status=r['status'], sequences=r['sequences'],
            semantic_comparisons=r['semantic_comparisons']) for name,r in results.items()}
    return dict(status='PASS', format='object-studies-v2', studies=studies,
                sequences=sum(a['sequences'] for s in studies.values() for a in s.values()),
                backend='software-mmu', probes=['off','count'], trace='NOT_VERIFIED',
                host_mmu='NOT_VERIFIED', performance_ordering_required=False,
                scope='Both registered G2 studies: full object bytes, receipts, transport accounting, rejection and recovery; count/off equivalence')
