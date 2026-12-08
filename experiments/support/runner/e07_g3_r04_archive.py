"""Restore and replay one complete R04 batch, then seal its delivery evidence.

This copies frozen runtime artifacts; it never recompiles them or measures a
new performance matrix. The original plan, statistics, samples and release
index remain unchanged. The new package contains its own source checkout and
a single-entry R00 index. Durable retrieval is verified by the originating release.
"""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import shutil
import sys

from build_storage import source_identity, source_layout, verify_provenance
from e05_comp import command, write
from e07_security import ROOT, sha
from real_evidence import require
import e07_g3_r04_admission as admission
import e07_g3_sampling as sampling
import release_index

CASE = 'E07-SEMANTIC-PLACEMENT-SEC'
LAYOUT_SCHEMA = 'txplane.e07.g3-r04-archive-layout.v1'
GUEST_INPUTS = {'mixed': ('workspace-plain/guest.rs', 'workspace-static/guest.rs'),
                'nr': ('workspace-plain/guest.rs', 'workspace-static/guest.rs'),
                'gs': ('workspace/guest.rs',)}


def read(path):
    return json.loads(Path(path).read_text())


def relative_to(path, root):
    path, root = Path(path).resolve(), Path(root).resolve()
    require(path.is_relative_to(root), 'archive input is outside its repository/package: ' + str(path))
    return path.relative_to(root).as_posix()


def copy_file(source, destination, digest=None):
    """No symbolic links or replacement of a different existing byte stream."""
    source, destination = Path(source), Path(destination)
    require(source.is_file() and not source.is_symlink(), 'not an ordinary evidence file: ' + str(source))
    expected = digest or sha(source)
    require(sha(source) == expected, 'source evidence changed: ' + str(source))
    if destination.exists():
        require(destination.is_file() and not destination.is_symlink() and sha(destination) == expected,
                'archive destination conflicts: ' + str(destination))
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    require(sha(source) == sha(destination) == expected, 'evidence changed while copying')
    return destination


def copy_tree(source, destination):
    source, destination = Path(source).resolve(), Path(destination)
    require(source.is_dir() and not destination.exists(), 'invalid copied tree destination')
    destination.mkdir(parents=True)
    for path in sorted(source.rglob('*')):
        require(not path.is_symlink(), 'symbolic link in sampled evidence: ' + str(path))
        target = destination / path.relative_to(source)
        if path.is_dir():
            target.mkdir(exist_ok=True)
        else:
            copy_file(path, target)
    return destination


def copy_build(source, destination, family):
    """Copy runtime files and generated descriptors, never target/cache trees."""
    source, destination = Path(source).resolve(), Path(destination)
    manifest = read(source / 'resolved.json')
    require(family in GUEST_INPUTS and manifest.get('compiled_probe') == 'off',
            'archive requires the three measured probe-off builds')
    destination.mkdir(parents=True, exist_ok=False)
    for name, digest in manifest['files'].items():
        path = admission.safe_path(source, name)
        copy_file(path, destination / name, digest)
    copy_file(source / 'resolved.json', destination / 'resolved.json')
    profile = read(source / 'compile-profile.json')
    for name, digest in profile['files'].items():
        copy_file(admission.safe_path(source, name), destination / name, digest)
    for name in GUEST_INPUTS[family]:
        copy_file(admission.safe_path(source, name), destination / name)
    # Preserve the original provenance, including dirty/base+patch identity.
    require(verify_provenance(destination) == verify_provenance(source), 'copied source provenance differs')
    return destination


def restore_checkout(source_repo, checkout, build, output):
    source_repo, checkout, build, output = map(lambda p: Path(p).resolve(),
                                              (source_repo, checkout, build, output))
    source = verify_provenance(build)
    require(not checkout.exists(), 'fresh checkout destination already exists')
    # No --shared/alternates: the resulting checkout must not depend on the
    # original repository's object database after this command completes.
    command(['git', 'clone', '--no-hardlinks', '--no-checkout', '--no-tags', source_repo, checkout], source_repo, output)
    command(['git', '-C', checkout, 'checkout', '--detach', source['base_commit']], checkout, output)
    require(not (checkout / '.git/objects/info/alternates').exists(), 'clone depends on another object database')
    if (build / 'source.patch').stat().st_size:
        command(['git', 'apply', '--check', build / 'source.patch'], checkout, output)
        command(['git', 'apply', build / 'source.patch'], checkout, output)
    require(source_identity(checkout) == source['files'], 'restored source bytes differ')
    require(source_layout(checkout) == source['layout'], 'restored source modes/links differ')
    return source


def selected_entry(root, release_id, run_id, samples, statistics_schema):
    release_index.verify(root, release_id, require_complete=True)
    index = release_index.read(release_index.index_path(root, release_id))
    entries = [entry for entry in index['entries'] if entry['experiment_id'] == 'E07'
               and entry['case_id'] == CASE and entry['profile'] == 'paper'
               and entry['run_id'] == run_id]
    require(len(entries) == 1, 'register this R04 paper batch in R00 before archiving it')
    entry = entries[0]
    require((Path(root) / entry['run_dir']).resolve() == Path(samples).resolve(),
            'release run directory is not the sampled batch')
    require(entry['statistics_version'] == statistics_schema,
            'release entry differs from the replayed statistics protocol')
    return entry


def register_closeout(root, release_id, final_release_id, run_id, samples):
    """Index the verified final decision separately from the immutable pre-archive entry."""
    root, samples = Path(root).resolve(), Path(samples).resolve()
    require(final_release_id and final_release_id != release_id, 'select a different release ID for the R04 closeout')
    statistics, cells, plan, frozen = sampling.replay(samples)
    acceptance, identity = sampling.load_closeout(samples, plan, frozen, statistics, cells)
    require(acceptance and acceptance.get('formal_timing_eligible') is True and acceptance.get('status') == 'PASS',
            'R04 formal registration requires the verified closeout')
    entry = deepcopy(selected_entry(root, release_id, run_id, samples, statistics['schema']))
    build = Path(plan['config']['builds']['mixed'])
    source = verify_provenance(build)
    require(source['dirty'] is False and (build/'source.patch').read_bytes() == b'' and
            entry['source'] == dict(commit=source['base_commit'], dirty=False), 'R04 closeout requires the same clean source')
    for role, path, digest in (('acceptance', samples/'acceptance.json', identity['sha256']),
                               ('statistics', samples/'statistics.json', sha(samples/'statistics.json'))):
        reference = dict(path=relative_to(path, root), sha256=digest)
        evidence = entry['evidence'][role]
        require(evidence['state'] == 'recorded', 'missing R04 source release evidence: ' + role)
        if reference not in evidence['files']:
            evidence['files'].append(reference)
    entry['local_acceptance'] = dict(status='pass', scope='R04 verified sampled matrix, clean strict, calibration and relocated reproduction')
    entry['external_gates'] = [g for g in entry['external_gates'] if g['id'] not in ('clean-PAPER_BASE', 'formal-sampling')]
    release_index.init(root, final_release_id, paper_base=source['base_commit'])
    return release_index.add(root, final_release_id, entry)


def copy_entry(root, checkout, release_id, entry):
    """Keep the exact entry and its bytes, in an independent one-entry index."""
    root, checkout = Path(root).resolve(), Path(checkout).resolve()
    paths = set()
    for role in entry['evidence'].values():
        if role['state'] == 'recorded':
            for item in role['files']:
                destination = copy_file(release_index.contained(root, item['path']),
                                        checkout / item['path'], item['sha256'])
                paths.add(destination)
    raw = entry['raw']
    require(raw['state'] == 'recorded', 'release has no original raw inventory')
    for name, digest in raw['files'].items():
        relative = str(Path(raw['path']) / name)
        destination = copy_file(release_index.contained(root, relative), checkout / relative, digest)
        paths.add(destination)
    release_index.init(checkout, release_id)
    release_index.add(checkout, release_id, deepcopy(entry))
    release_index.verify(checkout, release_id, require_complete=True)
    paths.add(release_index.index_path(checkout, release_id))
    return paths


def sealed_files(output, directories, files=()):
    """Seal bounded evidence, not .git/cache contents or source symlinks.

    The checkout's full source bytes and link modes have their own independent
    provenance oracle. Runtime/trace/index files must be ordinary sealed files.
    """
    output = Path(output).resolve()
    paths = set(map(Path, files))
    for directory in directories:
        for path in Path(directory).rglob('*'):
            require(not path.is_symlink(), 'symbolic link in archival runtime evidence')
            if path.is_file():
                paths.add(path)
    return {relative_to(path, output): sha(path) for path in sorted(paths)}


def relocated_replay(output, cpu=None):
    """Worker launched from the restored checkout; no original build reads."""
    output = Path(output).resolve()
    layout = read(output / 'relocation.json')
    require(layout.get('schema') == LAYOUT_SCHEMA, 'wrong archive layout')
    checkout = admission.safe_path(output, layout['checkout'])
    require(ROOT.resolve() == checkout.resolve(), 'run relocated replay using the restored checkout script')
    builds = {key: admission.safe_path(output, name) for key, name in layout['builds'].items()}
    require(set(builds) == {'nr', 'gs', 'mixed'}, 'missing relocated real/mixed build')
    source = verify_provenance(builds['mixed'])
    require(source_identity(checkout) == source['files'] and source_layout(checkout) == source['layout'],
            'relocated source identity differs')
    timed = admission.safe_path(output, layout['timed'])
    plan = read(timed / 'plan.json')
    sampling.validate_plan_protocol(plan)
    require(sampling.protocol_version(plan['config']) == 4 and
            plan['config'].get('mode', 'four-positions') == 'four-positions', 'not a complete R04 main batch')
    require(plan['runner_sha256'] == sha(Path(sampling.__file__)), 'restored sampler differs from sampling source')
    config = deepcopy(plan['config'])
    config['builds'] = {key: str(path) for key, path in builds.items()}
    cells = []
    for scenario in sampling.timing_scenarios(config):
        for block in range(12):
            assigned = sampling.assigned_plan(plan, scenario.id, block)
            for placement in sampling.positions(config, block):
                directory = timed / scenario.id / f'{block:02}' / placement
                sampling.verify_host_cell(directory, assigned)
                actual_build = sampling.build_for(config, scenario)
                original_build = sampling.build_for(plan['config'], scenario)
                expected = sampling.request_for(actual_build, scenario, placement, block, config)
                admission.compare_request(read(directory / 'request.json'), expected)
                # Read the copied sealed driver and process files, while
                # checking the original invocation paths retained in commands.
                # This is the same completion/CPU contract as verify_plan_cell.
                result = sampling.verify_cell(directory, scenario, placement, config=config, process=dict(
                    driver=sampling.driver_for(actual_build, scenario, placement),
                    original_driver=sampling.driver_for(original_build, scenario, placement),
                    original_directory=Path(plan['sampling_directory']) / scenario.id / f'{block:02}' / placement,
                    expected_cpu=assigned['cpu']))
                result['block'] = block
                cells.append(result)
    statistics = sampling.summarize(cells, config)
    binding = sampling.batch_binding(timed, plan, statistics, cells)
    require(binding == read(output / 'batch-binding.json'), 'relocated batch identity or numerical replay differs')
    # Execute copied runtime binaries using this checkout's request/oracle code.
    from e07_g3_mixed import cell
    for placement in sampling.PLACEMENTS:
        cell(builds['mixed'], output / 'smoke' / placement, placement,
             dict(S=1024, R=1, N=4), 0,
             [('sample', None), ('negative', 3), ('recovery', None)], cpu=cpu)
    report = dict(schema='txplane.e07.g3-r04-relocated-replay.v1', status='PASS',
                  plan_sha256=binding['plan_sha256'], raw_inventory_sha256=binding['raw_inventory_sha256'],
                  numerical_statistics_sha256=binding['numerical_statistics_sha256'],
                  cells=len(cells), live_smoke_transactions=12, source_files=len(source['files']),
                  scope='Copied runtime artifacts; offline whole-matrix replay and fresh-checkout four-placement live smoke. No recompilation or new performance claim.')
    write(output / 'relocated-replay.json', report)
    return report


def create(samples, output, release_root, release_id, run_id, source_repo=ROOT, cpu=None):
    samples, output, release_root, source_repo = map(lambda p: Path(p).resolve(),
                                                    (samples, output, release_root, source_repo))
    require(not output.exists() and not output.is_relative_to(samples), 'archive output must be new and outside sampled data')
    statistics, cells, plan, frozen = sampling.replay(samples)
    require(sampling.protocol_version(plan['config']) == 4 and
            statistics['schema'] == 'txplane.e07.g3-x5-statistics.v4',
            'current R04 archive requires protocol 4 samples and statistics')
    require(sampling.read_saved_result(samples / 'statistics.json') == json.loads(json.dumps(statistics)), 'stored statistics do not replay')
    binding = sampling.batch_binding(samples, plan, statistics, cells)
    entry = selected_entry(release_root, release_id, run_id, samples, statistics['schema'])
    builds = {key: Path(value).resolve() for key, value in plan['config']['builds'].items()}
    require(set(builds) == {'nr', 'gs', 'mixed'}, 'R04 archive requires three measured build families')
    sources = {family: verify_provenance(build) for family, build in builds.items()}
    source = sources['mixed']
    require(all(value == source for value in sources.values()), 'build source provenance differs')
    require(entry['source'] == dict(commit=source['base_commit'], dirty=source['dirty']), 'release source identity differs')
    original_manifest = {family: sha(build / 'resolved.json') for family, build in builds.items()}
    output.mkdir(parents=True)
    write(output / 'batch-binding.json', binding)
    checkout = output / 'checkout'
    restore_checkout(source_repo, checkout, builds['mixed'], output)
    copied_builds = {}
    for family, build in builds.items():
        relative = relative_to(build, release_root)
        require(relative.startswith('experiments/results/'), 'runtime build must be in the unified results tree')
        copied_builds[family] = copy_build(build, checkout / relative, family)
    timed = copy_tree(samples, checkout / entry['run_dir'])
    copied_entry_files = copy_entry(release_root, checkout, release_id, entry)
    layout = dict(schema=LAYOUT_SCHEMA, checkout='checkout',
                  builds={key: relative_to(path, output) for key, path in copied_builds.items()},
                  timed=relative_to(timed, output))
    write(output / 'relocation.json', layout)
    runner = checkout / 'experiments/support/runner/e07_g3_r04_archive.py'
    argv = [sys.executable, '-B', runner, 'verify-relocated', '--output', output]
    if cpu is not None:
        argv += ['--cpu', str(cpu)]
    command(argv, checkout, output, timeout=7200)
    require(read(output / 'relocated-replay.json').get('status') == 'PASS', 'relocated worker did not complete')
    evidence = dict(schema=admission.EVIDENCE_SCHEMA, kind='archive-reproduction',
        builds=frozen['builds'], checkout='checkout', relocated_builds=layout['builds'],
        timed=layout['timed'], smoke='smoke', release_root=str(checkout), release_id=release_id,
        run_id=run_id, scope='Runtime artifact relocation and replay, not a fresh compilation.',
        files=sealed_files(output, [*copied_builds.values(), timed, output / 'smoke'],
            files=copied_entry_files | {output / 'batch-binding.json', output / 'relocation.json',
                                       output / 'relocated-replay.json', output / 'commands.json',
                                       *output.glob('command-*.log')}))
    write(output / 'evidence.json', evidence)
    reference = admission.reference(output / 'evidence.json')
    root, sealed = admission.load_evidence(reference, 'archive-reproduction', frozen['builds'])
    verified = admission.verify_archive(root, sealed, plan['config'], binding)
    # Source data must still be precisely the batch we started with.
    require(sampling.batch_binding(samples, plan, statistics, cells) == binding and
            sampling.read_saved_result(samples / 'statistics.json') == json.loads(json.dumps(statistics)) and
            all(sha(build / 'resolved.json') == original_manifest[family] for family, build in builds.items()),
            'original evidence changed during archive creation')
    delivery = dict(schema='txplane.e07.g3-r04-delivery-input.v1', batch_binding=binding,
                    evidence={'archive-reproduction': reference})
    write(output / 'delivery-archive.json', delivery)
    result = dict(schema='txplane.e07.g3-r04-archive-result.v1', status='PASS',
        archive_reference=reference, delivery_input=admission.reference(output / 'delivery-archive.json'),
        archive_verification=verified, formal_timing_eligible=False,
        remaining_delivery_evidence=['clean-regression', 'same-mechanism-calibration'],
        qualification='Archive gate only; combine the separate verified delivery references before closeout. Durable retrieval is tracked separately in the originating release index.')
    write(output / 'verification.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('create', 'verify-relocated', 'register-closeout'))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--samples', type=Path)
    parser.add_argument('--release-root', type=Path, default=ROOT)
    parser.add_argument('--source-repo', type=Path, default=ROOT)
    parser.add_argument('--release-id', default='opt012')
    parser.add_argument('--final-release-id', help='R00 release for the independently verified closeout')
    parser.add_argument('--run-id')
    parser.add_argument('--cpu', type=int)
    args = parser.parse_args()
    if args.action == 'register-closeout':
        require(args.samples and args.run_id and args.final_release_id,
                'register-closeout requires --samples, --run-id and --final-release-id')
        result = register_closeout(args.release_root, args.release_id, args.final_release_id, args.run_id, args.samples)
    elif args.action == 'verify-relocated':
        require(args.output is not None, 'verify-relocated requires --output')
        result = relocated_replay(args.output, args.cpu)
    else:
        require(args.samples is not None and args.output is not None and args.run_id,
                'create requires --samples, --output and --run-id')
        from performance_host import exclusive, selected_cpu
        if args.cpu is None:
            args.cpu = selected_cpu()
        with exclusive():
            result = create(args.samples, args.output, args.release_root, args.release_id,
                            args.run_id, args.source_repo, args.cpu)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
