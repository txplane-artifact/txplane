"""Bind late E03 engineering evidence without changing the registered measurement."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import release_index as index


CASE = 'E03-DOMAIN'
SCHEMA = 'txplane.r07.engineering-closeout.v1'
REUSE_SCHEMA = 'txplane.r07.engineering-closeout.v2'
LEGACY_VALIDATOR_FILES = ('domain_acceptance.py', 'acceptance_reuse.py', 'control_strict.py')
SCOPED_VALIDATOR_FILES = (*LEGACY_VALIDATOR_FILES, 'source_applicability.py', 'compile_policy.py')
STRICT_VALIDATOR_FILES = (*SCOPED_VALIDATOR_FILES, 'strict_artifacts.py')
# Current validation imports both helpers. Seal them from the assessed source
# instead of resolving a different version from the immutable measured build.
VALIDATOR_FILES = (*STRICT_VALIDATOR_FILES, 'build_storage.py', 'workspace_paths.py')
QUALITY_FIELDS = {'engineering_validation', 'engineering_pending', 'engineering_complete', 'e03_complete', 'e03_pending'}


def lookup(root, release, run_id):
    path = index.index_path(root, release)
    index.require(path.is_file() and not path.is_symlink(), 'registered R00 index is absent or linked')
    document = index.read(path)
    index.check_index(root, release, document, verify_bytes=False)
    identity = f'E03/{CASE}/paper/{run_id}'
    rows = [e for e in document['entries'] if e['case_id'] == CASE and e['profile'] == 'paper' and e['run_id'] == run_id]
    index.require(len(rows) == 1 and identity in document['entry_sha256'], 'E03 paper run is absent from this release')
    return rows[0], document['entry_sha256'][identity], document['paper_base']


def parent_measurement(root, entry, base, *, allow_validation=False):
    index.require(entry['origin'] == 'current' and entry['source'] == {'commit':base, 'dirty':False}
                  and entry['local_acceptance']['status'] == 'pass', 'parent must be a clean locally verified PAPER_BASE run')
    path = index.contained(root, entry['run_dir'])
    native = {'source.json', 'source.patch', 'build/build.json', 'measurement/run.json', 'completion.json'}
    index.require(entry['raw']['path'] == entry['run_dir'] and native <= entry['raw']['files'].keys(),
                  'original complete R07 inventory is required')
    source = index.read(path/'source.json')
    build = index.read(path/'build/build.json')
    measurement = index.read(path/'measurement/run.json')
    index.require(source['base_commit'] == build['source_commit'] == base
                  and source['dirty'] is False and build['source_dirty'] is False
                  and (path/'source.patch').read_bytes() == b'' and measurement['profile'] == 'paper'
                  and measurement['build_sha256'] == entry['raw']['files']['build/build.json'],
                  'frozen measurement does not bind the original clean build and PAPER_BASE')
    record = index.read(path / 'completion.json')
    report = record['result']['measurement']
    index.require(record['group'] == 'E03' and record['action'] == 'all' and record['status'] == 'COMPLETED'
                  and record['formal_sampling'] is True and record['functional_verified'] is True
                  and report['profile'] == 'paper' and report['matrix_complete'] is True and not report['failures']
                  and report['stopping']['action'] == 'stop-valid', 'complete original paper measurement with stop-valid required')
    index.require('pilot' in record['result'] and (allow_validation or not (path / 'measurement/validation').exists()),
                  'expected an original paper run still awaiting its engineering proof')
    return path, report


def finish_record(old, new):
    index.require(new['engineering_complete'] is True and new['engineering_validation']['status'] == 'validated',
                  'independent engineering evidence did not qualify')
    index.require({k:v for k,v in old.items() if k not in QUALITY_FIELDS}
                  == {k:v for k,v in new.items() if k not in QUALITY_FIELDS},
                  'independent replay changed measurement, statistics or original scope')
    return dict(schema=SCHEMA, group='E03', action='all', status='COMPLETED',
                formal_sampling=True, functional_verified=True, result=dict(measurement=new))


# The isolated interpreter imports the sealed oracle from the build, including
# its policy and workload definitions after relocation. It never invokes the runner.
WORKER = """
import inspect, json, sys
from pathlib import Path
run, build, output = map(Path, sys.argv[1:4])
sys.path.insert(0, str(build/'inputs/experiments/support/runner'))
reuse = None
if sys.argv[-2:-1] == ['--validator']:
    validator = Path(sys.argv[-1])
    del sys.argv[-2:]
    sys.path.insert(0, str(validator))
    reuse = json.loads((validator/'reuse.json').read_text())
if len(sys.argv) == 7:
    from domain_acceptance import capture
    strict, source, evidence = map(Path, sys.argv[4:])
    data = json.loads(evidence.read_text())
    if 'return_summary' in inspect.signature(capture).parameters:
        options = {'reuse': reuse} if reuse is not None else {}
        summary = capture(run, build, strict, data['tests'], data['replay'], source_dir=source, return_summary=True, **options)
    else:
        if (strict/'source').resolve() != source.resolve():
            raise ValueError('this archived validator requires its original strict/source checkout')
        capture(run, build, strict, data['tests'], data['replay'])
        from domain_experiment import collect
        summary = collect(run)
else:
    from domain_experiment import collect
    summary = collect(run)
output.write_text(json.dumps(summary, allow_nan=False))
"""


def seal_validator(parent, out, source):
    """Keep the measured oracle/build immutable; replace only engineering code."""
    from acceptance_reuse import create, verify
    proof = create(parent / 'build', source, scope='E03')
    verify(proof)
    target = out / 'validator'
    target.mkdir()
    for name in VALIDATOR_FILES:
        relative = 'experiments/support/runner/' + name
        path = Path(source) / relative
        index.require(index.sha(path) == proof['validation']['files'].get(relative), 'validator source differs from assessment')
        shutil.copy2(path, target / name)
    index.require(index.sha(target / 'acceptance_reuse.py') == proof['policy_sha256'], 'use the validation checkout reuse policy')
    index.write(target / 'reuse.json', proof)
    manifest = {name: index.sha(target / name) for name in (*VALIDATOR_FILES, 'reuse.json')}
    index.write(out / 'validator.json', dict(schema=REUSE_SCHEMA, files=manifest))
    check_validator(parent, out)
    return proof


def check_validator(parent, out):
    target = out / 'validator'
    record = index.read(out / 'validator.json')
    files = set(record['files']) - {'reuse.json'}
    index.require(record['schema'] == REUSE_SCHEMA
                  and files in (set(LEGACY_VALIDATOR_FILES), set(SCOPED_VALIDATOR_FILES),
                                set(STRICT_VALIDATOR_FILES), set(VALIDATOR_FILES))
                  and 'reuse.json' in record['files']
                  and {p.name for p in target.iterdir()} == set(record['files']), 'unexpected validator closure')
    for name, checksum in record['files'].items():
        path = target / name
        index.require(path.is_file() and not path.is_symlink() and index.sha(path) == checksum, 'retained validator changed')
    proof = index.read(target / 'reuse.json')
    original = index.read(parent / 'build/source.json')
    index.require(proof['original'] == {k: original[k] for k in ('base_commit', 'files', 'layout', 'dirty')},
                  'validator proof names another measured source')
    index.require(proof['policy_sha256'] == record['files']['acceptance_reuse.py'], 'retained reuse policy differs')
    for name in files:
        index.require(record['files'][name] == proof['validation']['files']['experiments/support/runner/' + name],
                      'validator is not from its recorded validation source')
    return proof


def replay(parent, out, *, scratch, inputs=()):
    paths = [str(Path(i).resolve(strict=True)) for i in inputs]
    scratch = Path(scratch or tempfile.gettempdir()).resolve(strict=True)
    index.require(not scratch.is_relative_to(parent) and not scratch.is_relative_to(out),
                  'scratch must be outside both immutable run directories')
    validator = out / 'validator'
    extra = []
    if validator.exists():
        check_validator(parent, out)
        extra = ['--validator', str(validator)]
    with tempfile.TemporaryDirectory(prefix='r07-closeout-', dir=scratch) as temp:
        work = Path(temp)
        run = work / 'measurement'
        # GNU cp uses a private copy on filesystems without reflinks. No mutable
        # plot, validation file or original measurement inode is shared.
        subprocess.run(['cp', '--archive', '--reflink=auto', '--', str(parent/'measurement'), str(run)], check=True)
        (work/'build').symlink_to(parent/'build', target_is_directory=True)
        if validator.exists() and (run/'validation').exists():
            shutil.rmtree(run/'validation')
        if not inputs:
            shutil.copytree(out/'validation', run/'validation')
        output = work/'summary.json'
        subprocess.run([sys.executable, '-IB', '-c', WORKER, str(run), str(parent/'build'), str(output),
                        *paths, *extra], check=True)
        if inputs:
            shutil.copytree(run/'validation', out/'validation')
        return index.read(output)


def register(root, release, parent, out, completion=None):
    from r07 import publication_gates
    entry = deepcopy(parent)
    entry.update(run_id=out.name, run_dir=out.relative_to(root).as_posix())
    entry['raw'] = index.inventory(root, entry['run_dir'])
    for name in ('closeout.json', 'completion.json' if completion else 'failure.json'):
        path = out/name
        entry['evidence']['acceptance']['files'].append(dict(path=path.relative_to(root).as_posix(), sha256=index.sha(path)))
    if completion:
        entry['external_gates'] = publication_gates(completion) + [
            gate for gate in parent['external_gates'] if gate['id'] not in {'E03-formal-statistics', 'E03-local-acceptance'}]
    entry['local_acceptance'] = dict(status='pass' if completion else 'fail',
                                     scope='Independent engineering closeout of the existing E03 paper population')
    return index.add(root, release, entry)


def capture(root, *, parent_release, parent_run, release, run_id, paper_base, strict, source, evidence,
            scratch=None, reuse_maintenance=False):
    root = Path(root).resolve()
    index.require(release != parent_release and run_id != parent_run and index.TOKEN.fullmatch(run_id),
                  'distinct release and canonical new run ID required')
    parent, digest, parent_base = lookup(root, parent_release, parent_run)
    index.require(parent_base in (None, paper_base), 'original release froze a different PAPER_BASE')
    parent_path, previous = parent_measurement(root, parent, paper_base, allow_validation=reuse_maintenance)
    target = index.init(root, release, paper_base=paper_base)
    index.require(target['archive'].get('status') != 'retrieval_verified', 'new closeout release is already sealed')
    # Both entries travel in the same R00 archive. The original raw has one
    # physical location and the engineering receipt has its own inventory.
    index.add(root, release, parent)
    out = parent_path.parent/run_id
    out.mkdir(exist_ok=False)
    binding = dict(schema=REUSE_SCHEMA if reuse_maintenance else SCHEMA, release_id=release, paper_base=paper_base, parent_release=parent_release,
                   parent_run=parent_run, parent_entry_sha256=digest, measurement_population='reused unchanged')
    index.write(out/'closeout.json', binding)
    try:
        if reuse_maintenance:
            assessed = seal_validator(parent_path, out, source)
            binding.update(validation_commit=assessed['validation']['base_commit'],
                           validator_sha256=index.sha(out/'validator.json'))
            index.write(out/'closeout.json', binding)
        result = replay(parent_path, out, scratch=scratch or out.parent, inputs=(strict, source, evidence))
        proof = index.read(out/'validation/source-proof.json')
        index.require(proof['validation_commit'] == binding.get('validation_commit', paper_base),
                      'engineering proof is from a different validation source')
        completion = finish_record(previous, result)
        index.write(out/'completion.json', completion)
    except (Exception, KeyboardInterrupt) as error:
        index.write(out/'failure.json', dict(status='FAILED_OR_INTERRUPTED', error=str(error)))
        register(root, release, parent, out)
        raise
    register(root, release, parent, out, completion)
    return result


def verify(root, out, *, scratch=None):
    root, out = Path(root).resolve(), Path(out).resolve()
    binding = index.read(out/'closeout.json')
    index.require(binding['schema'] in (SCHEMA, REUSE_SCHEMA), 'unknown R07 closeout')
    reused = binding['schema'] == REUSE_SCHEMA
    release = binding['release_id']
    child, _, base = lookup(root, release, out.name)
    index.require(base == binding['paper_base'] and out == index.contained(root, child['run_dir'])
                  and child['local_acceptance']['status'] == 'pass',
                  'closeout path or release PAPER_BASE differs')
    index.check_entry(root, child)
    parent, digest, _ = lookup(root, release, binding['parent_run'])
    index.require(digest == binding['parent_entry_sha256'], 'original R00 evidence binding differs')
    index.check_entry(root, parent)
    parent_path, previous = parent_measurement(root, parent, base, allow_validation=reused)
    if reused:
        assessed = check_validator(parent_path, out)
        index.require(index.sha(out/'validator.json') == binding['validator_sha256']
                      and assessed['validation']['base_commit'] == binding['validation_commit'], 'validator binding changed')
    else:
        index.require(not (out/'validator').exists(), 'legacy closeout cannot replace its validator')
    index.require(index.read(out/'validation/source-proof.json')['validation_commit'] == binding.get('validation_commit', base),
                  'engineering proof is from a different validation source')
    result = replay(parent_path, out, scratch=scratch)
    index.require(finish_record(previous, result) == index.read(out/'completion.json'),
                  'offline closeout replay differs from its receipt')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[3])
    actions = parser.add_subparsers(dest='action', required=True)
    bind = actions.add_parser('capture')
    for option in ('parent-release','parent-run','release','run-id','paper-base','strict','source','evidence'):
        bind.add_argument('--'+option, required=True)
    bind.add_argument('--scratch', type=Path)
    bind.add_argument('--reuse-maintenance', action='store_true',
                      help='retain original artifacts/raw/T1-T10; separately seal maintenance-only validation changes')
    check = actions.add_parser('verify')
    check.add_argument('--run-id', required=True)
    check.add_argument('--scratch', type=Path)
    args = vars(parser.parse_args())
    action = args.pop('action')
    root = args.pop('root').resolve()
    if action == 'capture':
        result = capture(root, **args)
    else:
        run_id = args.pop('run_id')
        index.require(index.TOKEN.fullmatch(run_id), 'invalid closeout run ID')
        result = verify(root, root/'experiments/results/E03/paper'/run_id, **args)
    print(json.dumps({k:result[k] for k in ('engineering_complete','e03_complete','e03_pending')}))


if __name__ == '__main__':
    main()
